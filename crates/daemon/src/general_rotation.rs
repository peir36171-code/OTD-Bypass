//! Standalone-политика пилота Lua-ротации резерва Топ-4 для General TCP.
//!
//! Модуль намеренно не подключён в этой фазе: `lib.rs`, `daemon_app.rs` и
//! manifest не меняются. Он только выбирает кандидатов, проверяет их
//! General-цепочки и собирает аргументы одного General-профиля, в котором
//! `otd_general_rotation` из `assets/zapret/lua/otd-general-rotation.lua`
//! по замыслу должен выполнять ровно одну desync-цепочку на новое
//! соединение; runtime-семантика этого замысла ниже честно помечена как
//! непроверенная.
//!
//! Точный план интеграции после этой фазы:
//! 1. `crates/daemon/src/lib.rs`: добавить `pub mod general_rotation;`.
//! 2. Single-режим в `daemon_app::prepare_bypass`: при включённом пилоте
//!    взять `let results = self.results_tx.borrow().clone();`, найти
//!    `base_preset` по `id` в `self.config.manifest.strategies`, вызвать
//!    `select_top4(&self.config.manifest.strategies, &results, &id, &config)`,
//!    затем `apply_rotation_to_preset_args(base_preset, &selection, &config)`
//!    и заменить только `strategy.args`; остальные профили пресета сохраняются.
//! 3. Adaptive mix: не постобрабатывать готовый `BuiltMix` по тексту, а
//!    добавить в `mix_builder` вариант сборки с готовым
//!    `BuiltGeneralRotation`: args выбранного профиля provenance
//!    `GeneralTcp` заменяются на `profile_args` до `process_blobs`,
//!    `blob_args` проходят тот же механизм конфликтов/переименований, что и
//!    blob остальных профилей, `lua_init_arg` и `lua_extra_args` добавляются
//!    в глобальный сегмент после базовых lua-init, затем выполняются
//!    `validate_built` и пересчёт `mix_key`. Generated-файлы не меняются.
//! 4. Упаковка assets: убедиться, что `otd-general-rotation.lua` попадает в
//!    тот же lua-каталог, что и `zapret-antidpi.lua`, включая bootstrap,
//!    package и whitelist обновлений; пресеты manifest менять не нужно.
//!    Журнал ротации задуман через Lua `print`; направление и буферизация
//!    stdout и попадание строк в журнал daemon не доказаны, поэтому
//!    интеграция не должна заявлять рабочий журнал до живой проверки.
//! 5. Включение: отдельный флаг пилота, по умолчанию выключен. При ошибке
//!    выбора кандидатов честно логировать отказ и запускать базовый General
//!    без ротации, а не заявлять включённый резерв.
//!
//! Ограничения пилота: только General TCP 80/443, только новые соединения.
//! Ротация не воскрешает разорванное соединение и не чинит активный
//! голосовой UDP. ALT5 как general-кандидат отклоняется: у него нет
//! отдельного GeneralTcp, а CombinedTcp обслуживает ещё Google и media-порты.
//!
//! Непроверенные runtime-факты pinned winws2 v1.0.8 (не считать
//! доказанными до живого запуска):
//! - семантика `orchestrate`, `execution_plan`, `plan_instance_execute` и
//!   payload-фильтров отдельных instances в захваченном плане;
//! - доступность и момент заполнения `track.hostname`, сохранение
//!   `track.lua_state` на соединение и стабильность/уникальность
//!   `func_instance`;
//! - вызов и точность `timer_set`, значения `l7payload` для входящих
//!   пакетов, доступность `bitand`/`TH_*` и `ntop`;
//! - направление и буферизация Lua `print`, включая попадание журнала
//!   переходов в stdout winws2 и далее в журнал daemon без payload,
//!   hostname и IP.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use shared::manifest::StrategyPreset;
use shared::strategy::{OutcomeVerdict, TestGroup, TestOutcome};

use crate::mix_builder::{MixError, ProfileRole, classify_preset};

/// Lua-init оркестратора; вставлять после `zapret-antidpi.lua`.
pub const ROTATION_LUA_INIT: &str = "--lua-init=@{LUA}otd-general-rotation.lua";
/// Имя Lua-оркестратора в профиле.
pub const ROTATION_ORCHESTRATOR: &str = "otd_general_rotation";
/// Имя Lua-маркера границы цепочки кандидата.
pub const ROTATION_MARKER: &str = "otd_rotation_candidate";

const OBSERVED_PAYLOADS: &str = "tls_client_hello,http_req,tls_server_hello,http_reply,empty";
const MAX_CANDIDATES: usize = 4;
const MAX_ARGS_LEN: usize = 30_000;
const DIVERSITY_PENALTY: i64 = 400;
const SUPPORTED_FUNCTIONS: [&str; 6] = [
    "fake",
    "multisplit",
    "multidisorder",
    "fakedsplit",
    "fakeddisorder",
    "hostfakesplit",
];

/// Параметры политики ротации; значения по умолчанию совпадают с Lua.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationConfig {
    pub cooldown_secs: u64,
    pub cooldown_max_secs: u64,
    pub sticky_ttl_secs: u64,
    pub key_ttl_secs: u64,
    pub max_keys: usize,
    pub max_candidates: usize,
    pub fail_threshold: u32,
    pub fail_window_secs: u64,
    pub probe_timeout_secs: u64,
    pub max_rotations: u32,
    pub rotation_window_secs: u64,
    pub max_attempts: usize,
}

impl Default for RotationConfig {
    fn default() -> Self {
        Self {
            cooldown_secs: 120,
            cooldown_max_secs: 1800,
            sticky_ttl_secs: 1800,
            key_ttl_secs: 3600,
            max_keys: 1024,
            max_candidates: MAX_CANDIDATES,
            fail_threshold: 2,
            fail_window_secs: 300,
            probe_timeout_secs: 6,
            max_rotations: 6,
            rotation_window_secs: 600,
            max_attempts: 4096,
        }
    }
}

impl RotationConfig {
    pub fn validate(&self) -> Result<(), RotationError> {
        let invalid = |detail: &str| RotationError::InvalidConfig(detail.to_string());
        if self.cooldown_secs == 0 || self.cooldown_max_secs < self.cooldown_secs {
            return Err(invalid("cooldown_max must be >= cooldown > 0"));
        }
        if self.sticky_ttl_secs == 0 || self.key_ttl_secs == 0 {
            return Err(invalid("sticky_ttl and key_ttl must be > 0"));
        }
        if self.max_keys == 0 || self.max_attempts == 0 {
            return Err(invalid("max_keys and max_attempts must be > 0"));
        }
        if !(2..=MAX_CANDIDATES).contains(&self.max_candidates) {
            return Err(invalid("max_candidates must be within 2..=4"));
        }
        if self.fail_threshold == 0 || self.fail_window_secs == 0 {
            return Err(invalid("fail_threshold and fail_window must be > 0"));
        }
        if self.probe_timeout_secs == 0 || self.max_rotations == 0 || self.rotation_window_secs == 0
        {
            return Err(invalid(
                "probe_timeout, max_rotations and rotation_window must be > 0",
            ));
        }
        Ok(())
    }

    fn orchestrator_arg(&self) -> String {
        format!(
            "--lua-desync={ROTATION_ORCHESTRATOR}:cooldown={}:cooldown_max={}:sticky_ttl={}:key_ttl={}:max_keys={}:max_candidates={}:fail_threshold={}:fail_window={}:probe_timeout={}:max_rotations={}:rotation_window={}:max_attempts={}",
            self.cooldown_secs,
            self.cooldown_max_secs,
            self.sticky_ttl_secs,
            self.key_ttl_secs,
            self.max_keys,
            self.max_candidates,
            self.fail_threshold,
            self.fail_window_secs,
            self.probe_timeout_secs,
            self.max_rotations,
            self.rotation_window_secs,
            self.max_attempts,
        )
    }
}

/// Класс механизма General-цепочки для разнообразия Топ-4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mechanism {
    MultisplitSeqovl,
    Multisplit,
    FakeMultisplit,
    FakeSplit,
    HostFakeSplit,
    Multidisorder,
    FakeOnly,
}

impl Mechanism {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MultisplitSeqovl => "multisplit_seqovl",
            Self::Multisplit => "multisplit",
            Self::FakeMultisplit => "fake_multisplit",
            Self::FakeSplit => "fakedsplit",
            Self::HostFakeSplit => "hostfakesplit",
            Self::Multidisorder => "multidisorder",
            Self::FakeOnly => "fake_only",
        }
    }
}

/// Один кандидат ротации: только его General payload/desync-цепочка.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationCandidate {
    pub preset_id: String,
    pub mechanism: Mechanism,
    /// `--payload=...` и `--lua-desync=...` в исходном порядке профиля.
    pub chain_args: Vec<String>,
    /// Явные `--blob=...`, на которые ссылается цепочка.
    pub blob_args: Vec<String>,
    /// Только lua-init присваивания, определяющие имена из цепочки.
    pub lua_extra_args: Vec<String>,
    pub score: i32,
    pub http_ok: u32,
    pub http_total: u32,
    /// `None` допустим только у базового кандидата без измерения.
    pub verdict: Option<OutcomeVerdict>,
}

/// Честный отказ кандидату с причиной для журнала/отчёта.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedCandidate {
    pub preset_id: String,
    pub reason: String,
}

/// Результат выбора: первый кандидат всегда базовый General.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateSelection {
    pub candidates: Vec<RotationCandidate>,
    pub rejected: Vec<RejectedCandidate>,
}

/// Собранный General-профиль ротации и его глобальные зависимости.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltGeneralRotation {
    pub profile_args: Vec<String>,
    pub lua_init_arg: String,
    pub blob_args: Vec<String>,
    pub lua_extra_args: Vec<String>,
    pub candidate_ids: Vec<String>,
    pub warnings: Vec<String>,
}

/// Ошибка standalone-политики ротации.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RotationError {
    #[error("invalid rotation config: {0}")]
    InvalidConfig(String),
    #[error("duplicate preset id {0}")]
    DuplicatePreset(String),
    #[error("base preset {0} not found")]
    BaseNotFound(String),
    #[error("base preset {preset} is not a General TCP candidate: {reason}")]
    BaseNotGeneral { preset: String, reason: String },
    #[error("not enough rotation candidates: found {found}, need at least 2")]
    InsufficientCandidates { found: usize },
    #[error("selection must start with base preset {base}")]
    SelectionBaseMismatch { base: String },
    #[error("blob/lua name conflict for {name}: {detail}")]
    NameConflict { name: String, detail: String },
    #[error("cannot splice rotation profile: {0}")]
    Splice(String),
    #[error(transparent)]
    Mix(#[from] MixError),
}

struct Eligible {
    candidate: RotationCandidate,
    rank: i64,
    priority: i32,
    latency_ms: u64,
}

/// Выбирает базовый General и до трёх резервов с учётом разнообразия.
///
/// Резервом может быть только измеренный проход (`Confirmed` или
/// `Degraded`). Если General-группа присутствует, используется только она:
/// при `http_total == 0` или `score == 0` резерв отклоняется, и общий
/// результат его не спасает. Общий результат используется только когда
/// General-группы нет. Failed/invalid/неизмеренные кандидаты отклоняются
/// явно.
/// Жадный отбор штрафует повтор механизма, поэтому чуть более слабый, но
/// другой механизм может обойти близкого дубля; сильно более сильный
/// кандидат того же механизма всё равно выигрывает.
pub fn select_top4(
    presets: &[StrategyPreset],
    outcomes: &[TestOutcome],
    base_id: &str,
    config: &RotationConfig,
) -> Result<CandidateSelection, RotationError> {
    config.validate()?;
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for preset in presets {
        if !seen.insert(preset.id.as_str()) {
            return Err(RotationError::DuplicatePreset(preset.id.clone()));
        }
    }
    let base = presets
        .iter()
        .find(|preset| preset.id == base_id)
        .ok_or_else(|| RotationError::BaseNotFound(base_id.to_string()))?;
    let outcome_by_id: HashMap<&str, &TestOutcome> = outcomes
        .iter()
        .map(|outcome| (outcome.strategy_id.as_str(), outcome))
        .collect();

    let mut rejected: Vec<RejectedCandidate> = Vec::new();
    let base_candidate = match extract_candidate(base, outcome_by_id.get(base_id).copied()) {
        Ok(candidate) => candidate,
        Err(reason) => {
            return Err(RotationError::BaseNotGeneral {
                preset: base_id.to_string(),
                reason,
            });
        }
    };
    let mut selected: Vec<Eligible> = vec![Eligible {
        rank: rank_of(&base_candidate),
        priority: base.priority,
        latency_ms: outcome_by_id
            .get(base_id)
            .map_or(u64::MAX, |outcome| outcome.latency_ms),
        candidate: base_candidate,
    }];

    let mut pool: Vec<Eligible> = Vec::new();
    for preset in presets.iter().filter(|preset| preset.id != base_id) {
        let outcome = outcome_by_id.get(preset.id.as_str()).copied();
        if let Some(reason) = outcome.and_then(general_group_rejection) {
            rejected.push(RejectedCandidate {
                preset_id: preset.id.clone(),
                reason,
            });
            continue;
        }
        let candidate = match extract_candidate(preset, outcome) {
            Ok(candidate) => candidate,
            Err(reason) => {
                rejected.push(RejectedCandidate {
                    preset_id: preset.id.clone(),
                    reason,
                });
                continue;
            }
        };
        match candidate.verdict {
            Some(OutcomeVerdict::Confirmed | OutcomeVerdict::Degraded) => {
                pool.push(Eligible {
                    rank: rank_of(&candidate),
                    priority: preset.priority,
                    latency_ms: outcome.map_or(u64::MAX, |item| item.latency_ms),
                    candidate,
                });
            }
            Some(OutcomeVerdict::Failed) => rejected.push(RejectedCandidate {
                preset_id: preset.id.clone(),
                reason: "measured General failure".to_string(),
            }),
            Some(OutcomeVerdict::Invalid) => rejected.push(RejectedCandidate {
                preset_id: preset.id.clone(),
                reason: "invalid General measurement".to_string(),
            }),
            None => rejected.push(RejectedCandidate {
                preset_id: preset.id.clone(),
                reason: "no measured General result".to_string(),
            }),
        }
    }

    while selected.len() < config.max_candidates && !pool.is_empty() {
        let mut best_index = 0usize;
        let mut best_key: Option<(i64, i32, u64)> = None;
        for (index, item) in pool.iter().enumerate() {
            let same_mechanism = selected
                .iter()
                .filter(|chosen| chosen.candidate.mechanism == item.candidate.mechanism)
                .count() as i64;
            let effective = item.rank - same_mechanism * DIVERSITY_PENALTY;
            // Меньше priority и latency лучше, поэтому в ключе они с минусом
            // только для latency через обратное сравнение ниже нельзя: храним
            // кортеж и сравниваем вручную.
            let key = (effective, item.priority, item.latency_ms);
            let better = match best_key {
                None => true,
                Some(best) => {
                    key.0 > best.0
                        || (key.0 == best.0
                            && (key.1 < best.1
                                || (key.1 == best.1
                                    && (key.2 < best.2
                                        || (key.2 == best.2
                                            && item.candidate.preset_id
                                                < pool[best_index].candidate.preset_id)))))
                }
            };
            if better {
                best_index = index;
                best_key = Some(key);
            }
        }
        selected.push(pool.remove(best_index));
    }

    if selected.len() < 2 {
        return Err(RotationError::InsufficientCandidates {
            found: selected.len(),
        });
    }
    Ok(CandidateSelection {
        candidates: selected.into_iter().map(|item| item.candidate).collect(),
        rejected,
    })
}

/// Собирает один General-профиль: selector базового пресета, наблюдаемые
/// payload для оркестратора и цепочки кандидатов за маркерами.
pub fn build_general_rotation_profile(
    base: &StrategyPreset,
    selection: &CandidateSelection,
    config: &RotationConfig,
) -> Result<BuiltGeneralRotation, RotationError> {
    config.validate()?;
    if selection.candidates.len() < 2 || selection.candidates.len() > config.max_candidates {
        return Err(RotationError::InsufficientCandidates {
            found: selection.candidates.len(),
        });
    }
    if selection.candidates[0].preset_id != base.id {
        return Err(RotationError::SelectionBaseMismatch {
            base: base.id.clone(),
        });
    }
    let classified = classify_preset(base)?;
    let general = classified
        .profiles
        .iter()
        .find(|profile| profile.role == ProfileRole::GeneralTcp)
        .ok_or_else(|| RotationError::BaseNotGeneral {
            preset: base.id.clone(),
            reason: general_missing_reason(&classified),
        })?;
    for arg in &general.args {
        if !(arg.starts_with("--filter-tcp=")
            || arg.starts_with("--hostlist=")
            || arg.starts_with("--import=")
            || arg.starts_with("--payload=")
            || arg.starts_with("--lua-desync="))
        {
            return Err(RotationError::Splice(format!(
                "unsupported General profile argument {arg}"
            )));
        }
    }
    let mut profile_args: Vec<String> = general
        .args
        .iter()
        .filter(|arg| {
            arg.starts_with("--filter-tcp=")
                || arg.starts_with("--hostlist=")
                || arg.starts_with("--import=")
        })
        .cloned()
        .collect();
    profile_args.push(format!("--payload={OBSERVED_PAYLOADS}"));
    profile_args.push(config.orchestrator_arg());

    let mut blob_values: BTreeMap<String, String> = BTreeMap::new();
    let mut blob_args: Vec<String> = Vec::new();
    let mut lua_extra_args: Vec<String> = Vec::new();
    let mut lua_assignments: BTreeMap<String, String> = BTreeMap::new();

    let mut seen_candidates: BTreeSet<&str> = BTreeSet::new();
    for (index, candidate) in selection.candidates.iter().enumerate() {
        if !seen_candidates.insert(candidate.preset_id.as_str()) {
            return Err(RotationError::Splice(format!(
                "duplicate rotation candidate {}",
                candidate.preset_id
            )));
        }
        validate_candidate_chain(candidate)?;
        let mut rewrites: Vec<(String, String)> = Vec::new();
        for blob_arg in &candidate.blob_args {
            let (name, value) =
                parse_blob_arg(blob_arg).ok_or_else(|| RotationError::NameConflict {
                    name: blob_arg.clone(),
                    detail: "invalid blob definition".to_string(),
                })?;
            match blob_values.get(name) {
                Some(existing) if existing == value => {}
                Some(_) => {
                    let base_renamed = format!("{name}__{}", sanitize(&candidate.preset_id));
                    let mut renamed = base_renamed.clone();
                    let mut suffix = 2usize;
                    while blob_values
                        .get(&renamed)
                        .is_some_and(|existing| existing.as_str() != value)
                    {
                        renamed = format!("{base_renamed}__{suffix}");
                        suffix += 1;
                    }
                    if !blob_values.contains_key(&renamed) {
                        blob_values.insert(renamed.clone(), value.to_string());
                        blob_args.push(format!("--blob={renamed}:{value}"));
                    }
                    rewrites.push((name.to_string(), renamed));
                }
                None => {
                    blob_values.insert(name.to_string(), value.to_string());
                    blob_args.push(blob_arg.clone());
                }
            }
        }
        for extra in &candidate.lua_extra_args {
            if let Some((name, value)) = parse_lua_assignment(extra) {
                match lua_assignments.get(name) {
                    Some(existing) if existing != value => {
                        return Err(RotationError::NameConflict {
                            name: name.to_string(),
                            detail: "lua-init assignment differs between candidates".to_string(),
                        });
                    }
                    Some(_) => {}
                    None => {
                        lua_assignments.insert(name.to_string(), value.to_string());
                        lua_extra_args.push(extra.clone());
                    }
                }
            } else if !lua_extra_args.contains(extra) {
                lua_extra_args.push(extra.clone());
            }
        }
        profile_args.push(format!(
            "--lua-desync={ROTATION_MARKER}:idx={}:id={}:mech={}",
            index + 1,
            candidate.preset_id,
            candidate.mechanism.as_str()
        ));
        for arg in &candidate.chain_args {
            let mut rewritten = arg.clone();
            for (old, new) in &rewrites {
                rewritten = rewrite_blob_ref(&rewritten, old, new);
            }
            profile_args.push(rewritten);
        }
    }

    Ok(BuiltGeneralRotation {
        profile_args,
        lua_init_arg: ROTATION_LUA_INIT.to_string(),
        blob_args,
        lua_extra_args,
        candidate_ids: selection
            .candidates
            .iter()
            .map(|candidate| candidate.preset_id.clone())
            .collect(),
        warnings: vec!["Lua-ротация General TCP действует только на новые соединения".to_string()],
    })
}

/// Встраивает ротацию в аргументы одного пресета, не трогая остальные
/// профили. Это точка Single-режима; для микса см. план в шапке модуля.
pub fn apply_rotation_to_preset_args(
    base: &StrategyPreset,
    selection: &CandidateSelection,
    config: &RotationConfig,
) -> Result<Vec<String>, RotationError> {
    let built = build_general_rotation_profile(base, selection, config)?;
    let mut segments = split_segments(&base.args);
    let general_indexes: Vec<usize> = segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| is_general_segment(segment))
        .map(|(index, _)| index)
        .collect();
    if general_indexes.len() != 1 {
        return Err(RotationError::Splice(format!(
            "expected exactly one General TCP segment, found {}",
            general_indexes.len()
        )));
    }
    segments[general_indexes[0]] = built.profile_args.clone();

    let mut args: Vec<String> = Vec::new();
    for (index, segment) in segments.into_iter().enumerate() {
        if index > 0 {
            args.push("--new".to_string());
        }
        args.extend(segment);
    }

    for blob_arg in &built.blob_args {
        if args.contains(blob_arg) {
            continue;
        }
        let (name, _) = parse_blob_arg(blob_arg).ok_or_else(|| RotationError::NameConflict {
            name: blob_arg.clone(),
            detail: "invalid blob definition".to_string(),
        })?;
        if args
            .iter()
            .any(|arg| parse_blob_arg(arg).is_some_and(|(existing, _)| existing == name))
        {
            return Err(RotationError::NameConflict {
                name: name.to_string(),
                detail: "base preset already defines this blob differently".to_string(),
            });
        }
        let position = args
            .iter()
            .position(|arg| arg.starts_with("--lua-init="))
            .unwrap_or(args.len());
        args.insert(position, blob_arg.clone());
    }

    let antidpi = "--lua-init=@{LUA}zapret-antidpi.lua";
    let antidpi_position = args.iter().position(|arg| arg == antidpi).ok_or_else(|| {
        RotationError::Splice("base preset has no zapret-antidpi.lua init".to_string())
    })?;
    if let Some(rotation_position) = args.iter().position(|arg| arg == &built.lua_init_arg) {
        if rotation_position < antidpi_position {
            return Err(RotationError::Splice(
                "rotation lua-init must come after zapret-antidpi.lua".to_string(),
            ));
        }
    }
    let mut inserts: Vec<String> = Vec::new();
    for extra in &built.lua_extra_args {
        if args.contains(extra) {
            continue;
        }
        if let Some((name, value)) = parse_lua_assignment(extra) {
            if args.iter().any(|arg| {
                parse_lua_assignment(arg).is_some_and(|(existing_name, existing_value)| {
                    existing_name == name && existing_value != value
                })
            }) {
                return Err(RotationError::NameConflict {
                    name: name.to_string(),
                    detail: "base preset already defines this lua assignment differently"
                        .to_string(),
                });
            }
        }
        inserts.push(extra.clone());
    }
    if !args.iter().any(|arg| arg == &built.lua_init_arg) {
        inserts.push(built.lua_init_arg.clone());
    }
    for (offset, arg) in inserts.into_iter().enumerate() {
        args.insert(antidpi_position + 1 + offset, arg);
    }
    let estimated_len: usize = args.iter().map(|arg| arg.len() + 1).sum::<usize>() + 32;
    if estimated_len > MAX_ARGS_LEN {
        return Err(RotationError::Splice(format!(
            "args length {estimated_len} exceeds safe limit {MAX_ARGS_LEN}"
        )));
    }
    Ok(args)
}

fn parse_supported_payload_filter(
    payloads: &str,
    context: &str,
) -> Result<BTreeSet<String>, String> {
    let mut parsed = BTreeSet::new();
    for payload in payloads.split(',') {
        if !matches!(payload, "tls_client_hello" | "http_req") {
            return Err(format!("{context} {payloads} for rotation pilot"));
        }
        if !parsed.insert(payload.to_string()) {
            return Err(format!(
                "duplicate payload {payload} in General payload filter {payloads}"
            ));
        }
    }
    Ok(parsed)
}

fn validate_payload_structure(args: &[String]) -> Result<(), String> {
    let mut profile_payloads: Option<BTreeSet<String>> = None;
    let mut payload_sections = 0usize;
    for arg in args {
        if let Some(payloads) = arg.strip_prefix("--payload=") {
            payload_sections += 1;
            if payload_sections > 1 {
                return Err(
                    "multiple --payload sections in General profile are not supported until payload-filter semantics are proven on live pinned winws2 v1.0.8"
                        .to_string(),
                );
            }
            profile_payloads = Some(parse_supported_payload_filter(
                payloads,
                "unsupported General payload filter",
            )?);
        } else if let Some(spec) = arg.strip_prefix("--lua-desync=") {
            let Some(profile_payloads) = profile_payloads.as_ref() else {
                return Err("General chain has desync before any --payload".to_string());
            };
            let mut inner_payload_seen = false;
            for part in spec.split(':').skip(1) {
                if let Some(payloads) = part.strip_prefix("payload=") {
                    if inner_payload_seen {
                        return Err(
                            "multiple payload= filters in one General desync specification are not supported until payload-filter semantics are proven on live pinned winws2 v1.0.8"
                                .to_string(),
                        );
                    }
                    inner_payload_seen = true;
                    let inner_payloads = parse_supported_payload_filter(
                        payloads,
                        "unsupported General desync payload filter",
                    )?;
                    if &inner_payloads != profile_payloads {
                        return Err(format!(
                            "General desync payload filter {payloads} does not exactly match the single General profile payload filter; refusing candidate until payload-filter semantics are proven on live pinned winws2 v1.0.8"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_candidate_chain(candidate: &RotationCandidate) -> Result<(), RotationError> {
    if candidate.preset_id.is_empty()
        || !candidate
            .preset_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(RotationError::Splice(format!(
            "candidate id {} is not safe for a rotation marker",
            candidate.preset_id
        )));
    }
    validate_payload_structure(&candidate.chain_args).map_err(RotationError::Splice)?;
    let mut payload_seen = false;
    let mut desync_seen = false;
    for arg in &candidate.chain_args {
        if let Some(payloads) = arg.strip_prefix("--payload=") {
            if payloads
                .split(',')
                .any(|payload| !matches!(payload, "tls_client_hello" | "http_req"))
            {
                return Err(RotationError::Splice(format!(
                    "unsupported General payload filter {payloads} for rotation pilot"
                )));
            }
            payload_seen = true;
        } else if let Some(spec) = arg.strip_prefix("--lua-desync=") {
            if !payload_seen {
                return Err(RotationError::Splice(
                    "General chain has desync before any --payload".to_string(),
                ));
            }
            let function = spec.split(':').next().unwrap_or_default();
            if !SUPPORTED_FUNCTIONS.contains(&function) {
                return Err(RotationError::Splice(format!(
                    "unsupported General desync function {function} for rotation pilot"
                )));
            }
            for part in spec.split(':').skip(1) {
                if part.strip_prefix("dir=").is_some_and(|dir| dir != "out") {
                    return Err(RotationError::Splice(format!(
                        "unsupported General desync direction in {arg} for rotation pilot"
                    )));
                }
                if let Some(payloads) = part.strip_prefix("payload=") {
                    if payloads
                        .split(',')
                        .any(|payload| !matches!(payload, "tls_client_hello" | "http_req"))
                    {
                        return Err(RotationError::Splice(format!(
                            "unsupported General desync payload filter {payloads} for rotation pilot"
                        )));
                    }
                }
            }
            desync_seen = true;
        } else {
            return Err(RotationError::Splice(format!(
                "unsupported General chain argument {arg}"
            )));
        }
    }
    if !desync_seen {
        return Err(RotationError::Splice(
            "General profile has no desync chain".to_string(),
        ));
    }
    for blob_arg in &candidate.blob_args {
        if parse_blob_arg(blob_arg).is_none() {
            return Err(RotationError::NameConflict {
                name: blob_arg.clone(),
                detail: "invalid blob definition".to_string(),
            });
        }
    }
    for extra in &candidate.lua_extra_args {
        if !extra.starts_with("--lua-init=") || extra.as_str() == ROTATION_LUA_INIT {
            return Err(RotationError::Splice(format!(
                "unsupported lua-init dependency {extra}"
            )));
        }
    }
    Ok(())
}

fn extract_candidate(
    preset: &StrategyPreset,
    outcome: Option<&TestOutcome>,
) -> Result<RotationCandidate, String> {
    if !preset
        .id
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        || preset.id.is_empty()
    {
        return Err("preset id is not safe for a rotation marker".to_string());
    }
    let classified = classify_preset(preset).map_err(|error| error.to_string())?;
    let general = classified
        .profiles
        .iter()
        .find(|profile| profile.role == ProfileRole::GeneralTcp)
        .ok_or_else(|| general_missing_reason(&classified))?;
    validate_payload_structure(&general.args)?;

    let mut chain_args: Vec<String> = Vec::new();
    let mut functions: Vec<String> = Vec::new();
    let mut payload_seen = false;
    for arg in &general.args {
        if arg.starts_with("--filter-tcp=")
            || arg.starts_with("--hostlist=")
            || arg.starts_with("--import=")
        {
            continue;
        }
        if let Some(payloads) = arg.strip_prefix("--payload=") {
            if payloads
                .split(',')
                .any(|payload| !matches!(payload, "tls_client_hello" | "http_req"))
            {
                return Err(format!(
                    "unsupported General payload filter {payloads} for rotation pilot"
                ));
            }
            payload_seen = true;
            chain_args.push(arg.clone());
            continue;
        }
        if let Some(spec) = arg.strip_prefix("--lua-desync=") {
            if !payload_seen {
                return Err("General chain has desync before any --payload".to_string());
            }
            let function = spec.split(':').next().unwrap_or_default();
            if !SUPPORTED_FUNCTIONS.contains(&function) {
                return Err(format!(
                    "unsupported General desync function {function} for rotation pilot"
                ));
            }
            for part in spec.split(':').skip(1) {
                if let Some(dir) = part.strip_prefix("dir=") {
                    if dir != "out" {
                        return Err(format!(
                            "unsupported General desync direction {dir} for rotation pilot"
                        ));
                    }
                }
                if let Some(payloads) = part.strip_prefix("payload=") {
                    if payloads
                        .split(',')
                        .any(|payload| !matches!(payload, "tls_client_hello" | "http_req"))
                    {
                        return Err(format!(
                            "unsupported General desync payload filter {payloads} for rotation pilot"
                        ));
                    }
                }
            }
            functions.push(function.to_string());
            chain_args.push(arg.clone());
            continue;
        }
        return Err(format!("unsupported General profile argument {arg}"));
    }
    if functions.is_empty() {
        return Err("General profile has no desync chain".to_string());
    }
    let mechanism = mechanism_of(&general.args, &functions);

    let refs = blob_refs(&chain_args);
    let mut blob_args: Vec<String> = Vec::new();
    let mut lua_extra_args: Vec<String> = Vec::new();
    for name in &refs {
        if let Some(blob) = classified.blobs.iter().find(|blob| &blob.name == name) {
            blob_args.push(format!("--blob={}:{}", blob.name, blob.value));
            continue;
        }
        if let Some(extra) = classified.lua_extras.iter().find(|extra| {
            parse_lua_assignment(extra).is_some_and(|(defined, _)| defined == name.as_str())
        }) {
            if !lua_extra_args.contains(extra) {
                lua_extra_args.push(extra.clone());
            }
            continue;
        }
        if !is_known_global_blob(name) {
            return Err(format!("General chain references unknown blob {name}"));
        }
    }

    let (verdict, score, http_ok, http_total) = match outcome {
        Some(outcome) => {
            let (verdict, score, http_ok, http_total) = outcome_metrics(outcome);
            (Some(verdict), score, http_ok, http_total)
        }
        None => (None, 0, 0, 0),
    };
    Ok(RotationCandidate {
        preset_id: preset.id.clone(),
        mechanism,
        chain_args,
        blob_args,
        lua_extra_args,
        score,
        http_ok,
        http_total,
        verdict,
    })
}

fn general_missing_reason(classified: &crate::mix_builder::ClassifiedPreset) -> String {
    if classified
        .profiles
        .iter()
        .any(|profile| profile.role == ProfileRole::CombinedTcp)
    {
        "ALT5/CombinedTcp has no separate GeneralTcp profile; refusing it as a general candidate without a special rule".to_string()
    } else {
        "preset has no GeneralTcp profile".to_string()
    }
}

fn general_group_rejection(outcome: &TestOutcome) -> Option<String> {
    let group = outcome
        .groups
        .iter()
        .find(|group| group.group == TestGroup::General)?;
    if group.http_total == 0 || group.score == 0 {
        Some(format!(
            "General group present but has no positive measurement (http_total={}, score={}); overall result is not used for a reserve",
            group.http_total, group.score
        ))
    } else {
        None
    }
}

fn outcome_metrics(outcome: &TestOutcome) -> (OutcomeVerdict, i32, u32, u32) {
    if let Some(group) = outcome
        .groups
        .iter()
        .find(|group| group.group == TestGroup::General)
    {
        return (
            group.verdict(),
            group.score,
            group.http_ok,
            group.http_total,
        );
    }
    (
        outcome.verdict(),
        outcome.score,
        outcome.http_ok,
        outcome.http_total,
    )
}

fn rank_of(candidate: &RotationCandidate) -> i64 {
    let tier = match candidate.verdict {
        Some(OutcomeVerdict::Confirmed) => 3,
        Some(OutcomeVerdict::Degraded) => 2,
        None => 1,
        Some(OutcomeVerdict::Failed | OutcomeVerdict::Invalid) => 0,
    };
    let rate_permille = if candidate.http_total == 0 {
        0
    } else {
        i64::from(candidate.http_ok) * 1000 / i64::from(candidate.http_total)
    };
    tier * 100_000 + rate_permille * 2 + i64::from(candidate.score.clamp(0, 1000))
}

fn mechanism_of(args: &[String], functions: &[String]) -> Mechanism {
    let has = |name: &str| functions.iter().any(|function| function == name);
    if has("hostfakesplit") {
        Mechanism::HostFakeSplit
    } else if has("fakedsplit") || has("fakeddisorder") {
        Mechanism::FakeSplit
    } else if has("multidisorder") {
        Mechanism::Multidisorder
    } else if has("multisplit") && has("fake") {
        Mechanism::FakeMultisplit
    } else if has("multisplit") && args.iter().any(|arg| arg.contains(":seqovl=")) {
        Mechanism::MultisplitSeqovl
    } else if has("multisplit") {
        Mechanism::Multisplit
    } else {
        Mechanism::FakeOnly
    }
}

fn blob_refs(args: &[String]) -> BTreeSet<String> {
    let mut refs: BTreeSet<String> = BTreeSet::new();
    for arg in args {
        for part in arg.split(':') {
            for key in ["blob=", "seqovl_pattern=", "pattern="] {
                if let Some(value) = part.strip_prefix(key).filter(|value| !value.is_empty()) {
                    let value = value
                        .strip_prefix('#')
                        .or_else(|| value.strip_prefix('%'))
                        .unwrap_or(value);
                    if !value.is_empty() && !value.starts_with("0x") && !value.starts_with("0X") {
                        refs.insert(value.to_string());
                    }
                }
            }
            if let Some((_, value)) = part.split_once('=') {
                if let Some(name) = value
                    .strip_prefix('#')
                    .or_else(|| value.strip_prefix('%'))
                    .filter(|name| !name.is_empty())
                {
                    refs.insert(name.to_string());
                }
            }
        }
    }
    refs
}

fn is_known_global_blob(name: &str) -> bool {
    name == "fake_default_tls"
        || name.starts_with("tls_")
        || name.starts_with("quic_")
        || name.starts_with("stun")
        || name.starts_with("ACTIVE_")
}

fn parse_blob_arg(arg: &str) -> Option<(&str, &str)> {
    arg.strip_prefix("--blob=")?.split_once(':')
}

fn parse_lua_assignment(arg: &str) -> Option<(&str, &str)> {
    let spec = arg.strip_prefix("--lua-init=")?;
    if spec.starts_with('@') {
        return None;
    }
    let (name, value) = spec.split_once('=')?;
    if name.is_empty()
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return None;
    }
    Some((name, value))
}

fn rewrite_blob_ref(arg: &str, old: &str, new: &str) -> String {
    arg.split(':')
        .map(|part| {
            for key in ["blob=", "seqovl_pattern=", "pattern="] {
                if part == format!("{key}{old}") {
                    return format!("{key}{new}");
                }
            }
            if let Some((key, value)) = part.split_once('=') {
                for prefix in ['#', '%'] {
                    if value == format!("{prefix}{old}") {
                        return format!("{key}={prefix}{new}");
                    }
                }
            }
            part.to_string()
        })
        .collect::<Vec<String>>()
        .join(":")
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

fn split_segments(args: &[String]) -> Vec<Vec<String>> {
    let mut segments: Vec<Vec<String>> = vec![Vec::new()];
    for arg in args {
        if arg == "--new" {
            segments.push(Vec::new());
        } else if let Some(segment) = segments.last_mut() {
            segment.push(arg.clone());
        }
    }
    segments
}

fn is_general_segment(segment: &[String]) -> bool {
    segment.iter().any(|arg| arg == "--filter-tcp=80,443")
        && segment
            .iter()
            .any(|arg| arg == "--hostlist={LISTS}list-general.txt")
        && segment
            .iter()
            .any(|arg| arg == "--hostlist={LISTS}list-general-user.txt")
        && !segment
            .iter()
            .any(|arg| arg == "--hostlist={LISTS}list-google.txt")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preset(id: &str, chain: &[&str], globals: &[&str]) -> StrategyPreset {
        let mut args: Vec<String> = vec![
            "--wf-tcp-out=80,443".into(),
            "--wf-udp-out=443".into(),
            "--lua-init=@{LUA}blobs.lua".into(),
            "--lua-init=@{LUA}zapret-lib.lua".into(),
            "--lua-init=@{LUA}zapret-antidpi.lua".into(),
        ];
        args.extend(globals.iter().map(|arg| arg.to_string()));
        args.extend([
            "--template=i".into(),
            "--ipset-exclude={LISTS}ipset-exclude.txt".into(),
            "--ipset-exclude={LISTS}ipset-exclude-user.txt".into(),
            "--new".into(),
            "--template=h".into(),
            "--hostlist-exclude={LISTS}list-exclude.txt".into(),
            "--hostlist-exclude={LISTS}list-exclude-user.txt".into(),
            "--import=i".into(),
            "--new".into(),
            "--filter-udp=443".into(),
            "--hostlist={LISTS}list-general.txt".into(),
            "--hostlist={LISTS}list-general-user.txt".into(),
            "--import=h".into(),
            "--payload=quic_initial".into(),
            "--lua-desync=fake:blob=quic_google:repeats=6".into(),
            "--new".into(),
            "--filter-tcp=80,443".into(),
            "--hostlist={LISTS}list-general.txt".into(),
            "--hostlist={LISTS}list-general-user.txt".into(),
            "--import=h".into(),
            "--payload=tls_client_hello,http_req".into(),
        ]);
        args.extend(chain.iter().map(|arg| arg.to_string()));
        StrategyPreset {
            id: id.into(),
            title: id.into(),
            description: String::new(),
            args,
            provider_asns: Vec::new(),
            regions: Vec::new(),
            priority: 0,
        }
    }

    fn alt5_preset() -> StrategyPreset {
        let mut preset = preset(
            "flowseal-alt5",
            &["--lua-desync=multidisorder:pos=1,midsld:ip_id=zero"],
            &[],
        );
        for arg in &mut preset.args {
            if arg == "--filter-tcp=80,443" {
                *arg = "--filter-tcp=80,443,2053,2083,2087,2096,8443".into();
            }
        }
        let position = preset
            .args
            .iter()
            .position(|arg| arg == "--payload=tls_client_hello,http_req")
            .unwrap();
        preset
            .args
            .insert(position, "--hostlist={LISTS}list-google.txt".into());
        preset
    }

    fn outcome(id: &str, ok: bool, score: i32, http_ok: u32, http_total: u32) -> TestOutcome {
        TestOutcome {
            strategy_id: id.into(),
            ok,
            latency_ms: 10,
            bytes_received: 0,
            http_ok,
            http_total,
            score,
            quic_ok: None,
            note: None,
            invalid_reason: None,
            degraded_reason: None,
            groups: Vec::new(),
        }
    }

    fn outcome_with_general_group(
        id: &str,
        group_http_ok: u32,
        group_http_total: u32,
        group_score: i32,
    ) -> TestOutcome {
        let mut outcome = outcome(id, true, 1000, 100, 100);
        outcome.groups = vec![shared::strategy::GroupTestOutcome {
            group: TestGroup::General,
            ok: true,
            http_ok: group_http_ok,
            http_total: group_http_total,
            score: group_score,
            better_than_baseline: None,
            invalid_reason: None,
            degraded_reason: None,
        }];
        outcome
    }

    fn ids(selection: &CandidateSelection) -> Vec<&str> {
        selection
            .candidates
            .iter()
            .map(|candidate| candidate.preset_id.as_str())
            .collect()
    }

    #[test]
    fn top4_prefers_mechanism_diversity_over_close_duplicates() {
        let presets = vec![
            preset(
                "base",
                &["--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda"],
                &[],
            ),
            preset(
                "same-strong",
                &["--lua-desync=multisplit:pos=2:seqovl=652:seqovl_pattern=tls_google"],
                &[],
            ),
            preset(
                "same-close",
                &["--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google"],
                &[],
            ),
            preset(
                "diverse",
                &["--lua-desync=hostfakesplit:host=ya.ru:tcp_ts=-600000"],
                &[],
            ),
            preset(
                "fake-only",
                &["--lua-desync=fake:blob=tls_google:tcp_ts=-600000:repeats=6"],
                &[],
            ),
        ];
        let outcomes = vec![
            outcome("base", true, 800, 100, 100),
            outcome("same-strong", true, 900, 100, 100),
            outcome("same-close", true, 850, 100, 100),
            outcome("diverse", true, 700, 95, 100),
            outcome("fake-only", true, 600, 90, 100),
        ];
        let selection =
            select_top4(&presets, &outcomes, "base", &RotationConfig::default()).unwrap();
        assert_eq!(
            ids(&selection),
            vec!["base", "diverse", "same-strong", "fake-only"]
        );
    }

    #[test]
    fn alt5_is_rejected_as_general_candidate_and_base() {
        let base = preset(
            "base",
            &["--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda"],
            &[],
        );
        let good = preset(
            "good",
            &["--lua-desync=hostfakesplit:host=ya.ru:tcp_ts=-600000"],
            &[],
        );
        let presets = vec![base, alt5_preset(), good];
        let outcomes = vec![
            outcome("base", true, 800, 100, 100),
            outcome("flowseal-alt5", true, 1000, 100, 100),
            outcome("good", true, 700, 95, 100),
        ];
        let selection =
            select_top4(&presets, &outcomes, "base", &RotationConfig::default()).unwrap();
        assert_eq!(ids(&selection), vec!["base", "good"]);
        assert!(selection.rejected.iter().any(|item| {
            item.preset_id == "flowseal-alt5" && item.reason.contains("CombinedTcp")
        }));
        assert!(matches!(
            select_top4(
                &presets,
                &outcomes,
                "flowseal-alt5",
                &RotationConfig::default()
            ),
            Err(RotationError::BaseNotGeneral { .. })
        ));
    }

    #[test]
    fn failed_invalid_and_unmeasured_reserves_are_rejected() {
        let presets = vec![
            preset(
                "base",
                &["--lua-desync=multisplit:pos=1:seqovl=1:seqovl_pattern=tls_google"],
                &[],
            ),
            preset("good", &["--lua-desync=hostfakesplit:host=ya.ru"], &[]),
            preset("bad", &["--lua-desync=fake:blob=tls_google"], &[]),
            preset("unknown", &["--lua-desync=fakedsplit"], &[]),
        ];
        let mut invalid = outcome("bad", true, 900, 100, 100);
        invalid.invalid_reason = Some("screening".into());
        let outcomes = vec![
            outcome("base", true, 800, 100, 100),
            outcome("good", true, 700, 95, 100),
            invalid,
        ];
        let selection =
            select_top4(&presets, &outcomes, "base", &RotationConfig::default()).unwrap();
        assert_eq!(ids(&selection), vec!["base", "good"]);
        assert_eq!(selection.rejected.len(), 2);
    }

    #[test]
    fn unsupported_general_function_is_rejected() {
        let presets = vec![
            preset(
                "base",
                &["--lua-desync=multisplit:pos=1:seqovl=1:seqovl_pattern=tls_google"],
                &[],
            ),
            preset("good", &["--lua-desync=hostfakesplit:host=ya.ru"], &[]),
            preset("syn", &["--lua-desync=syndata"], &[]),
        ];
        let outcomes = vec![
            outcome("base", true, 800, 100, 100),
            outcome("good", true, 700, 95, 100),
            outcome("syn", true, 1000, 100, 100),
        ];
        let selection =
            select_top4(&presets, &outcomes, "base", &RotationConfig::default()).unwrap();
        assert_eq!(ids(&selection), vec!["base", "good"]);
        assert!(
            selection
                .rejected
                .iter()
                .any(|item| item.reason.contains("syndata"))
        );
    }

    #[test]
    fn build_and_apply_touch_only_general_profile() {
        let base = preset(
            "base",
            &["--lua-desync=fake:blob=zero4:repeats=11"],
            &["--blob=zero4:0x00000000"],
        );
        let reserve = preset(
            "reserve-one",
            &["--lua-desync=fake:blob=zero4:repeats=8"],
            &["--blob=zero4:0x0F"],
        );
        let presets = vec![base.clone(), reserve];
        let outcomes = vec![
            outcome("base", true, 800, 100, 100),
            outcome("reserve-one", true, 700, 95, 100),
        ];
        let config = RotationConfig::default();
        let selection = select_top4(&presets, &outcomes, "base", &config).unwrap();
        let built = build_general_rotation_profile(&base, &selection, &config).unwrap();
        assert!(built.profile_args.iter().any(|arg| {
            arg == "--payload=tls_client_hello,http_req,tls_server_hello,http_reply,empty"
        }));
        assert!(
            built
                .profile_args
                .iter()
                .any(|arg| arg.contains("otd_rotation_candidate:idx=2:id=reserve-one"))
        );
        assert!(
            built
                .profile_args
                .iter()
                .any(|arg| arg == "--lua-desync=fake:blob=zero4__reserve_one:repeats=8")
        );
        assert!(
            built
                .blob_args
                .contains(&"--blob=zero4__reserve_one:0x0F".to_string())
        );

        let args = apply_rotation_to_preset_args(&base, &selection, &config).unwrap();
        assert_eq!(
            args.iter().filter(|arg| *arg == ROTATION_LUA_INIT).count(),
            1
        );
        // QUIC-профиль базового пресета сохранён дословно и не ротируется.
        assert!(args.windows(3).any(|window| {
            window[0] == "--filter-udp=443"
                && window[1] == "--hostlist={LISTS}list-general.txt"
                && window[2] == "--hostlist={LISTS}list-general-user.txt"
        }));
        assert!(args.contains(&"--lua-desync=fake:blob=quic_google:repeats=6".to_string()));
    }

    #[test]
    fn hex_blob_and_length_refs_are_not_unknown_blobs() {
        let presets = vec![
            preset(
                "base",
                &["--lua-desync=multisplit:pos=1:seqovl=#zero4:seqovl_pattern=tls_google"],
                &["--blob=zero4:0x00000000"],
            ),
            preset(
                "reserve",
                &["--lua-desync=fake:blob=0x00000000:repeats=6"],
                &[],
            ),
        ];
        let outcomes = vec![
            outcome("base", true, 800, 100, 100),
            outcome("reserve", true, 700, 95, 100),
        ];
        let selection =
            select_top4(&presets, &outcomes, "base", &RotationConfig::default()).unwrap();
        assert_eq!(ids(&selection), vec!["base", "reserve"]);
        assert!(selection.candidates[1].blob_args.is_empty());
    }

    #[test]
    fn multiple_payload_sections_are_rejected_until_semantics_are_proven() {
        let presets = vec![
            preset(
                "base",
                &["--lua-desync=multisplit:pos=1:seqovl=1:seqovl_pattern=tls_google"],
                &[],
            ),
            preset("good", &["--lua-desync=hostfakesplit:host=ya.ru"], &[]),
            preset(
                "multi-payload",
                &[
                    "--lua-desync=fake:blob=tls_google",
                    "--payload=http_req",
                    "--lua-desync=fake:blob=tls_google",
                ],
                &[],
            ),
        ];
        let outcomes = vec![
            outcome("base", true, 800, 100, 100),
            outcome("good", true, 700, 95, 100),
            outcome("multi-payload", true, 1000, 100, 100),
        ];
        let selection =
            select_top4(&presets, &outcomes, "base", &RotationConfig::default()).unwrap();
        assert_eq!(ids(&selection), vec!["base", "good"]);
        assert!(selection.rejected.iter().any(|item| {
            item.preset_id == "multi-payload" && item.reason.contains("multiple --payload sections")
        }));
    }

    #[test]
    fn inner_payload_must_exactly_match_profile_payload() {
        let presets = vec![
            preset(
                "base",
                &["--lua-desync=multisplit:pos=1:seqovl=1:seqovl_pattern=tls_google"],
                &[],
            ),
            preset(
                "exact-inner",
                &["--lua-desync=hostfakesplit:host=ya.ru:payload=http_req,tls_client_hello"],
                &[],
            ),
            preset(
                "narrow-inner",
                &["--lua-desync=fake:blob=tls_google:payload=tls_client_hello"],
                &[],
            ),
        ];
        let outcomes = vec![
            outcome("base", true, 800, 100, 100),
            outcome("exact-inner", true, 700, 95, 100),
            outcome("narrow-inner", true, 1000, 100, 100),
        ];
        let selection =
            select_top4(&presets, &outcomes, "base", &RotationConfig::default()).unwrap();
        assert_eq!(ids(&selection), vec!["base", "exact-inner"]);
        assert!(selection.rejected.iter().any(|item| {
            item.preset_id == "narrow-inner"
                && item
                    .reason
                    .contains("does not exactly match the single General profile payload filter")
        }));
    }

    #[test]
    fn reserve_with_general_group_without_positive_measurement_is_rejected() {
        let presets = vec![
            preset(
                "base",
                &["--lua-desync=multisplit:pos=1:seqovl=1:seqovl_pattern=tls_google"],
                &[],
            ),
            preset("good", &["--lua-desync=hostfakesplit:host=ya.ru"], &[]),
            preset("zero-total", &["--lua-desync=fake:blob=tls_google"], &[]),
            preset("zero-score", &["--lua-desync=fakedsplit"], &[]),
        ];
        let outcomes = vec![
            outcome("base", true, 800, 100, 100),
            outcome("good", true, 700, 95, 100),
            outcome_with_general_group("zero-total", 0, 0, 500),
            outcome_with_general_group("zero-score", 10, 10, 0),
        ];
        let selection =
            select_top4(&presets, &outcomes, "base", &RotationConfig::default()).unwrap();
        assert_eq!(ids(&selection), vec!["base", "good"]);
        for preset_id in ["zero-total", "zero-score"] {
            assert!(selection.rejected.iter().any(|item| {
                item.preset_id == preset_id
                    && item
                        .reason
                        .contains("General group present but has no positive measurement")
                    && item.reason.contains("overall result is not used")
            }));
        }
    }

    #[test]
    fn config_validation_rejects_more_than_four_candidates() {
        let mut config = RotationConfig::default();
        config.max_candidates = 5;
        assert!(matches!(
            config.validate(),
            Err(RotationError::InvalidConfig(_))
        ));
        config = RotationConfig::default();
        config.cooldown_max_secs = config.cooldown_secs - 1;
        assert!(config.validate().is_err());
    }
}
