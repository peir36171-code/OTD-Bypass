//! Автоподбор стратегии под провайдера (ASN) и регион.
//!
//! Модуль даёт детерминированный выбор лучшего пресета на основе результатов
//! быстрого теста, ASN провайдера и региона. Вызов чисто синхронный — без async,
//! без сетевых запросов и без паник.

use std::collections::HashMap;

use shared::manifest::Manifest;
use shared::pipe_protocol::ProviderInfo;
use shared::strategy::{StrategyId, TestOutcome};

/// Выбирает лучшую стратегию из манифеста.
///
/// Кандидаты только среди стратегий текущего манифеста:
/// - если есть подтверждённые успехи — только они;
/// - иначе, если есть degraded-кандидаты с измеренным проходом — только они;
/// - иначе, если часть манифеста измерена, — неизмеренные стратегии;
/// - иначе — пусто (`None`).
///
/// Результат удалённой стратегии не создаёт ни успех, ни degraded-кандидата,
/// ни сам факт измерения манифеста.
///
/// Ранжирование среди кандидатов:
/// 1. провалившие тест отбрасываются;
/// 2. измеренная доля успешных HTTP-проб шагами по 5 процентных пунктов;
/// 3. внутри близкого результата — совпадение ASN, затем региона;
/// 4. точная доля проб и счёт тестера;
/// 5. меньший `priority`, затем меньшая `latency_ms`.
pub fn choose(
    manifest: &Manifest,
    provider: Option<&ProviderInfo>,
    region: Option<&str>,
    results: &[TestOutcome],
) -> Option<StrategyId> {
    let outcomes_by_id: HashMap<&str, &TestOutcome> = results
        .iter()
        .map(|outcome| (outcome.strategy_id.as_str(), outcome))
        .collect();

    // Stale-результат удалённой стратегии не должен влиять на выбор:
    // все три флага считаются только по стратегиям текущего манифеста.
    let has_manifest_results = manifest
        .strategies
        .iter()
        .any(|preset| outcomes_by_id.contains_key(preset.id.as_str()));
    let has_success = manifest
        .strategies
        .iter()
        .filter_map(|preset| outcomes_by_id.get(preset.id.as_str()).copied())
        .any(outcome_is_confirmed);
    let has_degraded = manifest
        .strategies
        .iter()
        .filter_map(|preset| outcomes_by_id.get(preset.id.as_str()).copied())
        .any(outcome_is_degraded);

    let mut candidates: Vec<Candidate<'_>> = manifest
        .strategies
        .iter()
        .filter_map(|preset| {
            let outcome = outcomes_by_id.get(preset.id.as_str()).copied();
            let failed = outcome.is_some_and(outcome_is_failed);
            if failed {
                return None;
            }

            let is_candidate = if has_success {
                outcome.is_some_and(outcome_is_confirmed)
            } else if has_degraded {
                outcome.is_some_and(outcome_is_degraded)
            } else if !has_manifest_results {
                false
            } else {
                outcome.is_none()
            };
            if !is_candidate {
                return None;
            }

            let asn_match = provider.is_some_and(|info| {
                preset
                    .provider_asns
                    .iter()
                    .any(|asn| asn_eq(asn, &info.asn))
            });

            let preset_region_match = region.is_some_and(|target| {
                preset
                    .regions
                    .iter()
                    .any(|candidate| region_eq(candidate, target))
            });
            // Регион из справочника провайдера — только для пресетов, связанных
            // с этим ASN (или проверенных в его регионах). Иначе бонус получили
            // бы все стратегии и регион перестал бы влиять на выбор.
            let provider_region_match = provider.is_some_and(|info| {
                manifest.providers.iter().any(|tag| {
                    if !asn_eq(&tag.asn, &info.asn) {
                        return false;
                    }
                    let tag_matches = region.is_some_and(|target| {
                        tag.regions
                            .iter()
                            .any(|candidate| region_eq(candidate, target))
                    });
                    tag_matches
                        && (preset
                            .provider_asns
                            .iter()
                            .any(|asn| asn_eq(asn, &info.asn))
                            || preset.regions.iter().any(|candidate| {
                                tag.regions
                                    .iter()
                                    .any(|tag_region| region_eq(candidate, tag_region))
                            }))
                })
            });

            Some(Candidate {
                tier: outcome_tier(outcome),
                id: preset.id.as_str(),
                priority: i64::from(preset.priority),
                latency_ms: outcome.map(|item| item.latency_ms),
                test_bucket: outcome.map_or(0, TestOutcome::http_rate_bucket),
                test_rate: outcome.map_or(0, TestOutcome::http_rate_permille),
                test_score: outcome.map_or(0, |item| i64::from(item.score)),
                asn_match,
                region_match: preset_region_match || provider_region_match,
            })
        })
        .collect();

    candidates.sort_by(|a, b| a.rank_cmp(b));
    candidates.first().map(|candidate| candidate.id.to_string())
}

/// Единые предикаты достоверности для auto-pick и watchdog: все они
/// делегируют в `TestOutcome::verdict`, чтобы daemon, watchdog и UI не
/// расходились. `ok=true` вместе с `degraded_reason` — degraded-кандидат,
/// а `ok=false` вместе с `degraded_reason` — failed, а не кандидат.
pub(crate) fn outcome_is_confirmed(outcome: &TestOutcome) -> bool {
    outcome.is_confirmed()
}

pub(crate) fn outcome_is_degraded(outcome: &TestOutcome) -> bool {
    outcome.is_degraded()
}

/// Для отбора кандидатов invalid и failed одинаково исключаются; различие
/// между ними сохраняет сам `OutcomeVerdict` для подписей и диагностики.
pub(crate) fn outcome_is_failed(outcome: &TestOutcome) -> bool {
    outcome.is_failed() || outcome.is_invalid()
}

/// Общий порядок достоверности результата для auto-pick и watchdog.
pub(crate) fn outcome_tier(outcome: Option<&TestOutcome>) -> i64 {
    TestOutcome::tier_for(outcome)
}

#[derive(Debug, Clone, Copy)]
struct Candidate<'a> {
    /// 3 — подтверждённый успех, 2 — degraded, 1 — без измерения, 0 — invalid/failed.
    tier: i64,
    id: &'a str,
    priority: i64,
    latency_ms: Option<u64>,
    test_bucket: i64,
    test_rate: i64,
    test_score: i64,
    asn_match: bool,
    region_match: bool,
}

impl Candidate<'_> {
    /// Порядок предпочтения: `Less` означает, что `self` должен идти раньше.
    fn rank_cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .tier
            .cmp(&self.tier)
            .then_with(|| other.test_bucket.cmp(&self.test_bucket))
            .then_with(|| other.asn_match.cmp(&self.asn_match))
            .then_with(|| other.region_match.cmp(&self.region_match))
            .then_with(|| other.test_rate.cmp(&self.test_rate))
            .then_with(|| other.test_score.cmp(&self.test_score))
            .then_with(|| self.cmp_tiebreak(other))
    }

    fn cmp_tiebreak(&self, other: &Self) -> std::cmp::Ordering {
        self.priority
            .cmp(&other.priority)
            .then_with(|| latency_cmp(self.latency_ms, other.latency_ms))
            .then_with(|| self.id.cmp(other.id))
    }
}

fn latency_cmp(a: Option<u64>, b: Option<u64>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(left), Some(right)) => left.cmp(&right),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

pub(crate) fn asn_eq(left: &str, right: &str) -> bool {
    if left.trim().is_empty() || right.trim().is_empty() {
        return false;
    }
    normalize_asn(left) == normalize_asn(right)
}

fn normalize_asn(value: &str) -> String {
    let trimmed = value.trim();
    let digits: String = trimmed.chars().filter(|ch| ch.is_ascii_digit()).collect();
    if digits.is_empty() {
        trimmed.to_ascii_uppercase()
    } else {
        format!("AS{digits}")
    }
}

pub(crate) fn region_eq(left: &str, right: &str) -> bool {
    let left_norm = normalize_region(left);
    let right_norm = normalize_region(right);
    if left_norm.is_empty() || right_norm.is_empty() {
        return false;
    }
    if left_norm == right_norm {
        return true;
    }

    let left_keys = region_keys(&left_norm);
    let right_keys = region_keys(&right_norm);
    left_keys
        .iter()
        .any(|key| right_keys.iter().any(|other| key == other))
}

fn normalize_region(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut prev_space = false;
    for ch in value.trim().chars() {
        let mapped = if ch.is_alphanumeric() {
            ch.to_ascii_lowercase()
        } else {
            ' '
        };
        if mapped == ' ' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(mapped);
            prev_space = false;
        }
    }
    out.trim().to_string()
}

fn region_keys(normalized: &str) -> Vec<&'static str> {
    let compact: String = normalized
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect();
    let mut keys: Vec<&'static str> = Vec::new();

    for group in REGION_SYNONYMS {
        let matches = group.iter().any(|alias| {
            let alias_norm = normalize_region(alias);
            let alias_compact: String = alias_norm
                .chars()
                .filter(|ch| ch.is_ascii_alphanumeric())
                .collect();
            alias_norm == normalized
                || alias_compact == compact
                || (!alias_compact.is_empty()
                    && compact.starts_with(&alias_compact)
                    && compact.len() <= alias_compact.len() + 3)
                || (!compact.is_empty()
                    && alias_compact.starts_with(&compact)
                    && alias_compact.len() <= compact.len() + 3)
        });
        if matches {
            keys.push(group[0]);
        }
    }

    if keys.is_empty() {
        // Fallback: allow direct compact starts_with for unknown regions/codes.
        // Represented as no canonical key; caller handles direct equality above.
    }
    keys
}

const REGION_SYNONYMS: &[&[&str]] = &[
    &["moscow", "msk", "mow", "moskva", "москва", "мск"],
    &[
        "spb",
        "spb.",
        "saint petersburg",
        "st petersburg",
        "petersburg",
        "led",
        "спб",
        "санкт петербург",
        "питер",
    ],
    &["novosibirsk", "nsk", "новосибирск", "нск"],
    &[
        "ekaterinburg",
        "yekaterinburg",
        "svx",
        "ekb",
        "екатеринбург",
        "екб",
    ],
    &["kazan", "kaz", "казань"],
    &["nizhny novgorod", "nn", "nnov", "нижний новгород"],
    &["samara", "куйбышев", "самара"],
    &["rostov", "rostov on don", "rnd", "ростов", "ростов на дону"],
    &["ufa", "уфа"],
    &["krasnodar", "krd", "краснодар"],
    &["voronezh", "vrn", "воронеж"],
    &["perm", "пермь"],
    &["volgograd", "vgg", "волгоград"],
];

#[cfg(test)]
mod tests {
    use super::*;
    use shared::manifest::{ProviderTag, StrategyPreset};

    fn preset(id: &str, priority: i32, asns: &[&str], regions: &[&str]) -> StrategyPreset {
        StrategyPreset {
            id: id.to_string(),
            title: id.to_string(),
            description: String::new(),
            args: Vec::new(),
            provider_asns: asns.iter().map(|s| (*s).to_string()).collect(),
            regions: regions.iter().map(|s| (*s).to_string()).collect(),
            priority,
        }
    }

    fn manifest(strategies: Vec<StrategyPreset>, providers: Vec<ProviderTag>) -> Manifest {
        Manifest {
            version: 1,
            rules_version: "test".to_string(),
            services: Vec::new(),
            strategies,
            providers,
            anticheat_processes: Vec::new(),
            ui_controls: Vec::new(),
            public_key: String::new(),
        }
    }

    fn provider(asn: &str) -> ProviderInfo {
        ProviderInfo {
            asn: asn.to_string(),
            name: "Test".to_string(),
        }
    }

    fn outcome(id: &str, ok: bool, latency_ms: u64) -> TestOutcome {
        outcome_scored(id, ok, latency_ms, 0, 0, 0)
    }

    fn outcome_scored(
        id: &str,
        ok: bool,
        latency_ms: u64,
        http_ok: u32,
        http_total: u32,
        score: i32,
    ) -> TestOutcome {
        TestOutcome {
            strategy_id: id.to_string(),
            ok,
            latency_ms,
            bytes_received: if ok { 32768 } else { 0 },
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

    #[test]
    fn measured_strength_beats_asn_recommendation() {
        let manifest = manifest(
            vec![
                preset("recommended", 1, &["AS12389"], &["MOW"]),
                preset("strong", 20, &[], &[]),
            ],
            vec![],
        );
        let results = vec![
            outcome_scored("recommended", true, 20, 20, 144, 140),
            outcome_scored("strong", true, 300, 70, 144, 480),
        ];
        let picked = choose(&manifest, Some(&provider("AS12389")), Some("MOW"), &results);
        assert_eq!(picked.as_deref(), Some("strong"));
    }

    #[test]
    fn asn_recommendation_breaks_a_near_tie() {
        let manifest = manifest(
            vec![
                preset("recommended", 10, &["AS12389"], &[]),
                preset("slightly_ahead", 1, &[], &[]),
            ],
            vec![],
        );
        // 41,7% против 43,8%: разница внутри одного пятипроцентного шага.
        let results = vec![
            outcome_scored("recommended", true, 100, 60, 144, 400),
            outcome_scored("slightly_ahead", true, 50, 63, 144, 420),
        ];
        let picked = choose(&manifest, Some(&provider("AS12389")), None, &results);
        assert_eq!(picked.as_deref(), Some("recommended"));
    }

    #[test]
    fn asn_and_region_win_on_equal_latency() {
        let manifest = manifest(
            vec![
                preset("a", 1, &["AS12389"], &["MOW"]),
                preset("b", 1, &[], &[]),
            ],
            vec![ProviderTag {
                asn: "AS12389".to_string(),
                name: "Rostelecom".to_string(),
                regions: vec!["Moscow".to_string()],
            }],
        );
        let results = vec![outcome("a", true, 100), outcome("b", true, 100)];
        let picked = choose(
            &manifest,
            Some(&provider("AS12389")),
            Some("Москва"),
            &results,
        );
        assert_eq!(picked.as_deref(), Some("a"));
    }

    #[test]
    fn failed_preset_is_not_selected_even_if_asn_recommended() {
        let manifest = manifest(
            vec![
                preset("bad", 1, &["AS12389"], &["MOW"]),
                preset("good", 10, &[], &[]),
            ],
            vec![],
        );
        let results = vec![outcome("bad", false, 10), outcome("good", true, 500)];
        let picked = choose(&manifest, Some(&provider("AS12389")), Some("MOW"), &results);
        assert_eq!(picked.as_deref(), Some("good"));
    }

    #[test]
    fn no_data_selects_fastest_successful() {
        let manifest = manifest(
            vec![preset("slow", 1, &[], &[]), preset("fast", 1, &[], &[])],
            vec![],
        );
        let results = vec![outcome("slow", true, 300), outcome("fast", true, 50)];
        let picked = choose(&manifest, None, None, &results);
        assert_eq!(picked.as_deref(), Some("fast"));
    }

    fn degraded_outcome(id: &str, latency_ms: u64, http_ok: u32) -> TestOutcome {
        // Degraded-кандидат — измеренный проход с оговоркой достоверности.
        let mut outcome = outcome_scored(id, true, latency_ms, http_ok, 144, 400);
        outcome.degraded_reason = Some("baseline without bypass was not measured".to_string());
        outcome
    }

    #[test]
    fn degraded_result_is_only_a_tentative_candidate() {
        let manifest = manifest(
            vec![
                preset("degraded", 10, &[], &[]),
                preset("failed", 1, &[], &[]),
            ],
            vec![],
        );
        let results = vec![
            degraded_outcome("degraded", 100, 80),
            outcome("failed", false, 10),
        ];
        let picked = choose(&manifest, None, None, &results);
        assert_eq!(picked.as_deref(), Some("degraded"));
    }

    #[test]
    fn confirmed_success_beats_stronger_degraded_result() {
        let manifest = manifest(
            vec![
                preset("degraded", 1, &[], &[]),
                preset("confirmed", 20, &[], &[]),
            ],
            vec![],
        );
        let results = vec![
            degraded_outcome("degraded", 10, 140),
            outcome_scored("confirmed", true, 500, 30, 144, 100),
        ];
        let picked = choose(&manifest, None, None, &results);
        assert_eq!(picked.as_deref(), Some("confirmed"));
    }

    #[test]
    fn ok_with_degraded_reason_is_degraded_not_confirmed_or_failed() {
        let manifest = manifest(
            vec![
                preset("degraded-ok", 1, &[], &[]),
                preset("confirmed", 20, &[], &[]),
                preset("failed", 2, &[], &[]),
            ],
            vec![],
        );
        let mut degraded_ok = degraded_outcome("degraded-ok", 10, 140);
        degraded_ok.ok = true;
        assert!(outcome_is_degraded(&degraded_ok));
        assert!(!outcome_is_confirmed(&degraded_ok));
        assert!(!outcome_is_failed(&degraded_ok));
        assert_eq!(outcome_tier(Some(&degraded_ok)), 2);

        let results = vec![
            degraded_ok.clone(),
            outcome_scored("confirmed", true, 500, 30, 144, 100),
            outcome("failed", false, 10),
        ];
        assert_eq!(
            choose(&manifest, None, None, &results).as_deref(),
            Some("confirmed")
        );

        let tentative = vec![degraded_ok, outcome("failed", false, 10)];
        assert_eq!(
            choose(&manifest, None, None, &tentative).as_deref(),
            Some("degraded-ok")
        );
    }

    #[test]
    fn verdict_matrix_ignores_stale_and_degraded_failures() {
        let manifest = manifest(
            vec![
                preset("degraded-failed", 1, &[], &[]),
                preset("unmeasured", 10, &[], &[]),
            ],
            vec![],
        );
        let mut degraded_failed = degraded_outcome("degraded-failed", 10, 140);
        degraded_failed.ok = false;
        assert!(outcome_is_failed(&degraded_failed));
        assert!(!outcome_is_degraded(&degraded_failed));
        assert_eq!(outcome_tier(Some(&degraded_failed)), 0);
        assert_eq!(outcome_tier(None), 1);
        assert_eq!(
            choose(&manifest, None, None, &[degraded_failed]).as_deref(),
            Some("unmeasured")
        );

        // Подтверждённый или degraded результат удалённой стратегии не
        // блокирует неизмеренную стратегию текущего манифеста.
        let stale = vec![
            outcome("deleted", true, 10),
            outcome("degraded-failed", false, 10),
        ];
        assert_eq!(
            choose(&manifest, None, None, &stale).as_deref(),
            Some("unmeasured")
        );
        assert_eq!(
            choose(
                &manifest,
                None,
                None,
                &[degraded_outcome("deleted", 10, 140)]
            ),
            None
        );

        let mut invalid = outcome("degraded-failed", true, 10);
        invalid.invalid_reason = Some("capture isolation was not proved".to_string());
        assert!(outcome_is_failed(&invalid));
        assert_eq!(outcome_tier(Some(&invalid)), 0);
        assert_eq!(
            choose(&manifest, None, None, &[invalid]).as_deref(),
            Some("unmeasured")
        );
    }

    #[test]
    fn region_synonyms_match() {
        assert!(region_eq("MOW", "Moscow"));
        assert!(region_eq("Москва", "msk"));
        assert!(region_eq("Saint Petersburg", "SPB"));
        assert!(!region_eq("MOW", "SPB"));
    }
}
