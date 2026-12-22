//! Фоновый Watchdog (самолечение): короткая TLS-проба активной стратегии;
//! при нескольких подряд сбоях переключается на лучшую резервную стратегию.
//!
//! Интервал и порог настраиваются из GUI и сохраняются в `watchdog.json`.
//! Резервные стратегии упорядочиваются по последним результатам теста и
//! рекомендациям для ASN, а не только по `priority`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use shared::{Manifest, Strategy, StrategyId, TestOutcome, WatchdogConfig};

use crate::auto_pick::{asn_eq, region_eq};
use crate::error::{DaemonError, Result};
use crate::paths;
use crate::tester::{ResolvedTarget, StrategyTester};

/// Имя файла настроек в ProgramData.
pub const CONFIG_FILE: &str = "watchdog.json";

/// Путь к настройкам самолечения.
pub fn config_path() -> Result<PathBuf> {
    Ok(paths::data_dir()?.join(CONFIG_FILE))
}

/// Загружает настройки; при отсутствии/битом файле — рекомендованные значения.
pub fn load_config() -> Result<WatchdogConfig> {
    let path = config_path()?;
    if !path.exists() {
        return Ok(WatchdogConfig::default());
    }
    let bytes = std::fs::read(&path)?;
    let cfg: WatchdogConfig = serde_json::from_slice(&bytes)
        .map_err(|e| DaemonError::Manifest(format!("watchdog.json: {e}")))?;
    Ok(cfg.clamped())
}

/// Сохраняет настройки через уникальный tmp + rename (без окна без файла).
pub fn save_config(cfg: &WatchdogConfig) -> Result<()> {
    let cfg = cfg.clamped();
    let path = config_path()?;
    let bytes = serde_json::to_vec_pretty(&cfg)?;
    crate::atomic_write::write(&path, &bytes)
}

/// Одна цель для быстрой проверки: обычный HTTPS. Медиа-цель нужна только
/// полному тесту (32 КБ за 2 с давали бы ложные провалы на медленном канале).
pub fn quick_targets(all: &[ResolvedTarget]) -> Vec<ResolvedTarget> {
    all.iter()
        .find(|target| !target.media)
        .or_else(|| all.first())
        .cloned()
        .into_iter()
        .collect()
}

/// Резервные стратегии в порядке предпочтения:
/// сначала по тем же tiers достоверности, что и автоподбор (подтверждённый
/// успех, degraded, без измерения, invalid/failed), затем по измеренной силе
/// шагами по 5 процентных пунктов, внутри близкого результата —
/// рекомендованные для ASN и региона, дальше точная доля проб, счёт,
/// приоритет и задержка.
pub fn ranked_fallbacks(
    manifest: &Manifest,
    active_id: &str,
    provider_asn: Option<&str>,
    provider_region: Option<&str>,
    results: &[TestOutcome],
) -> Vec<StrategyId> {
    let last: HashMap<&str, &TestOutcome> = results
        .iter()
        .map(|outcome| (outcome.strategy_id.as_str(), outcome))
        .collect();

    let mut candidates: Vec<_> = manifest
        .strategies
        .iter()
        .filter(|preset| preset.id != active_id)
        .collect();

    candidates.sort_by_key(|preset| {
        let outcome = last.get(preset.id.as_str()).copied();
        let tier = watchdog_tier(outcome);
        let asn_match = provider_asn.is_some_and(|asn| {
            preset
                .provider_asns
                .iter()
                .any(|candidate| asn_eq(candidate, asn))
        });
        let region_match = provider_region.is_some_and(|region| {
            preset
                .regions
                .iter()
                .any(|candidate| region_eq(candidate, region))
                || manifest.providers.iter().any(|tag| {
                    provider_asn.is_some_and(|asn| asn_eq(&tag.asn, asn))
                        && tag
                            .regions
                            .iter()
                            .any(|candidate| region_eq(candidate, region))
                        && (asn_match
                            || preset.regions.iter().any(|candidate| {
                                tag.regions
                                    .iter()
                                    .any(|tag_region| region_eq(candidate, tag_region))
                            }))
                })
        });
        (
            -tier,
            -outcome.map_or(0, TestOutcome::http_rate_bucket),
            !asn_match,
            !region_match,
            -outcome.map_or(0, TestOutcome::http_rate_permille),
            -outcome.map_or(0, |item| i64::from(item.score)),
            preset.priority,
            outcome.is_none(),
            outcome.map_or(u64::MAX, |item| item.latency_ms),
        )
    });

    candidates
        .into_iter()
        .map(|preset| preset.id.clone())
        .collect()
}

/// Порядок достоверности именно для аварийного резерва watchdog.
///
/// Автоподбор остаётся строгим и не поднимает неподтверждённый скрининг
/// выше неизмеренных стратегий. Watchdog работает в другой ситуации:
/// активная стратегия уже перестала отвечать, поэтому кандидат быстрой
/// проверки с успешными HTTP-пробами полезнее полностью неизмеренной
/// стратегии. Подтверждённые и degraded-результаты всё равно идут раньше,
/// а неподтверждённый результат без единой успешной пробы остаётся внизу
/// вместе с провалами и невалидными измерениями.
fn watchdog_tier(outcome: Option<&TestOutcome>) -> i64 {
    match outcome {
        Some(outcome) if outcome.is_confirmed() => 4,
        Some(outcome) if outcome.is_degraded() => 3,
        Some(outcome)
            if !outcome.ok
                && outcome.invalid_reason.is_none()
                && outcome.degraded_reason.is_some()
                && outcome.http_ok > 0 =>
        {
            2
        }
        None => 1,
        Some(_) => 0,
    }
}

/// Состояние watchdog для одной активной стратегии.
#[derive(Debug)]
pub struct Watchdog {
    /// Счётчик подряд сбойных проверок.
    consecutive_failures: u32,
    /// Резервные стратегии в порядке предпочтения.
    fallbacks: Vec<StrategyId>,
    /// Индекс последней предложенной резервной (для round-robin).
    /// -1 = начать с `fallbacks[0]`.
    next_fallback: i32,
    /// Текущие настройки.
    config: WatchdogConfig,
    /// Время последнего переключения — защита от частого перескакивания.
    last_switch: Option<Instant>,
}

impl Watchdog {
    pub fn new(config: WatchdogConfig, fallbacks: Vec<StrategyId>) -> Self {
        Self {
            consecutive_failures: 0,
            fallbacks,
            next_fallback: -1,
            config: config.clamped(),
            last_switch: None,
        }
    }

    /// Применяет новые настройки без перезапуска фоновой задачи.
    /// Счётчик сбрасывается только при включении после выключения.
    pub fn set_config(&mut self, config: WatchdogConfig) {
        let was_enabled = self.config.enabled;
        self.config = config.clamped();
        if !was_enabled && self.config.enabled {
            self.consecutive_failures = 0;
        }
    }

    /// Сбрасывает серию провалов: пауза, тест или смена активной стратегии.
    pub fn reset_failures(&mut self) {
        self.consecutive_failures = 0;
        self.next_fallback = -1;
    }

    /// Полный сброс после античит-паузы: убирает и серию провалов, и кулдаун,
    /// которые успела накопить уже начатая перед паузой проверка.
    pub fn reset_after_pause(&mut self) {
        self.consecutive_failures = 0;
        self.next_fallback = -1;
        self.last_switch = None;
    }

    /// Обновляет список резервных стратегий (после теста или смены манифеста).
    /// Счётчик и round-robin сбрасываются только если список действительно изменился.
    pub fn set_fallbacks(&mut self, fallbacks: Vec<StrategyId>) {
        if self.fallbacks != fallbacks {
            self.fallbacks = fallbacks;
            self.consecutive_failures = 0;
            self.next_fallback = -1;
        }
    }

    pub fn fallbacks(&self) -> &[StrategyId] {
        &self.fallbacks
    }

    /// Недавно ли было переключение (анти-flapping).
    pub fn in_cooldown(&self) -> bool {
        self.last_switch
            .is_some_and(|at| at.elapsed() < Duration::from_secs(self.config.check_interval_secs))
    }

    /// Следующая резервная стратегия (round-robin). Возвращает None, если кандидатов нет.
    fn next_fallback(&mut self) -> Option<StrategyId> {
        if self.fallbacks.is_empty() {
            return None;
        }
        self.next_fallback = (self.next_fallback + 1).rem_euclid(self.fallbacks.len() as i32);
        Some(self.fallbacks[self.next_fallback as usize].clone())
    }

    /// Одна быстрая проверка активной стратегии через работающий winws.
    ///
    /// Возвращает `Some(next)`, если пора переключиться на резервную стратегию.
    pub async fn check(
        &mut self,
        tester: &StrategyTester,
        active: &Strategy,
        targets: &[ResolvedTarget],
        cancel: &tokio::sync::watch::Receiver<bool>,
    ) -> Result<Option<StrategyId>> {
        let outcome = tester
            .quick_check(active.id.as_str(), targets, cancel)
            .await;

        // Отмена (остановка службы/теста) — не сбой стратегии.
        if *cancel.borrow() {
            return Ok(None);
        }

        if targets.is_empty() {
            // Проблема с DNS/резолвингом, а не с обходом: переключать нечего.
            return Ok(None);
        }

        if outcome.ok {
            self.consecutive_failures = 0;
            return Ok(None);
        }

        self.consecutive_failures += 1;
        tracing::warn!(
            strategy = active.id.as_str(),
            failures = self.consecutive_failures,
            threshold = self.config.fail_threshold,
            note = outcome.note.as_deref().unwrap_or(""),
            "watchdog: strategy check failed"
        );

        if self.consecutive_failures >= self.config.fail_threshold {
            self.consecutive_failures = 0;
            if let Some(next) = self.next_fallback() {
                self.last_switch = Some(Instant::now());
                return Ok(Some(next));
            }
        }

        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_and_defaults() {
        let cfg = WatchdogConfig::default();
        assert!(cfg.enabled);
        assert_eq!(cfg.check_interval_secs, 2);
        assert_eq!(cfg.fail_threshold, 2);

        let json = serde_json::to_string(&cfg).unwrap();
        let back: WatchdogConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, back);
    }

    #[test]
    fn quick_targets_prefer_plain_https() {
        let media_only = vec![ResolvedTarget {
            ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            host: "media.example".into(),
            port: 443,
            path: "/video".into(),
            media: true,
        }];
        assert_eq!(quick_targets(&media_only)[0].host, "media.example");

        let targets = vec![
            ResolvedTarget {
                ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                host: "media.example".into(),
                port: 443,
                path: "/video".into(),
                media: true,
            },
            ResolvedTarget {
                ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                host: "a.example".into(),
                port: 443,
                path: "/".into(),
                media: false,
            },
        ];
        let quick = quick_targets(&targets);
        assert_eq!(quick.len(), 1);
        assert_eq!(quick[0].host, "a.example");
        assert!(quick_targets(&[]).is_empty());
    }

    #[test]
    fn fallbacks_prefer_working_and_recommended() {
        let manifest: Manifest =
            serde_json::from_str(include_str!("../../../assets/manifest.json")).unwrap();
        let active = manifest
            .strategies
            .first()
            .map(|preset| preset.id.clone())
            .unwrap();
        let recommended = manifest
            .strategies
            .iter()
            .find(|preset| !preset.provider_asns.is_empty())
            .map(|preset| preset.id.clone())
            .unwrap();
        let asn = manifest
            .strategies
            .iter()
            .find(|preset| preset.id == recommended)
            .and_then(|preset| preset.provider_asns.first().cloned())
            .unwrap();

        let results = manifest
            .strategies
            .iter()
            .map(|preset| TestOutcome {
                strategy_id: preset.id.clone(),
                ok: preset.id != recommended,
                latency_ms: 100,
                bytes_received: 1024,
                http_ok: 0,
                http_total: 0,
                score: 0,
                quic_ok: None,
                note: None,
                invalid_reason: None,
                degraded_reason: None,
                groups: Vec::new(),
            })
            .collect::<Vec<_>>();

        // Рекомендованная для ASN стратегия помечена как провалившая — она должна
        // уйти в конец, даже несмотря на рекомендацию.
        let ranked = ranked_fallbacks(&manifest, &active, Some(&asn), None, &results);
        assert!(!ranked.contains(&active));
        assert_eq!(ranked.last(), Some(&recommended));

        let results_ok = results
            .into_iter()
            .map(|mut outcome| {
                outcome.ok = true;
                outcome
            })
            .collect::<Vec<_>>();
        let ranked_ok = ranked_fallbacks(&manifest, &active, Some(&asn), None, &results_ok);
        assert_eq!(ranked_ok.first(), Some(&recommended));
    }

    #[test]
    fn fallbacks_use_confirmed_degraded_quick_unmeasured_failed_tiers() {
        let manifest: Manifest =
            serde_json::from_str(include_str!("../../../assets/manifest.json")).unwrap();
        let ids = manifest
            .strategies
            .iter()
            .take(7)
            .map(|preset| preset.id.clone())
            .collect::<Vec<_>>();
        let active = ids[0].clone();
        let confirmed = ids[1].clone();
        let degraded = ids[2].clone();
        let quick = ids[3].clone();
        let unmeasured = ids[4].clone();
        let failed = ids[5].clone();
        let invalid = ids[6].clone();

        let outcome = |id: &str, ok: bool, score: i32| TestOutcome {
            strategy_id: id.to_string(),
            ok,
            latency_ms: 10,
            bytes_received: 1024,
            http_ok: if ok { 1 } else { 0 },
            http_total: 144,
            score,
            quic_ok: None,
            note: None,
            invalid_reason: None,
            degraded_reason: None,
            groups: Vec::new(),
        };
        // ok=true не отменяет degraded_reason: tier обязан остаться degraded.
        let mut degraded_outcome = outcome(&degraded, true, 1000);
        degraded_outcome.http_ok = 144;
        degraded_outcome.degraded_reason =
            Some("baseline without bypass was not measured".to_string());
        // Кандидат быстрой проверки: успешные пробы есть, но полного
        // подтверждения нет. Для watchdog он полезнее неизмеренной стратегии,
        // хотя автоподбор такой результат выше неизмеренных не поднимает.
        let mut quick_outcome = outcome(&quick, false, 500);
        quick_outcome.http_ok = 6;
        quick_outcome.http_total = 20;
        quick_outcome.degraded_reason =
            Some("screening measurement was not sequentially confirmed".to_string());
        let mut failed_outcome = outcome(&failed, false, 1000);
        failed_outcome.http_ok = 144;
        let mut invalid_outcome = outcome(&invalid, true, 1000);
        invalid_outcome.http_ok = 144;
        invalid_outcome.invalid_reason = Some("winws did not start".to_string());

        let results = vec![
            outcome(&confirmed, true, 1),
            degraded_outcome,
            quick_outcome,
            failed_outcome,
            invalid_outcome,
        ];
        let ranked = ranked_fallbacks(&manifest, &active, None, None, &results);
        let position = |id: &String| ranked.iter().position(|candidate| candidate == id).unwrap();

        assert_eq!(ranked.first(), Some(&confirmed));
        assert_eq!(ranked.get(1), Some(&degraded));
        assert_eq!(ranked.get(2), Some(&quick));
        assert!(position(&quick) < position(&unmeasured));
        assert!(position(&unmeasured) < position(&failed));
        assert!(position(&unmeasured) < position(&invalid));
        assert!(position(&failed) >= ranked.len() - 2);
        assert!(position(&invalid) >= ranked.len() - 2);
    }
}
