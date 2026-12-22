//! Стратегии обхода: пресет <-> идентификатор, диапазоны локальных портов
//! параллельного теста, результаты тестов и статусы.

use serde::{Deserialize, Serialize};

/// Идентификатор стратегии из манифеста.
pub type StrategyId = String;

/// Статус обхода, отображаемый в gui.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrategyStatus {
    /// Обход не запущен.
    Stopped,
    /// Запущен на активной стратегии.
    Running,
    /// Пауза (античит или вручную).
    Paused,
    /// Идет тест стратегий.
    Testing,
}

/// Группа целей адаптивного микса.
///
/// Классификация выполняется по хосту цели в daemon; неизвестные хосты
/// относятся к `General`. Отсутствие группы в результате означает только,
/// что для неё не было HTTP-проб, а не провал группы.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestGroup {
    YoutubeGoogle,
    Discord,
    General,
}

impl TestGroup {
    pub const ALL: [Self; 3] = [Self::YoutubeGoogle, Self::Discord, Self::General];
}

/// HTTP-результат одной группы целей внутри измерения стратегии.
///
/// Достоверность группы не может быть выше достоверности всего измерения:
/// `invalid_reason` и `degraded_reason` здесь повторяют ограничения всего
/// прогона (включая скрининг и быструю проверку), поэтому подтверждённой
/// группа становится только при измеренном проходе без этих причин.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupTestOutcome {
    pub group: TestGroup,
    pub ok: bool,
    #[serde(default)]
    pub http_ok: u32,
    #[serde(default)]
    pub http_total: u32,
    #[serde(default)]
    pub score: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub better_than_baseline: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded_reason: Option<String>,
}

/// Результат проверки одной стратегии в тестере.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestOutcome {
    /// Какая стратегия проверялась.
    pub strategy_id: StrategyId,
    /// Прошла ли проверку (32 КБ скачаны, RST не прилетел).
    pub ok: bool,
    /// Задержка до ответа сервера.
    pub latency_ms: u64,
    /// Скачано байт за тест (цель — 32768 для медиа).
    pub bytes_received: u64,
    /// Успешные HTTP-пробы нативного тестера; 0 у старых и быстрых проверок.
    #[serde(default)]
    pub http_ok: u32,
    /// Всего HTTP-проб; 0 означает, что измеренного счёта нет.
    #[serde(default)]
    pub http_total: u32,
    /// Счёт тестера с учётом standard/DPI/ping.
    #[serde(default)]
    pub score: i32,
    /// Прошел ли QUIC/UDP (HTTP/3) тест: `Some(true/false)` или `None`, если не проверялся.
    pub quic_ok: Option<bool>,
    /// Заметка для UI (причина провала и т.п.).
    pub note: Option<String>,
    /// Причина, по которой сам тест невалиден и счёт не измерялся.
    /// `None` у честно измеренных результатов и быстрых проверок watchdog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_reason: Option<String>,
    /// Почему измерение нельзя считать полноценно подтверждённым: нет baseline
    /// или winws2 не дал сигнал готовности захвата. Такой результат не является
    /// сильным `ok`, но может быть осторожным кандидатом автоподбора.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded_reason: Option<String>,
    /// Разбивка тех же HTTP-проб по группам целей. Пустой вектор у старых
    /// результатов и быстрых проверок без группового измерения; поле не
    /// сериализуется, чтобы старый JSON оставался прежним.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<GroupTestOutcome>,
}

/// Единый вердикт достоверности результата теста для daemon и UI.
///
/// `ok` означает только измеренный проход. Подтверждённым он становится
/// лишь без `invalid_reason` и `degraded_reason`; `ok=true` вместе с
/// `degraded_reason` — осторожный degraded-кандидат, а `ok=false` вместе с
/// `degraded_reason` — измеренный провал в неполном измерении, а не кандидат.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeVerdict {
    /// Измеренный проход без оговорок достоверности.
    Confirmed,
    /// Измеренный проход, достоверность которого не доказана полностью.
    Degraded,
    /// Измеренный провал, включая неполное измерение с `degraded_reason`.
    Failed,
    /// Измерение невалидно: счёт нельзя считать результатом стратегии.
    Invalid,
}

impl GroupTestOutcome {
    /// Тот же вердикт достоверности, что и у суммарного результата.
    pub fn verdict(&self) -> OutcomeVerdict {
        if self.invalid_reason.is_some() {
            OutcomeVerdict::Invalid
        } else if self.ok && self.degraded_reason.is_some() {
            OutcomeVerdict::Degraded
        } else if self.ok {
            OutcomeVerdict::Confirmed
        } else {
            OutcomeVerdict::Failed
        }
    }

    pub fn is_confirmed(&self) -> bool {
        self.verdict() == OutcomeVerdict::Confirmed
    }

    pub fn is_degraded(&self) -> bool {
        self.verdict() == OutcomeVerdict::Degraded
    }

    pub fn is_failed(&self) -> bool {
        self.verdict() == OutcomeVerdict::Failed
    }

    pub fn is_invalid(&self) -> bool {
        self.verdict() == OutcomeVerdict::Invalid
    }
}

impl TestOutcome {
    /// Классифицирует результат по одному правилу для auto-pick, watchdog,
    /// конверсии в daemon и зеркальных предикатов UI.
    pub fn verdict(&self) -> OutcomeVerdict {
        if self.invalid_reason.is_some() {
            OutcomeVerdict::Invalid
        } else if self.ok && self.degraded_reason.is_some() {
            OutcomeVerdict::Degraded
        } else if self.ok {
            OutcomeVerdict::Confirmed
        } else {
            OutcomeVerdict::Failed
        }
    }

    pub fn is_confirmed(&self) -> bool {
        self.verdict() == OutcomeVerdict::Confirmed
    }

    /// Только degraded-кандидат с измеренным проходом, не degraded-провал.
    pub fn is_degraded(&self) -> bool {
        self.verdict() == OutcomeVerdict::Degraded
    }

    pub fn is_failed(&self) -> bool {
        self.verdict() == OutcomeVerdict::Failed
    }

    pub fn is_invalid(&self) -> bool {
        self.verdict() == OutcomeVerdict::Invalid
    }

    /// Подтверждённый успех выше degraded, degraded выше неизмеренной
    /// стратегии, а failed/invalid ниже измеренных и неизмеренных.
    pub fn verdict_tier(&self) -> i64 {
        match self.verdict() {
            OutcomeVerdict::Confirmed => 3,
            OutcomeVerdict::Degraded => 2,
            OutcomeVerdict::Failed | OutcomeVerdict::Invalid => 0,
        }
    }

    /// Тот же порядок для опционального результата: отсутствие измерения — 1.
    pub fn tier_for(outcome: Option<&Self>) -> i64 {
        outcome.map_or(1, |item| item.verdict_tier())
    }

    /// Доля успешных HTTP-проб в промилле; неизмеренный результат даёт 0.
    pub fn http_rate_permille(&self) -> i64 {
        if self.http_total == 0 {
            0
        } else {
            i64::from(self.http_ok) * 1000 / i64::from(self.http_total)
        }
    }

    /// Доля успешных проб шагами по 5 процентных пунктов. Внутри одного шага
    /// результаты считаем близкими, поэтому рекомендация для провайдера ещё
    /// может решить выбор, а заметно более сильная стратегия её не уступит.
    pub fn http_rate_bucket(&self) -> i64 {
        self.http_rate_permille() / 50
    }
}

/// Диапазон локальных портов параллельного теста стратегий.
///
/// Каждая стратегия запускается отдельным `winws2.exe`, фильтр которого через
/// `--wf-raw-filter` сужен до диапазона её слота; каждая проба получает из
/// него отдельный порт без повторного использования. Источник истины слота —
/// индекс стратегии в daemon (`runner::port_slot`), а поле `Strategy.port`
/// лишь информационная копия этого диапазона.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    /// Первый порт диапазона.
    pub start: u16,
    /// Последний порт диапазона (включительно).
    pub end: u16,
}

impl PortRange {
    /// Создает диапазон из одного порта.
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    /// Пригодность диапазона: start <= end и порт не зарезервирован системой (0-1023).
    pub const fn is_sane(&self) -> bool {
        self.start <= self.end && self.start > 1023
    }
}

/// Стратегия с аргументами `winws2.exe` (готовая к запуску).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Strategy {
    /// Идентификатор из манифеста.
    pub id: StrategyId,
    /// Название.
    pub title: String,
    /// Полная командная строка `winws2.exe` (аргументы, без exe).
    pub args: Vec<String>,
    /// Диапазон локальных портов параллельного теста; в прод-запуске не используется.
    pub port: PortRange,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_range_sanity() {
        assert!(PortRange::single(50_000).is_sane());
        assert!(!PortRange::single(80).is_sane()); // системный порт
        assert!(
            !PortRange {
                start: 50_010,
                end: 50_000
            }
            .is_sane()
        );
    }

    fn outcome(ok: bool, invalid: bool, degraded: bool) -> TestOutcome {
        TestOutcome {
            strategy_id: "s".into(),
            ok,
            latency_ms: 0,
            bytes_received: 0,
            http_ok: 0,
            http_total: 0,
            score: 0,
            quic_ok: None,
            note: None,
            invalid_reason: invalid.then(|| "invalid".to_string()),
            degraded_reason: degraded.then(|| "degraded".to_string()),
            groups: Vec::new(),
        }
    }

    #[test]
    fn verdict_distinguishes_confirmed_degraded_failed_and_invalid() {
        assert_eq!(
            outcome(true, false, false).verdict(),
            OutcomeVerdict::Confirmed
        );
        assert_eq!(
            outcome(true, false, true).verdict(),
            OutcomeVerdict::Degraded
        );
        assert_eq!(
            outcome(false, false, true).verdict(),
            OutcomeVerdict::Failed
        );
        assert!(!outcome(false, false, true).is_degraded());
        assert!(outcome(false, false, true).is_failed());
        assert_eq!(
            outcome(false, false, false).verdict(),
            OutcomeVerdict::Failed
        );
        assert_eq!(outcome(true, true, true).verdict(), OutcomeVerdict::Invalid);
        assert_eq!(outcome(true, false, false).verdict_tier(), 3);
        assert_eq!(outcome(true, false, true).verdict_tier(), 2);
        assert_eq!(TestOutcome::tier_for(None), 1);
        assert_eq!(outcome(false, false, true).verdict_tier(), 0);
        assert_eq!(outcome(true, true, false).verdict_tier(), 0);
    }

    #[test]
    fn old_outcome_json_without_groups_still_reads_and_empty_groups_are_omitted() {
        let old = r#"{"strategy_id":"s","ok":true,"latency_ms":1,"bytes_received":2,"quic_ok":null,"note":null}"#;
        let parsed: TestOutcome = serde_json::from_str(old).unwrap();
        assert!(parsed.groups.is_empty());
        assert_eq!(parsed.http_ok, 0);
        assert_eq!(parsed.http_total, 0);

        let json = serde_json::to_string(&parsed).unwrap();
        assert!(!json.contains("\"groups\""));
    }

    #[test]
    fn group_verdict_never_confirms_invalid_or_degraded_measurement() {
        let group = |invalid: bool, degraded: bool| GroupTestOutcome {
            group: TestGroup::Discord,
            ok: true,
            http_ok: 10,
            http_total: 10,
            score: 100,
            better_than_baseline: Some(true),
            invalid_reason: invalid.then(|| "invalid".to_string()),
            degraded_reason: degraded.then(|| "screening".to_string()),
        };

        assert_eq!(group(false, false).verdict(), OutcomeVerdict::Confirmed);
        assert_eq!(group(false, true).verdict(), OutcomeVerdict::Degraded);
        assert!(!group(false, true).is_confirmed());
        assert_eq!(group(true, false).verdict(), OutcomeVerdict::Invalid);
        assert!(!group(true, false).is_confirmed());
        assert_eq!(group(true, true).verdict(), OutcomeVerdict::Invalid);
    }

    #[test]
    fn strategy_roundtrip() {
        let s = Strategy {
            id: "yt-badseq".into(),
            title: "YouTube badseq".into(),
            args: vec!["--filter-tcp=443".into(), "--dpi-desync=syndata".into()],
            port: PortRange::single(50_001),
        };
        let json = serde_json::to_string(&s).unwrap();
        let back: Strategy = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
    }
}
