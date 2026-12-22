//! Shadow-монитор троттлинга `googlevideo.com`: разбор журнала Lua и
//! консервативная политика `suspect`/`abstain`.
//!
//! Модуль намеренно standalone: в этой фазе он не подключён из `lib.rs`,
//! не вызывается из `daemon_app.rs`, не меняет manifest/UI и не предпринимает
//! никаких действий по `suspect`. Его задача — зафиксировать контракт
//! события, пороги и unit-тесты до интеграции.
//!
//! Видимость внутри TLS ограничена: pinned Lua/winws2 API не показывает путь
//! HTTP-запроса, поэтому ни Lua, ни этот модуль не утверждают, что видели
//! `GET /videoplayback`. Lua использует только прокси-признаки:
//! ServerHello, исходящий TLS application-data burst и затем крупный
//! непрерывный входящий поток.
//!
//! # Точный план будущей интеграции
//!
//! 1. Доставка Lua: `package.ps1` копирует весь `assets`, а bootstrap
//!    `copy_dir_missing` один раз донесёт новый файл существующей установке,
//!    но не заменит устаревшую копию. `updater::ZAPRET_WHITELIST` сейчас
//!    разрешает только бинарники WinDivert/winws2 и `*.bin`, поэтому архив
//!    zapret не доставит и не обновит `.lua`. Нужно добавить точное имя
//!    `googlevideo-shadow.lua` и раскладку `zapret/lua` в подписанный bundle,
//!    либо версионировать имя файла, и сделать hash/atomic replace для
//!    app-owned Lua. Тесты: установка без файла, со stale-файлом и повторное
//!    обновление тем же содержимым.
//! 2. Загрузка Lua: один раз после базовых скриптов добавить
//!    `--lua-init=@{LUA}googlevideo-shadow.lua` после `zapret-lib.lua` и
//!    `zapret-antidpi.lua`, с дедупликацией. Это нужно и single-режиму, и
//!    adaptive mix (`mix_builder` рядом с `BASE_LUA`/`lua_extras`), с тестом
//!    порядка и отсутствия дублей при совпадении пресетов групп.
//! 3. Вызов Lua: вставлять shadow в тот же профиль, который фактически
//!    обслуживает googlevideo TCP/443 в выбранном пресете или миксе, а не
//!    отдельным профилем до или после него: первый совпавший профиль может
//!    забрать ClientHello и сломать desync, а поздний может никогда не
//!    увидеть соединение. Существующая desync-цепочка остаётся ограниченной
//!    `payload=tls_client_hello`; после неё добавляются
//!    `payload=tls_server_hello,empty,unknown` и
//!    `lua-desync=googlevideo_shadow:dir=any` (точный синтаксис доказать на
//!    pinned `winws2` v1.0.8). Покрыть `GoogleVideoTcp`, а также пресеты, где
//!    googlevideo обслуживают Google/General/Combined/Ipset-профили; в миксе
//!    сохранить классификацию и provenance профилей. Shadow выключить в
//!    тестере стратегий и явно проверить watchdog, античит-`without_udp`,
//!    паузу и восстановление после перезапуска daemon.
//! 4. Захват: доказать, что итоговый WinDivert-фильтр реально доставляет
//!    входящие TCP-пакеты с source port 443 и исходящие ACK/application-data
//!    на всём окне квалификации и измерения, а не только ClientHello.
//!    Проверить `--wf-tcp-in`, `--in-range`, `--out-range` и значения по
//!    умолчанию на сохранённом фильтре и живом трафике; если возможно,
//!    ограничить диапазоны, чтобы не платить Lua-вызовом за весь поток.
//!    Shadow не отключает desync-инстанс: после решения Lua только
//!    игнорирует дальнейшие пакеты своим состоянием и возвращает pass.
//! 5. Журнал: доказать, куда попадает Lua `print`, не перемежаются ли строки
//!    с другим выводом `winws2`, есть ли буферизация/потери при остановке и
//!    какова цена на быстром потоке. Daemon должен rate-limit-ить разбор,
//!    писать только распарсенные события в свой журнал с ротацией и никогда
//!    не логировать payload.
//! 6. Daemon: feature flag по умолчанию выключен или shadow-only; при
//!    включении daemon добавляет Lua-init/вызов, читает строки с префиксом
//!    `googlevideo_shadow`, вызывает [`parse_shadow_line`] и не делает
//!    mark/RST/switch. Lua-baseline остаётся источником shadow-решения;
//!    [`BaselineStore`] в daemon — аудит и калибровка, пока не спроектирован
//!    обратный канал в Lua. Ошибка парсера или Lua не должна останавливать
//!    обход.
//! 7. Калибровка: сначала собрать журнал на паузе плеера, keep-alive,
//!    метаданных, медленной сети, QUIC fallback, нескольких HTTP/2 streams,
//!    retransmission/out-of-order и обычном быстром воспроизведении.
//!    Пороги ниже менять только вместе с Lua и версией события.
//!
//! # Runtime-факты перед любым будущим mark/RST
//!
//! - `track.hostname` заполнен для входящих пакетов после ClientHello и
//!   совпадает с SNI/ipcache, а не с подменённым fake hostname.
//! - ServerHello реально виден Lua при выбранном профиле, включая split/
//!   reassembly и coalesced records; `l7payload` для него известен точно.
//! - `track.pos.dt` монотонен, имеет достаточное разрешение и не сбрасывается
//!   между профилями; иначе нужен доказанный `clock_gettime`.
//! - `track.lua_state` общий для всех пакетов соединения и переживает смену
//!   профиля; replay/reasm не даёт двойного счёта.
//! - Входящий захват не меняет порядок/тайминги настолько, что сам создаёт
//!   паузы, retransmission или падение скорости.
//! - `suspect` воспроизводимо отделяет зашейпленные соединения от паузы,
//!   buffer pacing, HTTP/2 multiplexing, медленной сети и серверного pacing
//!   на размеченной выборке; false-positive rate измерен, а не предположен.
//! - Будущий RST/mark имеет отдельный лимит, cooldown, защиту от циклов и
//!   доказательство, что браузер/плеер после него выбирает лучшее соединение,
//!   а не тот же endpoint или бесконечный retry.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;

pub const SHADOW_EVENT_VERSION: u64 = 1;
pub const QUAL_BYTES: u64 = 192 * 1024;
pub const QUAL_PACKETS: u64 = 48;
pub const QUAL_MAX_DURATION_MS: u64 = 30_000;
pub const QUAL_TOTAL_MAX_DURATION_MS: u64 = 45_000;
pub const MAX_QUAL_RESETS: u64 = 3;
pub const MAX_GAP_MS: u64 = 1_000;
pub const MAX_GAPS_GT_250MS: u64 = 5;
pub const MAX_GAPS_GT_500MS: u64 = 2;
pub const MEASURE_MIN_DURATION_MS: u64 = 4_000;
pub const MEASURE_MAX_DURATION_MS: u64 = 9_000;
pub const MEASURE_MIN_PACKETS: u64 = 24;
pub const MEASURE_FAST_BYTES: u64 = 768 * 1024;
pub const SUSPECT_MAX_RATE_BYTES_S: u64 = 96 * 1024;
pub const DROP_SUSPECT_MAX_RATE_BYTES_S: u64 = 48 * 1024;
pub const HEALTHY_MIN_RATE_BYTES_S: u64 = 1024 * 1024;
pub const BASELINE_MIN_COUNT: u64 = 2;
pub const BASELINE_RATIO: u64 = 8;
pub const BASELINE_WINDOW_S: u64 = 900;
pub const DROP_MIN_QUAL_RATE_BYTES_S: u64 = 1536 * 1024;
pub const DROP_RATIO: u64 = 24;
pub const MAX_CYCLES: u64 = 1;

const BASELINE_MAX_KEYS: usize = 256;
const BASELINE_MAX_OBSERVATIONS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Suspect,
    Abstain,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Suspect => "suspect",
            Self::Abstain => "abstain",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "suspect" => Some(Self::Suspect),
            "abstain" => Some(Self::Abstain),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    HealthyFastFlow,
    NotStronglySlow,
    StrongSlowWithHealthyBaseline,
    StrongSlowWithoutBaselineOrDrop,
    SharpDropFromFastQualification,
    InsufficientQualification,
    InsufficientMeasurementPackets,
    InsufficientMeasurementDuration,
    PauseOrGapDuringMeasurement,
    IntermittentOrPauseBeforeQualification,
    IntermittentFlowPauses,
    QualificationTimeout,
    QualificationResetLimit,
    MeasurementWindowExceeded,
    FlowEndedBeforeMeasurement,
    ConnectionResetBeforeDecision,
    ServerHelloNotObserved,
    RequestProxyMissingAfterIncomingData,
    HostnameOrDstUnknown,
    FragmentedPacket,
    ReplayOrReasmContamination,
    SeqGapOrOutOfOrder,
    RetransmissionContamination,
    ReceiverWindowClosed,
    MultipleRequestBursts,
    TimeSourceChanged,
    TimeRegression,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HealthyFastFlow => "healthy_fast_flow",
            Self::NotStronglySlow => "not_strongly_slow",
            Self::StrongSlowWithHealthyBaseline => "strong_slow_with_healthy_baseline",
            Self::StrongSlowWithoutBaselineOrDrop => "strong_slow_without_baseline_or_drop",
            Self::SharpDropFromFastQualification => "sharp_drop_from_fast_qualification",
            Self::InsufficientQualification => "insufficient_qualification",
            Self::InsufficientMeasurementPackets => "insufficient_measurement_packets",
            Self::InsufficientMeasurementDuration => "insufficient_measurement_duration",
            Self::PauseOrGapDuringMeasurement => "pause_or_gap_during_measurement",
            Self::IntermittentOrPauseBeforeQualification => {
                "intermittent_or_pause_before_qualification"
            }
            Self::IntermittentFlowPauses => "intermittent_flow_pauses",
            Self::QualificationTimeout => "qualification_timeout",
            Self::QualificationResetLimit => "qualification_reset_limit",
            Self::MeasurementWindowExceeded => "measurement_window_exceeded",
            Self::FlowEndedBeforeMeasurement => "flow_ended_before_measurement",
            Self::ConnectionResetBeforeDecision => "connection_reset_before_decision",
            Self::ServerHelloNotObserved => "server_hello_not_observed",
            Self::RequestProxyMissingAfterIncomingData => {
                "request_proxy_missing_after_incoming_data"
            }
            Self::HostnameOrDstUnknown => "hostname_or_dst_unknown",
            Self::FragmentedPacket => "fragmented_packet",
            Self::ReplayOrReasmContamination => "replay_or_reasm_contamination",
            Self::SeqGapOrOutOfOrder => "seq_gap_or_out_of_order",
            Self::RetransmissionContamination => "retransmission_contamination",
            Self::ReceiverWindowClosed => "receiver_window_closed",
            Self::MultipleRequestBursts => "multiple_request_bursts",
            Self::TimeSourceChanged => "time_source_changed",
            Self::TimeRegression => "time_regression",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "healthy_fast_flow" => Self::HealthyFastFlow,
            "not_strongly_slow" => Self::NotStronglySlow,
            "strong_slow_with_healthy_baseline" => Self::StrongSlowWithHealthyBaseline,
            "strong_slow_without_baseline_or_drop" => Self::StrongSlowWithoutBaselineOrDrop,
            "sharp_drop_from_fast_qualification" => Self::SharpDropFromFastQualification,
            "insufficient_qualification" => Self::InsufficientQualification,
            "insufficient_measurement_packets" => Self::InsufficientMeasurementPackets,
            "insufficient_measurement_duration" => Self::InsufficientMeasurementDuration,
            "pause_or_gap_during_measurement" => Self::PauseOrGapDuringMeasurement,
            "intermittent_or_pause_before_qualification" => {
                Self::IntermittentOrPauseBeforeQualification
            }
            "intermittent_flow_pauses" => Self::IntermittentFlowPauses,
            "qualification_timeout" => Self::QualificationTimeout,
            "qualification_reset_limit" => Self::QualificationResetLimit,
            "measurement_window_exceeded" => Self::MeasurementWindowExceeded,
            "flow_ended_before_measurement" => Self::FlowEndedBeforeMeasurement,
            "connection_reset_before_decision" => Self::ConnectionResetBeforeDecision,
            "server_hello_not_observed" => Self::ServerHelloNotObserved,
            "request_proxy_missing_after_incoming_data" => {
                Self::RequestProxyMissingAfterIncomingData
            }
            "hostname_or_dst_unknown" => Self::HostnameOrDstUnknown,
            "fragmented_packet" => Self::FragmentedPacket,
            "replay_or_reasm_contamination" => Self::ReplayOrReasmContamination,
            "seq_gap_or_out_of_order" => Self::SeqGapOrOutOfOrder,
            "retransmission_contamination" => Self::RetransmissionContamination,
            "receiver_window_closed" => Self::ReceiverWindowClosed,
            "multiple_request_bursts" => Self::MultipleRequestBursts,
            "time_source_changed" => Self::TimeSourceChanged,
            "time_regression" => Self::TimeRegression,
            _ => return None,
        })
    }

    fn is_suspect_reason(self) -> bool {
        matches!(
            self,
            Self::StrongSlowWithHealthyBaseline | Self::SharpDropFromFastQualification
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowEvent {
    pub version: u64,
    pub id: u64,
    pub decision: Decision,
    pub reason: Reason,
    pub hostname: String,
    pub dst: IpAddr,
    pub dst_port: u16,
    pub cycle: u64,
    pub qual_bytes: u64,
    pub qual_packets: u64,
    pub qual_duration_ms: u64,
    pub qual_rate_bytes_s: u64,
    pub qual_total_duration_ms: u64,
    pub measure_bytes: u64,
    pub measure_packets: u64,
    pub measure_duration_ms: u64,
    pub measure_rate_bytes_s: u64,
    pub incoming_bytes_total: u64,
    pub incoming_packets_total: u64,
    pub incoming_packet_min: u64,
    pub incoming_packet_max: u64,
    pub max_gap_ms: u64,
    pub gaps_gt_250ms: u64,
    pub gaps_gt_500ms: u64,
    pub gaps_gt_1000ms: u64,
    pub reset_count: u64,
    pub tail_gap_ms: u64,
    pub retrans_packets: u64,
    pub retrans_bytes: u64,
    pub seq_gap_events: u64,
    pub seq_gap_bytes: u64,
    pub outgoing_request_bytes: u64,
    pub outgoing_request_packets: u64,
    pub outgoing_app_bytes_after_proxy: u64,
    pub outgoing_new_request_bursts: u64,
    pub zero_window_acks: u64,
    pub replay_packets: u64,
    pub pre_request_in_bytes: u64,
    pub pre_request_in_packets: u64,
    pub baseline_count: u64,
    pub baseline_median_rate_bytes_s: u64,
    pub baseline_max_rate_bytes_s: u64,
    pub baseline_newest_age_s: u64,
    pub suppressed_abstains: u64,
    pub suppressed_events: u64,
    pub time_source: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasurementInput {
    pub qual_bytes: u64,
    pub qual_packets: u64,
    pub qual_duration_ms: u64,
    pub qual_rate_bytes_s: u64,
    pub qual_total_duration_ms: u64,
    pub measure_bytes: u64,
    pub measure_packets: u64,
    pub measure_duration_ms: u64,
    pub measure_rate_bytes_s: u64,
    pub max_gap_ms: u64,
    pub gaps_gt_250ms: u64,
    pub gaps_gt_500ms: u64,
    pub gaps_gt_1000ms: u64,
    pub reset_count: u64,
    pub tail_gap_ms: u64,
    pub retrans_packets: u64,
    pub retrans_bytes: u64,
    pub seq_gap_events: u64,
    pub outgoing_new_request_bursts: u64,
    pub zero_window_acks: u64,
    pub replay_packets: u64,
    pub baseline_count: u64,
    pub baseline_median_rate_bytes_s: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyOutcome {
    pub decision: Decision,
    pub reason: Reason,
}

/// Чистая политика измерения. Медленная сеть сама по себе даёт только
/// `abstain`: для `suspect` нужен сильный порог скорости плюс здоровый
/// baseline того же hostname+dst или резкое падение после быстрой
/// квалификации.
pub fn evaluate_measurement(input: MeasurementInput) -> PolicyOutcome {
    let abstain = |reason| PolicyOutcome {
        decision: Decision::Abstain,
        reason,
    };
    if input.qual_bytes < QUAL_BYTES || input.qual_packets < QUAL_PACKETS {
        return abstain(Reason::InsufficientQualification);
    }
    if input.seq_gap_events > 0 {
        return abstain(Reason::SeqGapOrOutOfOrder);
    }
    if input.replay_packets > 0 {
        return abstain(Reason::ReplayOrReasmContamination);
    }
    if input.zero_window_acks > 0 {
        return abstain(Reason::ReceiverWindowClosed);
    }
    if input.outgoing_new_request_bursts > 0 {
        return abstain(Reason::MultipleRequestBursts);
    }
    let counted_bytes = input.qual_bytes.saturating_add(input.measure_bytes);
    let counted_packets = input.qual_packets.saturating_add(input.measure_packets);
    if counted_bytes > 0 && input.retrans_bytes > counted_bytes / 20 {
        return abstain(Reason::RetransmissionContamination);
    }
    if counted_packets > 0 && input.retrans_packets > counted_packets / 10 {
        return abstain(Reason::RetransmissionContamination);
    }
    // Lua folds the empty-FIN tail into max_gap/gap counters and also
    // reports it separately. Taking maxima (rather than adding) therefore
    // avoids double-counting while still catching a separately supplied
    // tail pause that was not folded into the counters.
    let effective_max_gap_ms = input.max_gap_ms.max(input.tail_gap_ms);
    let effective_gaps_gt_250ms = input.gaps_gt_250ms.max(u64::from(input.tail_gap_ms > 250));
    let effective_gaps_gt_500ms = input.gaps_gt_500ms.max(u64::from(input.tail_gap_ms > 500));
    let effective_gaps_gt_1000ms = input
        .gaps_gt_1000ms
        .max(u64::from(input.tail_gap_ms > MAX_GAP_MS));
    if effective_gaps_gt_1000ms > 0 || effective_max_gap_ms > MAX_GAP_MS {
        return abstain(Reason::PauseOrGapDuringMeasurement);
    }
    if effective_gaps_gt_500ms > MAX_GAPS_GT_500MS || effective_gaps_gt_250ms > MAX_GAPS_GT_250MS {
        return abstain(Reason::IntermittentFlowPauses);
    }
    if input.reset_count > MAX_QUAL_RESETS {
        return abstain(Reason::QualificationResetLimit);
    }
    if input.qual_duration_ms > QUAL_MAX_DURATION_MS
        || input.qual_total_duration_ms > QUAL_TOTAL_MAX_DURATION_MS
    {
        return abstain(Reason::QualificationTimeout);
    }
    if input.measure_packets < MEASURE_MIN_PACKETS {
        return abstain(Reason::InsufficientMeasurementPackets);
    }
    if input.measure_duration_ms > MEASURE_MAX_DURATION_MS {
        return abstain(Reason::MeasurementWindowExceeded);
    }
    if input.measure_duration_ms < MEASURE_MIN_DURATION_MS
        && !(input.measure_bytes >= MEASURE_FAST_BYTES
            && input.measure_duration_ms >= 1000
            && input.measure_rate_bytes_s >= HEALTHY_MIN_RATE_BYTES_S)
    {
        return abstain(Reason::InsufficientMeasurementDuration);
    }
    if input.measure_rate_bytes_s >= HEALTHY_MIN_RATE_BYTES_S {
        return abstain(Reason::HealthyFastFlow);
    }
    if input.measure_rate_bytes_s > SUSPECT_MAX_RATE_BYTES_S {
        return abstain(Reason::NotStronglySlow);
    }
    if input.baseline_count >= BASELINE_MIN_COUNT
        && input.baseline_median_rate_bytes_s >= HEALTHY_MIN_RATE_BYTES_S
        && input.baseline_median_rate_bytes_s
            >= input.measure_rate_bytes_s.saturating_mul(BASELINE_RATIO)
    {
        return PolicyOutcome {
            decision: Decision::Suspect,
            reason: Reason::StrongSlowWithHealthyBaseline,
        };
    }
    if input.measure_rate_bytes_s <= DROP_SUSPECT_MAX_RATE_BYTES_S
        && input.qual_rate_bytes_s >= DROP_MIN_QUAL_RATE_BYTES_S
        && input.qual_rate_bytes_s >= input.measure_rate_bytes_s.saturating_mul(DROP_RATIO)
    {
        return PolicyOutcome {
            decision: Decision::Suspect,
            reason: Reason::SharpDropFromFastQualification,
        };
    }
    abstain(Reason::StrongSlowWithoutBaselineOrDrop)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    MissingField(&'static str),
    DuplicateField(String),
    UnknownField(String),
    PayloadFieldForbidden(String),
    InvalidField { field: &'static str, value: String },
    UnsupportedVersion(u64),
    InconsistentDecision,
    InconsistentRate(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingField(field) => write!(f, "missing googlevideo_shadow field {field}"),
            Self::DuplicateField(field) => {
                write!(f, "duplicate googlevideo_shadow field {field}")
            }
            Self::UnknownField(field) => write!(f, "unknown googlevideo_shadow field {field}"),
            Self::PayloadFieldForbidden(field) => {
                write!(
                    f,
                    "payload field {field} is forbidden in googlevideo_shadow journal"
                )
            }
            Self::InvalidField { field, value } => {
                write!(f, "invalid googlevideo_shadow field {field}={value}")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported googlevideo_shadow version {version}")
            }
            Self::InconsistentDecision => {
                write!(f, "googlevideo_shadow decision does not match policy")
            }
            Self::InconsistentRate(field) => {
                write!(f, "googlevideo_shadow rate field {field} is inconsistent")
            }
        }
    }
}

impl std::error::Error for ParseError {}

const KNOWN_FIELDS: &[&str] = &[
    "v",
    "event",
    "id",
    "decision",
    "reason",
    "hostname",
    "dst",
    "dst_port",
    "cycle",
    "qual_bytes",
    "qual_packets",
    "qual_duration_ms",
    "qual_rate_bytes_s",
    "qual_total_duration_ms",
    "measure_bytes",
    "measure_packets",
    "measure_duration_ms",
    "measure_rate_bytes_s",
    "incoming_bytes_total",
    "incoming_packets_total",
    "incoming_packet_min",
    "incoming_packet_max",
    "max_gap_ms",
    "gaps_gt_250ms",
    "gaps_gt_500ms",
    "gaps_gt_1000ms",
    "reset_count",
    "tail_gap_ms",
    "retrans_packets",
    "retrans_bytes",
    "seq_gap_events",
    "seq_gap_bytes",
    "outgoing_request_bytes",
    "outgoing_request_packets",
    "outgoing_app_bytes_after_proxy",
    "outgoing_new_request_bursts",
    "zero_window_acks",
    "replay_packets",
    "pre_request_in_bytes",
    "pre_request_in_packets",
    "baseline_count",
    "baseline_median_rate_bytes_s",
    "baseline_max_rate_bytes_s",
    "baseline_newest_age_s",
    "suppressed_abstains",
    "suppressed_events",
    "time_source",
];

fn field<'a>(
    fields: &'a BTreeMap<&'a str, &'a str>,
    name: &'static str,
) -> Result<&'a str, ParseError> {
    fields
        .get(name)
        .copied()
        .ok_or(ParseError::MissingField(name))
}

fn parse_u64(fields: &BTreeMap<&str, &str>, name: &'static str) -> Result<u64, ParseError> {
    let value = field(fields, name)?;
    value.parse::<u64>().map_err(|_| ParseError::InvalidField {
        field: name,
        value: value.to_string(),
    })
}

fn is_googlevideo_hostname(hostname: &str) -> bool {
    if hostname.len() > 253
        || hostname.is_empty()
        || hostname.contains("..")
        || !hostname.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
        })
    {
        return false;
    }
    hostname == "googlevideo.com" || hostname.ends_with(".googlevideo.com")
}

fn expected_rate(bytes: u64, duration_ms: u64) -> u64 {
    if bytes == 0 {
        return 0;
    }
    let effective_ms = u128::from(duration_ms.max(50));
    let rate = (u128::from(bytes) * 1000) / effective_ms;
    u64::try_from(rate).unwrap_or(u64::MAX)
}

fn rate_is_consistent(bytes: u64, duration_ms: u64, rate: u64) -> bool {
    let expected = expected_rate(bytes, duration_ms);
    let tolerance = (expected / 50).max(1024);
    rate.abs_diff(expected) <= tolerance
}

/// Разбирает одну строку журнала. Возвращает `Ok(None)` для чужих строк,
/// чтобы daemon мог пропускать через неё весь stdout/stderr `winws2`.
/// Событие с payload-полем, неизвестным полем или `suspect`, не проходящим
/// политику, отвергается.
pub fn parse_shadow_line(line: &str) -> Result<Option<ShadowEvent>, ParseError> {
    let Some(start) = line.find("googlevideo_shadow ") else {
        return Ok(None);
    };
    let body = &line[start + "googlevideo_shadow ".len()..];
    let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
    for token in body.split_whitespace() {
        let Some((name, value)) = token.split_once('=') else {
            return Err(ParseError::UnknownField(token.to_string()));
        };
        if matches!(name, "payload" | "data" | "hex" | "body" | "path" | "url") {
            return Err(ParseError::PayloadFieldForbidden(name.to_string()));
        }
        if !KNOWN_FIELDS.contains(&name) {
            return Err(ParseError::UnknownField(name.to_string()));
        }
        if fields.insert(name, value).is_some() {
            return Err(ParseError::DuplicateField(name.to_string()));
        }
    }

    let version = parse_u64(&fields, "v")?;
    if version != SHADOW_EVENT_VERSION {
        return Err(ParseError::UnsupportedVersion(version));
    }
    if field(&fields, "event")? != "decision" {
        return Err(ParseError::InvalidField {
            field: "event",
            value: field(&fields, "event")?.to_string(),
        });
    }
    let decision_value = field(&fields, "decision")?;
    let decision = Decision::parse(decision_value).ok_or_else(|| ParseError::InvalidField {
        field: "decision",
        value: decision_value.to_string(),
    })?;
    let reason_value = field(&fields, "reason")?;
    let reason = Reason::parse(reason_value).ok_or_else(|| ParseError::InvalidField {
        field: "reason",
        value: reason_value.to_string(),
    })?;
    if decision == Decision::Suspect && !reason.is_suspect_reason() {
        return Err(ParseError::InconsistentDecision);
    }
    if decision == Decision::Abstain && reason.is_suspect_reason() {
        return Err(ParseError::InconsistentDecision);
    }

    let hostname = field(&fields, "hostname")?.to_string();
    if !is_googlevideo_hostname(&hostname) {
        return Err(ParseError::InvalidField {
            field: "hostname",
            value: hostname,
        });
    }
    let dst_value = field(&fields, "dst")?;
    let dst = dst_value
        .parse::<IpAddr>()
        .map_err(|_| ParseError::InvalidField {
            field: "dst",
            value: dst_value.to_string(),
        })?;
    let dst_port_u64 = parse_u64(&fields, "dst_port")?;
    if dst_port_u64 != 443 {
        return Err(ParseError::InvalidField {
            field: "dst_port",
            value: dst_port_u64.to_string(),
        });
    }
    let cycle = parse_u64(&fields, "cycle")?;
    if cycle == 0 || cycle > MAX_CYCLES {
        return Err(ParseError::InvalidField {
            field: "cycle",
            value: cycle.to_string(),
        });
    }
    let time_source = field(&fields, "time_source")?.to_string();
    if time_source != "track_pos_dt" {
        return Err(ParseError::InvalidField {
            field: "time_source",
            value: time_source,
        });
    }

    let event = ShadowEvent {
        version,
        id: parse_u64(&fields, "id")?,
        decision,
        reason,
        hostname,
        dst,
        dst_port: 443,
        cycle,
        qual_bytes: parse_u64(&fields, "qual_bytes")?,
        qual_packets: parse_u64(&fields, "qual_packets")?,
        qual_duration_ms: parse_u64(&fields, "qual_duration_ms")?,
        qual_rate_bytes_s: parse_u64(&fields, "qual_rate_bytes_s")?,
        qual_total_duration_ms: parse_u64(&fields, "qual_total_duration_ms")?,
        measure_bytes: parse_u64(&fields, "measure_bytes")?,
        measure_packets: parse_u64(&fields, "measure_packets")?,
        measure_duration_ms: parse_u64(&fields, "measure_duration_ms")?,
        measure_rate_bytes_s: parse_u64(&fields, "measure_rate_bytes_s")?,
        incoming_bytes_total: parse_u64(&fields, "incoming_bytes_total")?,
        incoming_packets_total: parse_u64(&fields, "incoming_packets_total")?,
        incoming_packet_min: parse_u64(&fields, "incoming_packet_min")?,
        incoming_packet_max: parse_u64(&fields, "incoming_packet_max")?,
        max_gap_ms: parse_u64(&fields, "max_gap_ms")?,
        gaps_gt_250ms: parse_u64(&fields, "gaps_gt_250ms")?,
        gaps_gt_500ms: parse_u64(&fields, "gaps_gt_500ms")?,
        gaps_gt_1000ms: parse_u64(&fields, "gaps_gt_1000ms")?,
        reset_count: parse_u64(&fields, "reset_count")?,
        tail_gap_ms: parse_u64(&fields, "tail_gap_ms")?,
        retrans_packets: parse_u64(&fields, "retrans_packets")?,
        retrans_bytes: parse_u64(&fields, "retrans_bytes")?,
        seq_gap_events: parse_u64(&fields, "seq_gap_events")?,
        seq_gap_bytes: parse_u64(&fields, "seq_gap_bytes")?,
        outgoing_request_bytes: parse_u64(&fields, "outgoing_request_bytes")?,
        outgoing_request_packets: parse_u64(&fields, "outgoing_request_packets")?,
        outgoing_app_bytes_after_proxy: parse_u64(&fields, "outgoing_app_bytes_after_proxy")?,
        outgoing_new_request_bursts: parse_u64(&fields, "outgoing_new_request_bursts")?,
        zero_window_acks: parse_u64(&fields, "zero_window_acks")?,
        replay_packets: parse_u64(&fields, "replay_packets")?,
        pre_request_in_bytes: parse_u64(&fields, "pre_request_in_bytes")?,
        pre_request_in_packets: parse_u64(&fields, "pre_request_in_packets")?,
        baseline_count: parse_u64(&fields, "baseline_count")?,
        baseline_median_rate_bytes_s: parse_u64(&fields, "baseline_median_rate_bytes_s")?,
        baseline_max_rate_bytes_s: parse_u64(&fields, "baseline_max_rate_bytes_s")?,
        baseline_newest_age_s: parse_u64(&fields, "baseline_newest_age_s")?,
        suppressed_abstains: parse_u64(&fields, "suppressed_abstains")?,
        suppressed_events: parse_u64(&fields, "suppressed_events")?,
        time_source,
    };

    if !rate_is_consistent(
        event.qual_bytes,
        event.qual_duration_ms,
        event.qual_rate_bytes_s,
    ) {
        return Err(ParseError::InconsistentRate("qual_rate_bytes_s"));
    }
    if !rate_is_consistent(
        event.measure_bytes,
        event.measure_duration_ms,
        event.measure_rate_bytes_s,
    ) {
        return Err(ParseError::InconsistentRate("measure_rate_bytes_s"));
    }
    // Cross-field инварианты фактического контракта Lua. Для gap нельзя
    // требовать max_gap_ms > порога при ненулевом счётчике: реальный gap
    // 1000,4 мс округляется в журнале до 1000 мс, но уже попадает в
    // gaps_gt_1000ms. Обратное направление строго: max_gap_ms > 1000
    // возможен только при реальном gap больше секунды.
    let baseline_consistent = event.baseline_count <= BASELINE_MAX_OBSERVATIONS as u64
        && event.baseline_max_rate_bytes_s >= event.baseline_median_rate_bytes_s
        && (event.baseline_count > 0
            || (event.baseline_median_rate_bytes_s == 0
                && event.baseline_max_rate_bytes_s == 0
                && event.baseline_newest_age_s == 0))
        && (event.baseline_count == 0 || event.baseline_newest_age_s <= BASELINE_WINDOW_S);
    let gap_counters_consistent = event.gaps_gt_1000ms <= event.gaps_gt_500ms
        && event.gaps_gt_500ms <= event.gaps_gt_250ms
        && event.tail_gap_ms <= event.max_gap_ms
        && (event.max_gap_ms <= 250 || event.gaps_gt_250ms > 0)
        && (event.max_gap_ms <= 500 || event.gaps_gt_500ms > 0)
        && (event.max_gap_ms <= MAX_GAP_MS || event.gaps_gt_1000ms > 0)
        && (event.gaps_gt_250ms == 0 || event.max_gap_ms >= 250)
        && (event.gaps_gt_500ms == 0 || event.max_gap_ms >= 500)
        && (event.gaps_gt_1000ms == 0 || event.max_gap_ms >= MAX_GAP_MS);
    let incoming_consistent = event.incoming_bytes_total
        >= event.qual_bytes.saturating_add(event.measure_bytes)
        && event.incoming_packets_total >= event.qual_packets.saturating_add(event.measure_packets)
        && (event.incoming_packets_total > 0
            || (event.incoming_bytes_total == 0
                && event.incoming_packet_min == 0
                && event.incoming_packet_max == 0))
        && (event.incoming_packets_total == 0
            || (event.incoming_packet_min > 0
                && event.incoming_packet_min <= event.incoming_packet_max
                && event.incoming_packet_max <= event.incoming_bytes_total));
    if !baseline_consistent
        || !gap_counters_consistent
        || !incoming_consistent
        || event.qual_total_duration_ms < event.qual_duration_ms
        || event.reset_count > MAX_QUAL_RESETS + 1
        || (event.qual_bytes == 0) != (event.qual_packets == 0)
        || (event.measure_bytes == 0) != (event.measure_packets == 0)
    {
        return Err(ParseError::InconsistentDecision);
    }

    // Rust перепроверяет только причины, которые Lua выдаёт из завершённого
    // evaluate_measurement. Ранний abstain может иметь measure_duration_ms
    // >= 4000, но неполное окно (например, FIN при <24 пакетах), и его нельзя
    // отвергать повторной оценкой как завершённое измерение.
    let completed_measurement = event.qual_bytes >= QUAL_BYTES
        && event.qual_packets >= QUAL_PACKETS
        && matches!(
            event.reason,
            Reason::HealthyFastFlow
                | Reason::NotStronglySlow
                | Reason::StrongSlowWithHealthyBaseline
                | Reason::StrongSlowWithoutBaselineOrDrop
                | Reason::SharpDropFromFastQualification
                | Reason::InsufficientMeasurementPackets
                | Reason::InsufficientMeasurementDuration
                | Reason::PauseOrGapDuringMeasurement
                | Reason::IntermittentFlowPauses
                | Reason::QualificationTimeout
                | Reason::QualificationResetLimit
                | Reason::MeasurementWindowExceeded
                | Reason::SeqGapOrOutOfOrder
                | Reason::ReplayOrReasmContamination
                | Reason::RetransmissionContamination
                | Reason::ReceiverWindowClosed
                | Reason::MultipleRequestBursts
        );
    if completed_measurement {
        let outcome = evaluate_measurement(MeasurementInput {
            qual_bytes: event.qual_bytes,
            qual_packets: event.qual_packets,
            qual_duration_ms: event.qual_duration_ms,
            qual_rate_bytes_s: event.qual_rate_bytes_s,
            qual_total_duration_ms: event.qual_total_duration_ms,
            measure_bytes: event.measure_bytes,
            measure_packets: event.measure_packets,
            measure_duration_ms: event.measure_duration_ms,
            measure_rate_bytes_s: event.measure_rate_bytes_s,
            max_gap_ms: event.max_gap_ms,
            gaps_gt_250ms: event.gaps_gt_250ms,
            gaps_gt_500ms: event.gaps_gt_500ms,
            gaps_gt_1000ms: event.gaps_gt_1000ms,
            reset_count: event.reset_count,
            tail_gap_ms: event.tail_gap_ms,
            retrans_packets: event.retrans_packets,
            retrans_bytes: event.retrans_bytes,
            seq_gap_events: event.seq_gap_events,
            outgoing_new_request_bursts: event.outgoing_new_request_bursts,
            zero_window_acks: event.zero_window_acks,
            replay_packets: event.replay_packets,
            baseline_count: event.baseline_count,
            baseline_median_rate_bytes_s: event.baseline_median_rate_bytes_s,
        });
        if outcome.decision != event.decision || outcome.reason != event.reason {
            return Err(ParseError::InconsistentDecision);
        }
    } else if event.decision == Decision::Suspect {
        return Err(ParseError::InconsistentDecision);
    }

    Ok(Some(event))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaselineSummary {
    pub count: u64,
    pub median_rate_bytes_s: u64,
    pub max_rate_bytes_s: u64,
    pub newest_age_s: u64,
}

#[derive(Debug, Clone, Copy)]
struct BaselineObservation {
    rate_bytes_s: u64,
    observed_at_s: u64,
}

#[derive(Debug, Clone)]
struct BaselineEntry {
    observations: VecDeque<BaselineObservation>,
    last_seen_s: u64,
}

/// Ограниченный baseline здоровых окон по точному `hostname + dst + port`.
/// Используется будущей интеграцией и тестами; Lua ведёт такой же bounded
/// набор внутри `winws2`, чтобы принимать shadow-решение на месте.
#[derive(Debug, Default)]
pub struct BaselineStore {
    entries: HashMap<(String, IpAddr, u16), BaselineEntry>,
}

impl BaselineStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn summary(
        &mut self,
        hostname: &str,
        dst: IpAddr,
        dst_port: u16,
        now_s: u64,
    ) -> BaselineSummary {
        let key = (hostname.to_string(), dst, dst_port);
        self.prune_key(&key, now_s);
        let Some(entry) = self.entries.get(&key) else {
            return BaselineSummary {
                count: 0,
                median_rate_bytes_s: 0,
                max_rate_bytes_s: 0,
                newest_age_s: 0,
            };
        };
        let mut rates: Vec<u64> = entry
            .observations
            .iter()
            .map(|observation| observation.rate_bytes_s)
            .collect();
        rates.sort_unstable();
        let median = if rates.is_empty() {
            0
        } else if rates.len() % 2 == 1 {
            rates[rates.len() / 2]
        } else {
            let lower = u128::from(rates[rates.len() / 2 - 1]);
            let upper = u128::from(rates[rates.len() / 2]);
            u64::try_from((lower + upper) / 2).unwrap_or(u64::MAX)
        };
        let newest = entry
            .observations
            .iter()
            .map(|observation| observation.observed_at_s)
            .max()
            .unwrap_or(now_s);
        BaselineSummary {
            count: rates.len() as u64,
            median_rate_bytes_s: median,
            max_rate_bytes_s: rates.last().copied().unwrap_or(0),
            newest_age_s: now_s.saturating_sub(newest),
        }
    }

    /// Записывает только здоровое быстрое окно. `suspect` и медленные
    /// `abstain` baseline не загрязняют.
    pub fn record_event(&mut self, event: &ShadowEvent, now_s: u64) {
        if event.reason != Reason::HealthyFastFlow
            || event.measure_rate_bytes_s < HEALTHY_MIN_RATE_BYTES_S
        {
            return;
        }
        self.prune_all(now_s);
        let key = (event.hostname.clone(), event.dst, event.dst_port);
        if !self.entries.contains_key(&key) && self.entries.len() >= BASELINE_MAX_KEYS {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen_s)
                .map(|(key, _)| key.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        let entry = self.entries.entry(key).or_insert_with(|| BaselineEntry {
            observations: VecDeque::new(),
            last_seen_s: now_s,
        });
        entry.observations.push_back(BaselineObservation {
            rate_bytes_s: event.measure_rate_bytes_s,
            observed_at_s: now_s,
        });
        while entry.observations.len() > BASELINE_MAX_OBSERVATIONS {
            entry.observations.pop_front();
        }
        entry.last_seen_s = now_s;
    }

    fn prune_key(&mut self, key: &(String, IpAddr, u16), now_s: u64) {
        let remove = match self.entries.get_mut(key) {
            Some(entry) => {
                entry.observations.retain(|observation| {
                    now_s.saturating_sub(observation.observed_at_s) <= BASELINE_WINDOW_S
                });
                entry.observations.is_empty()
            }
            None => false,
        };
        if remove {
            self.entries.remove(key);
        }
    }

    fn prune_all(&mut self, now_s: u64) {
        let keys: Vec<(String, IpAddr, u16)> = self.entries.keys().cloned().collect();
        for key in keys {
            self.prune_key(&key, now_s);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> MeasurementInput {
        MeasurementInput {
            qual_bytes: QUAL_BYTES,
            qual_packets: QUAL_PACKETS,
            qual_duration_ms: 1000,
            qual_rate_bytes_s: 192 * 1024,
            qual_total_duration_ms: 1000,
            measure_bytes: 256 * 1024,
            measure_packets: 180,
            measure_duration_ms: 4000,
            measure_rate_bytes_s: 64 * 1024,
            max_gap_ms: 120,
            gaps_gt_250ms: 0,
            gaps_gt_500ms: 0,
            gaps_gt_1000ms: 0,
            reset_count: 0,
            tail_gap_ms: 0,
            retrans_packets: 0,
            retrans_bytes: 0,
            seq_gap_events: 0,
            outgoing_new_request_bursts: 0,
            zero_window_acks: 0,
            replay_packets: 0,
            baseline_count: 0,
            baseline_median_rate_bytes_s: 0,
        }
    }

    fn line(decision: &str, reason: &str, baseline_count: u64, baseline_median: u64) -> String {
        format!(
            concat!(
                "2026-12-22 INFO winws2: googlevideo_shadow v=1 event=decision id=7 ",
                "decision={decision} reason={reason} hostname=rr1---sn-example.googlevideo.com ",
                "dst=203.0.113.10 dst_port=443 cycle=1 qual_bytes=196608 qual_packets=140 ",
                "qual_duration_ms=1000 qual_rate_bytes_s=196608 qual_total_duration_ms=1000 measure_bytes=262144 ",
                "measure_packets=180 measure_duration_ms=4000 measure_rate_bytes_s=65536 ",
                "incoming_bytes_total=458752 incoming_packets_total=320 incoming_packet_min=512 ",
                "incoming_packet_max=1400 max_gap_ms=120 gaps_gt_250ms=0 gaps_gt_500ms=0 ",
                "gaps_gt_1000ms=0 reset_count=0 tail_gap_ms=0 retrans_packets=0 retrans_bytes=0 ",
                "seq_gap_events=0 seq_gap_bytes=0 outgoing_request_bytes=900 ",
                "outgoing_request_packets=3 outgoing_app_bytes_after_proxy=200 ",
                "outgoing_new_request_bursts=0 zero_window_acks=0 replay_packets=0 ",
                "pre_request_in_bytes=0 pre_request_in_packets=0 baseline_count={baseline_count} ",
                "baseline_median_rate_bytes_s={baseline_median} ",
                "baseline_max_rate_bytes_s={baseline_median} baseline_newest_age_s=0 ",
                "suppressed_abstains=3 suppressed_events=0 time_source=track_pos_dt"
            ),
            decision = decision,
            reason = reason,
            baseline_count = baseline_count,
            baseline_median = baseline_median
        )
    }

    #[test]
    fn slow_network_without_baseline_abstains() {
        let outcome = evaluate_measurement(input());
        assert_eq!(outcome.decision, Decision::Abstain);
        assert_eq!(outcome.reason, Reason::StrongSlowWithoutBaselineOrDrop);
    }

    #[test]
    fn strong_slow_with_healthy_baseline_suspects() {
        let mut value = input();
        value.baseline_count = 2;
        value.baseline_median_rate_bytes_s = 2 * 1024 * 1024;
        let outcome = evaluate_measurement(value);
        assert_eq!(outcome.decision, Decision::Suspect);
        assert_eq!(outcome.reason, Reason::StrongSlowWithHealthyBaseline);
    }

    #[test]
    fn sharp_drop_from_fast_qualification_suspects() {
        let mut value = input();
        value.qual_rate_bytes_s = 2 * 1024 * 1024;
        value.measure_rate_bytes_s = 48 * 1024;
        let outcome = evaluate_measurement(value);
        assert_eq!(outcome.decision, Decision::Suspect);
        assert_eq!(outcome.reason, Reason::SharpDropFromFastQualification);
    }

    #[test]
    fn moderate_slow_and_contamination_abstain() {
        let mut moderate = input();
        moderate.measure_rate_bytes_s = 128 * 1024;
        moderate.baseline_count = 3;
        moderate.baseline_median_rate_bytes_s = 4 * 1024 * 1024;
        assert_eq!(
            evaluate_measurement(moderate).reason,
            Reason::NotStronglySlow
        );

        let mut contaminated = input();
        contaminated.baseline_count = 3;
        contaminated.baseline_median_rate_bytes_s = 4 * 1024 * 1024;
        contaminated.seq_gap_events = 1;
        assert_eq!(
            evaluate_measurement(contaminated).reason,
            Reason::SeqGapOrOutOfOrder
        );
    }

    #[test]
    fn short_fast_burst_does_not_become_healthy_baseline() {
        let mut value = input();
        value.measure_bytes = MEASURE_FAST_BYTES;
        value.measure_packets = 600;
        value.measure_duration_ms = 500;
        value.measure_rate_bytes_s = 1536 * 1024;
        let outcome = evaluate_measurement(value);
        assert_eq!(outcome.decision, Decision::Abstain);
        assert_eq!(outcome.reason, Reason::InsufficientMeasurementDuration);
    }

    #[test]
    fn parser_accepts_early_abstain_with_incomplete_measurement() {
        let incomplete = line("abstain", "flow_ended_before_measurement", 0, 0)
            .replace("measure_bytes=262144", "measure_bytes=327680")
            .replace("measure_packets=180", "measure_packets=20")
            .replace("measure_rate_bytes_s=65536", "measure_rate_bytes_s=81920")
            .replace("incoming_bytes_total=458752", "incoming_bytes_total=524288")
            .replace("incoming_packets_total=320", "incoming_packets_total=160");
        let parsed = parse_shadow_line(&incomplete)
            .expect("valid early abstain")
            .expect("shadow event");
        assert_eq!(parsed.reason, Reason::FlowEndedBeforeMeasurement);
    }

    #[test]
    fn parses_suspect_line_and_rejects_payload() {
        let parsed = parse_shadow_line(&line(
            "suspect",
            "strong_slow_with_healthy_baseline",
            2,
            2 * 1024 * 1024,
        ))
        .expect("valid line")
        .expect("shadow event");
        assert_eq!(parsed.decision, Decision::Suspect);
        assert_eq!(parsed.hostname, "rr1---sn-example.googlevideo.com");

        let with_payload = format!(
            "{} payload=abcd",
            line("abstain", "not_strongly_slow", 0, 0)
        );
        assert!(matches!(
            parse_shadow_line(&with_payload),
            Err(ParseError::PayloadFieldForbidden(_))
        ));
    }

    #[test]
    fn rejects_suspect_without_policy_evidence() {
        let result = parse_shadow_line(&line("suspect", "strong_slow_with_healthy_baseline", 0, 0));
        assert_eq!(result, Err(ParseError::InconsistentDecision));
    }

    #[test]
    fn pauses_and_window_shape_abstain_in_policy() {
        let suspect_input = || {
            let mut value = input();
            value.baseline_count = 2;
            value.baseline_median_rate_bytes_s = 2 * 1024 * 1024;
            value
        };
        assert_eq!(
            evaluate_measurement(suspect_input()).decision,
            Decision::Suspect
        );

        let mut gap = suspect_input();
        gap.gaps_gt_1000ms = 1;
        gap.max_gap_ms = 1200;
        assert_eq!(
            evaluate_measurement(gap).reason,
            Reason::PauseOrGapDuringMeasurement
        );

        let mut repeated_subsecond = suspect_input();
        repeated_subsecond.max_gap_ms = 900;
        repeated_subsecond.gaps_gt_250ms = 3;
        repeated_subsecond.gaps_gt_500ms = MAX_GAPS_GT_500MS + 1;
        assert_eq!(
            evaluate_measurement(repeated_subsecond).reason,
            Reason::IntermittentFlowPauses
        );

        let mut repeated_quarter = suspect_input();
        repeated_quarter.max_gap_ms = 400;
        repeated_quarter.gaps_gt_250ms = MAX_GAPS_GT_250MS + 1;
        assert_eq!(
            evaluate_measurement(repeated_quarter).reason,
            Reason::IntermittentFlowPauses
        );

        let mut short_measure = suspect_input();
        short_measure.measure_duration_ms = MEASURE_MIN_DURATION_MS - 1;
        assert_eq!(
            evaluate_measurement(short_measure).reason,
            Reason::InsufficientMeasurementDuration
        );

        let mut few_packets = suspect_input();
        few_packets.measure_packets = MEASURE_MIN_PACKETS - 1;
        assert_eq!(
            evaluate_measurement(few_packets).reason,
            Reason::InsufficientMeasurementPackets
        );

        let mut long_measure = suspect_input();
        long_measure.measure_duration_ms = MEASURE_MAX_DURATION_MS + 1;
        assert_eq!(
            evaluate_measurement(long_measure).reason,
            Reason::MeasurementWindowExceeded
        );

        let mut long_qual = suspect_input();
        long_qual.qual_duration_ms = QUAL_MAX_DURATION_MS + 1;
        assert_eq!(
            evaluate_measurement(long_qual).reason,
            Reason::QualificationTimeout
        );

        let mut long_qual_total = suspect_input();
        long_qual_total.qual_total_duration_ms = QUAL_TOTAL_MAX_DURATION_MS + 1;
        assert_eq!(
            evaluate_measurement(long_qual_total).reason,
            Reason::QualificationTimeout
        );

        let mut too_many_resets = suspect_input();
        too_many_resets.reset_count = MAX_QUAL_RESETS + 1;
        assert_eq!(
            evaluate_measurement(too_many_resets).reason,
            Reason::QualificationResetLimit
        );
    }

    #[test]
    fn parser_rejects_suspect_with_pauses_or_bad_window() {
        let suspect = line(
            "suspect",
            "strong_slow_with_healthy_baseline",
            2,
            2 * 1024 * 1024,
        );
        let cases = [
            suspect
                .replace("max_gap_ms=120", "max_gap_ms=1200")
                .replace("gaps_gt_1000ms=0", "gaps_gt_1000ms=1"),
            suspect
                .replace("max_gap_ms=120", "max_gap_ms=900")
                .replace("gaps_gt_250ms=0", "gaps_gt_250ms=3")
                .replace("gaps_gt_500ms=0", "gaps_gt_500ms=3"),
            suspect
                .replace("measure_bytes=262144", "measure_bytes=131072")
                .replace("measure_duration_ms=4000", "measure_duration_ms=2000"),
            suspect.replace("measure_packets=180", "measure_packets=20"),
            suspect
                .replace("measure_bytes=262144", "measure_bytes=655360")
                .replace("measure_duration_ms=4000", "measure_duration_ms=10000"),
            suspect.replace(
                "qual_total_duration_ms=1000",
                "qual_total_duration_ms=46000",
            ),
            suspect.replace("reset_count=0", "reset_count=4"),
        ];
        for case in cases {
            assert_eq!(
                parse_shadow_line(&case),
                Err(ParseError::InconsistentDecision),
                "{case}"
            );
        }
    }

    #[test]
    fn extreme_arithmetic_does_not_overflow() {
        assert_eq!(expected_rate(u64::MAX, 50), u64::MAX);
        assert_eq!(expected_rate(u64::MAX, 1000), u64::MAX);
        assert_eq!(expected_rate(u64::MAX, u64::MAX), 1000);
        assert!(rate_is_consistent(u64::MAX, 1000, u64::MAX));

        let mut healthy = parse_shadow_line(&line(
            "abstain",
            "strong_slow_without_baseline_or_drop",
            0,
            0,
        ))
        .expect("valid line")
        .expect("shadow event");
        healthy.reason = Reason::HealthyFastFlow;
        healthy.measure_rate_bytes_s = u64::MAX;
        let mut store = BaselineStore::new();
        store.record_event(&healthy, 1000);
        healthy.measure_rate_bytes_s = u64::MAX - 1;
        store.record_event(&healthy, 1010);
        let summary = store.summary(&healthy.hostname, healthy.dst, healthy.dst_port, 1020);
        assert_eq!(summary.count, 2);
        assert_eq!(summary.median_rate_bytes_s, u64::MAX - 1);
        assert_eq!(summary.max_rate_bytes_s, u64::MAX);
    }

    #[test]
    fn fin_tail_pause_abstains_in_policy_and_parser() {
        // Данные измерения идут до 3,9 с, затем пустой FIN приходит на 8 с.
        // Скорость по полному окну выглядит сильно медленной, но хвостовая
        // пауза 4,1 с обязана дать abstain, а не suspect.
        let mut fin_tail = input();
        fin_tail.baseline_count = 2;
        fin_tail.baseline_median_rate_bytes_s = 2 * 1024 * 1024;
        fin_tail.measure_bytes = 512 * 1024;
        fin_tail.measure_packets = 360;
        fin_tail.measure_duration_ms = 8000;
        fin_tail.measure_rate_bytes_s = 64 * 1024;
        fin_tail.max_gap_ms = 4100;
        fin_tail.gaps_gt_250ms = 1;
        fin_tail.gaps_gt_500ms = 1;
        fin_tail.gaps_gt_1000ms = 1;
        fin_tail.tail_gap_ms = 4100;
        let outcome = evaluate_measurement(fin_tail);
        assert_eq!(outcome.decision, Decision::Abstain);
        assert_eq!(outcome.reason, Reason::PauseOrGapDuringMeasurement);

        // Отдельно переданный tail тоже не должен обходить политику, даже
        // если вызывающий не сложил его в max_gap/gap-счётчики.
        let mut unfolded_tail = fin_tail;
        unfolded_tail.max_gap_ms = 120;
        unfolded_tail.gaps_gt_250ms = 0;
        unfolded_tail.gaps_gt_500ms = 0;
        unfolded_tail.gaps_gt_1000ms = 0;
        assert_eq!(
            evaluate_measurement(unfolded_tail).reason,
            Reason::PauseOrGapDuringMeasurement
        );

        let fin_line = |decision: &str, reason: &str| {
            line(decision, reason, 2, 2 * 1024 * 1024)
                .replace("measure_bytes=262144", "measure_bytes=524288")
                .replace("measure_packets=180", "measure_packets=360")
                .replace("measure_duration_ms=4000", "measure_duration_ms=8000")
                .replace("incoming_bytes_total=458752", "incoming_bytes_total=720896")
                .replace("incoming_packets_total=320", "incoming_packets_total=500")
                .replace("max_gap_ms=120", "max_gap_ms=4100")
                .replace("gaps_gt_250ms=0", "gaps_gt_250ms=1")
                .replace("gaps_gt_500ms=0", "gaps_gt_500ms=1")
                .replace("gaps_gt_1000ms=0", "gaps_gt_1000ms=1")
                .replace("tail_gap_ms=0", "tail_gap_ms=4100")
        };
        let suspect = fin_line("suspect", "strong_slow_with_healthy_baseline");
        assert_eq!(
            parse_shadow_line(&suspect),
            Err(ParseError::InconsistentDecision)
        );
        let unfolded_suspect = suspect
            .replace("max_gap_ms=4100", "max_gap_ms=120")
            .replace("gaps_gt_250ms=1", "gaps_gt_250ms=0")
            .replace("gaps_gt_500ms=1", "gaps_gt_500ms=0")
            .replace("gaps_gt_1000ms=1", "gaps_gt_1000ms=0");
        assert_eq!(
            parse_shadow_line(&unfolded_suspect),
            Err(ParseError::InconsistentDecision)
        );

        let parsed = parse_shadow_line(&fin_line("abstain", "pause_or_gap_during_measurement"))
            .expect("valid FIN-tail abstain")
            .expect("shadow event");
        assert_eq!(parsed.measure_duration_ms, 8000);
        assert_eq!(parsed.tail_gap_ms, 4100);
        assert_eq!(parsed.max_gap_ms, 4100);
    }

    #[test]
    fn parser_rejects_cross_field_inconsistencies() {
        let suspect = line(
            "suspect",
            "strong_slow_with_healthy_baseline",
            2,
            2 * 1024 * 1024,
        );
        let cases = [
            line(
                "suspect",
                "strong_slow_with_healthy_baseline",
                BASELINE_MAX_OBSERVATIONS as u64 + 1,
                2 * 1024 * 1024,
            ),
            suspect.replace(
                "baseline_max_rate_bytes_s=2097152",
                "baseline_max_rate_bytes_s=1048576",
            ),
            suspect.replace("qual_total_duration_ms=1000", "qual_total_duration_ms=999"),
            suspect
                .replace("max_gap_ms=120", "max_gap_ms=600")
                .replace("gaps_gt_500ms=0", "gaps_gt_500ms=1"),
            suspect
                .replace("max_gap_ms=120", "max_gap_ms=1200")
                .replace("gaps_gt_250ms=0", "gaps_gt_250ms=1")
                .replace("gaps_gt_1000ms=0", "gaps_gt_1000ms=1"),
            suspect.replace("tail_gap_ms=0", "tail_gap_ms=300"),
            suspect
                .replace("max_gap_ms=120", "max_gap_ms=1200")
                .replace("gaps_gt_250ms=0", "gaps_gt_250ms=1")
                .replace("gaps_gt_500ms=0", "gaps_gt_500ms=1"),
            suspect
                .replace("max_gap_ms=120", "max_gap_ms=900")
                .replace("gaps_gt_250ms=0", "gaps_gt_250ms=1")
                .replace("gaps_gt_500ms=0", "gaps_gt_500ms=1")
                .replace("gaps_gt_1000ms=0", "gaps_gt_1000ms=1"),
            line(
                "abstain",
                "strong_slow_without_baseline_or_drop",
                0,
                2 * 1024 * 1024,
            ),
            suspect.replace("incoming_bytes_total=458752", "incoming_bytes_total=458751"),
            suspect.replace("incoming_packets_total=320", "incoming_packets_total=319"),
            suspect.replace("incoming_packet_min=512", "incoming_packet_min=1401"),
            suspect.replace("reset_count=0", "reset_count=5"),
        ];
        for case in cases {
            assert_eq!(
                parse_shadow_line(&case),
                Err(ParseError::InconsistentDecision),
                "{case}"
            );
        }

        // Граничные значения, которые Lua реально может выдать, не режутся:
        // baseline ровно на ёмкости store и gap чуть больше секунды,
        // округлённый в журнале до max_gap_ms=1000/tail_gap_ms=1000.
        let boundary = line(
            "abstain",
            "pause_or_gap_during_measurement",
            BASELINE_MAX_OBSERVATIONS as u64,
            2 * 1024 * 1024,
        )
        .replace("max_gap_ms=120", "max_gap_ms=1000")
        .replace("gaps_gt_250ms=0", "gaps_gt_250ms=1")
        .replace("gaps_gt_500ms=0", "gaps_gt_500ms=1")
        .replace("gaps_gt_1000ms=0", "gaps_gt_1000ms=1")
        .replace("tail_gap_ms=0", "tail_gap_ms=1000");
        assert!(
            parse_shadow_line(&boundary)
                .expect("valid boundary line")
                .is_some()
        );
    }

    #[test]
    fn unrelated_line_is_none() {
        assert_eq!(
            parse_shadow_line("windivert initialized").expect("parse"),
            None
        );
    }

    #[test]
    fn baseline_store_records_only_healthy_windows() {
        let mut healthy = parse_shadow_line(&line(
            "abstain",
            "strong_slow_without_baseline_or_drop",
            0,
            0,
        ))
        .expect("valid line")
        .expect("shadow event");
        healthy.reason = Reason::HealthyFastFlow;
        healthy.measure_bytes = 4 * 1024 * 1024;
        healthy.measure_duration_ms = 2000;
        healthy.measure_rate_bytes_s = 2 * 1024 * 1024;

        let mut store = BaselineStore::new();
        store.record_event(&healthy, 1000);
        store.record_event(&healthy, 1010);
        let summary = store.summary(&healthy.hostname, healthy.dst, healthy.dst_port, 1020);
        assert_eq!(summary.count, 2);
        assert_eq!(summary.median_rate_bytes_s, 2 * 1024 * 1024);

        let mut slow = healthy.clone();
        slow.reason = Reason::StrongSlowWithoutBaselineOrDrop;
        slow.measure_rate_bytes_s = 64 * 1024;
        store.record_event(&slow, 1030);
        assert_eq!(
            store
                .summary(&healthy.hostname, healthy.dst, healthy.dst_port, 1040)
                .count,
            2
        );
    }
}
