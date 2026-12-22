//! Модуль 1 (OTD-Bypass 2.0.0): нативный тестер стратегий `strategy_test`.
//!
//! Взят и адаптирован `zapret-ui-main/src-tauri/src/strategy_test.rs`
//! (`struct TestResult` из `lib.rs`). В OTD-Bypass:
//! - не BAT/PowerShell; нативный Rust;
//! - `GuiCommand::TestStrategies` (`test_strategies`);
//! - `ResponseData::TestResults`, `DaemonEvent::TestResultsReady` (`test_results_ready`),
//!   `status_changed`, `strategy_switched`; прогресс по named pipe;
//! - движок `winws2.exe` (zapret2), `CoreProvider`.
//!
//! Фичи: 17 целей по умолчанию; конфигурируемые `targets.txt` (`Name = https://...`/`PING:ip`);
//! `standard`/`dpi`/`combined`; ручные HTTPS-пробы поверх rustls; `Range`;
//! конкурентные пробы целей (concurrency 8); cancellation; RAII cleanup;
//! temporary IPSet override; scoring/status; baseline без обхода.
//!
//! План запуска: стратегии идут группами по четыре. У каждой стратегии свой
//! непересекающийся диапазон локальных портов, а `--wf-raw-filter` сужает
//! обычный прод-фильтр winws2 через AND только до этого диапазона.
//! Старые `--wf-raw`/`--wf-raw-part`, no-op фильтр и один общий SrcPort не
//! используются. Если экземпляр упал или итоговый фильтр не подтвердился,
//! группа перепроверяется последовательно одним winws2 за раз.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::error::{DaemonError, Result};

/// Результат проверки одной стратегии (как `zapret-ui-main::TestResult`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TestResult {
    pub config: String,
    /// `"success"` | `"partial"` | `"failed"`.
    pub status: String,
    pub http_ok: i32,
    pub http_error: i32,
    pub ping_ok: i32,
    pub ping_fail: i32,
    #[serde(default)]
    pub avg_ping_ms: i32,
    #[serde(default)]
    pub score: i32,
    /// Отличается ли результат от контрольного прогона «без обхода» (baseline).
    /// `None` — baseline не прогонялся или был пуст; `Some(true)` — стратегия
    /// заметно лучше, `Some(false)` — заметного прироста к голой сети нет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub better_than_baseline: Option<bool>,
    /// Причина, по которой сам тест невалиден (winws2 упал, стратегия не запустилась).
    /// Такой результат нельзя трактовать как честный провал стратегии.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_reason: Option<String>,
    /// Измерение выполнено, но не подтверждено полностью: нет baseline или
    /// не получен сигнал готовности захвата winws2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded_reason: Option<String>,
    /// Разбивка тех же standard/DPI HTTP-проб по группам целей.
    /// Ping в групповой HTTP-счёт не входит; отсутствующая группа означает,
    /// что для неё не было HTTP-проб, а не её провал.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<shared::GroupTestOutcome>,
}

impl TestResult {
    pub fn failed(config: String) -> Self {
        Self::from_counts(config, 0, 1, 0, 1, 0)
    }

    pub fn failed_with_reason(config: String, reason: String) -> Self {
        // Невалидный тест не измерялся: никаких фиктивных 0/1 и отрицательного счёта.
        let mut result = Self::from_counts(config, 0, 0, 0, 0, 0);
        result.score = 0;
        result.invalid_reason = Some(reason);
        result.better_than_baseline = Some(false);
        result
    }

    pub fn from_counts(
        config: String,
        http_ok: i32,
        http_error: i32,
        ping_ok: i32,
        ping_fail: i32,
        avg_ping_ms: i32,
    ) -> Self {
        // Статус отражает реальность DPI: «success» — всё прошло, «partial» —
        // проходит заметная доля проб (сайты откроются), «failed» — почти ничего.
        // Порог partial 10%: при активном ТСПУ даже рабочая стратегия теряет
        // большинство проб; 1 из 10 успешных — уже кандидат, а не «failed».
        // При 0.5% (1 из 200) это уже шум, а не работа.
        let total = http_ok + http_error;
        let success_rate = if total > 0 { http_ok * 100 / total } else { 0 };
        let status = if total > 0 && http_error == 0 {
            "success"
        } else if http_ok > 0 && success_rate >= 10 {
            "partial"
        } else {
            "failed"
        };
        let score = http_ok * 10 + ping_ok - http_error * 20 - ping_fail * 2;
        Self {
            config,
            status: status.to_string(),
            http_ok,
            http_error,
            ping_ok,
            ping_fail,
            avg_ping_ms,
            score,
            better_than_baseline: None,
            invalid_reason: None,
            degraded_reason: None,
            groups: Vec::new(),
        }
    }

    /// Комбинирование standard + dpi без перекоса в сторону более длинного набора.
    pub fn from_combined(standard: Self, dpi: Self) -> Self {
        let config = standard.config.clone();
        let mut result = Self::from_counts(
            config,
            standard.http_ok + dpi.http_ok,
            standard.http_error + dpi.http_error,
            standard.ping_ok,
            standard.ping_fail,
            standard.avg_ping_ms,
        );
        let rate = |ok: i32, error: i32| {
            let total = ok + error;
            if total > 0 { ok * 100 / total } else { 0 }
        };
        let standard_http = rate(standard.http_ok, standard.http_error);
        let dpi_http = rate(dpi.http_ok, dpi.http_error);
        let ping = rate(standard.ping_ok, standard.ping_fail);
        result.score = standard_http * 6 + dpi_http * 3 + ping;
        result.invalid_reason = standard
            .invalid_reason
            .clone()
            .or_else(|| dpi.invalid_reason.clone());
        result.degraded_reason = standard
            .degraded_reason
            .clone()
            .or_else(|| dpi.degraded_reason.clone());
        result.groups = merge_group_outcomes(&standard.groups, &dpi.groups);
        if let Some(reason) = result.invalid_reason.clone() {
            result.status = "failed".to_string();
            result.score = 0;
            result.better_than_baseline = Some(false);
            result.degraded_reason = None;
            result.invalidate_groups(&reason);
        }
        result
    }
}

/// Классифицирует цель по хосту для групповых результатов.
///
/// Сравнение идёт по границе домена: `youtube.com.evil.example` и
/// `notyoutube.com` не попадают в YouTube/Google. Любой неизвестный хост,
/// включая пользовательские цели из `targets.txt` и IP-адреса, — `General`.
pub fn target_group(host: &str) -> shared::TestGroup {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let is_domain = |domain: &str| host == domain || host.ends_with(&format!(".{domain}"));
    if [
        "discord.com",
        "discord.gg",
        "discordapp.com",
        "discordapp.net",
        "discord.media",
        "discordstatus.com",
    ]
    .iter()
    .any(|domain| is_domain(domain))
    {
        return shared::TestGroup::Discord;
    }
    if [
        "youtube.com",
        "youtu.be",
        "ytimg.com",
        "googlevideo.com",
        "google.com",
        "gstatic.com",
        "googleapis.com",
        "googleusercontent.com",
        "youtube-nocookie.com",
        "youtubekids.com",
    ]
    .iter()
    .any(|domain| is_domain(domain))
    {
        return shared::TestGroup::YoutubeGoogle;
    }
    // Страновые домены Google вида google.de и google.co.uk. Ограничение на
    // форму суффикса не даёт принять google.com.evil.com за домен Google.
    let labels: Vec<&str> = host.split('.').collect();
    let google_country_domain = labels.len() >= 2
        && (((labels.len() == 2 || labels.len() == 3)
            && labels.get(labels.len() - 2) == Some(&"google"))
            || ((3..=4).contains(&labels.len())
                && labels.get(labels.len() - 3) == Some(&"google")
                && matches!(
                    labels.get(labels.len() - 2).copied(),
                    Some("co" | "com" | "net" | "org" | "ac" | "gov")
                )
                && labels.last().is_some_and(|label| label.len() == 2)));
    if google_country_domain {
        shared::TestGroup::YoutubeGoogle
    } else {
        shared::TestGroup::General
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct GroupHttpCounts {
    http_ok: i32,
    http_error: i32,
}

impl GroupHttpCounts {
    fn total(self) -> i32 {
        self.http_ok + self.http_error
    }
}

/// HTTP-счётчики всех групп одного набора проб.
///
/// Инвариант агрегации: сумма `http_ok` и сумма `http_total` по группам
/// равны суммарным HTTP-счётчикам того же прогона. Ping сюда не добавляется.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct GroupCounts {
    counts: [GroupHttpCounts; 3],
}

fn group_index(group: shared::TestGroup) -> usize {
    match group {
        shared::TestGroup::YoutubeGoogle => 0,
        shared::TestGroup::Discord => 1,
        shared::TestGroup::General => 2,
    }
}

impl GroupCounts {
    fn add(&mut self, group: shared::TestGroup, http_ok: i32, http_error: i32) {
        let counts = &mut self.counts[group_index(group)];
        counts.http_ok += http_ok;
        counts.http_error += http_error;
    }

    fn merge(&mut self, other: &Self) {
        for group in shared::TestGroup::ALL {
            let counts = other.get(group);
            self.add(group, counts.http_ok, counts.http_error);
        }
    }

    fn get(&self, group: shared::TestGroup) -> GroupHttpCounts {
        self.counts[group_index(group)]
    }
}

fn group_measured_ok(http_ok: i32, http_error: i32) -> bool {
    let total = http_ok + http_error;
    total > 0 && (http_error == 0 || (http_ok > 0 && http_ok * 100 / total >= 10))
}

fn group_score(http_ok: i32, http_error: i32) -> i32 {
    http_ok * 10 - http_error * 20
}

fn build_group_outcomes(counts: &GroupCounts) -> Vec<shared::GroupTestOutcome> {
    shared::TestGroup::ALL
        .into_iter()
        .filter_map(|group| {
            let counts = counts.get(group);
            let total = counts.total();
            (total > 0).then_some(shared::GroupTestOutcome {
                group,
                ok: group_measured_ok(counts.http_ok, counts.http_error),
                http_ok: counts.http_ok.max(0) as u32,
                http_total: total.max(0) as u32,
                score: group_score(counts.http_ok, counts.http_error),
                better_than_baseline: None,
                invalid_reason: None,
                degraded_reason: None,
            })
        })
        .collect()
}

fn group_rate_percent(group: Option<&shared::GroupTestOutcome>) -> i32 {
    group.map_or(0, |group| {
        if group.http_total == 0 {
            0
        } else {
            let http_ok = i32::try_from(group.http_ok).unwrap_or(i32::MAX);
            let http_total = i32::try_from(group.http_total).unwrap_or(i32::MAX);
            http_ok * 100 / http_total
        }
    })
}

/// Объединяет standard и DPI разбивки тех же проб без изменения суммарного
/// счёта: групповые `http_ok/http_total` просто складываются по группам.
fn merge_group_outcomes(
    standard: &[shared::GroupTestOutcome],
    dpi: &[shared::GroupTestOutcome],
) -> Vec<shared::GroupTestOutcome> {
    shared::TestGroup::ALL
        .into_iter()
        .filter_map(|group| {
            let standard_group = standard.iter().find(|item| item.group == group);
            let dpi_group = dpi.iter().find(|item| item.group == group);
            if standard_group.is_none() && dpi_group.is_none() {
                return None;
            }
            let http_ok = standard_group.map_or(0, |item| item.http_ok)
                + dpi_group.map_or(0, |item| item.http_ok);
            let http_total = standard_group.map_or(0, |item| item.http_total)
                + dpi_group.map_or(0, |item| item.http_total);
            if http_total == 0 {
                return None;
            }
            let http_error = http_total.saturating_sub(http_ok);
            Some(shared::GroupTestOutcome {
                group,
                ok: group_measured_ok(
                    i32::try_from(http_ok).unwrap_or(i32::MAX),
                    i32::try_from(http_error).unwrap_or(i32::MAX),
                ),
                http_ok,
                http_total,
                // Как суммарный combined score, без ping: standard весит
                // вдвое больше DPI.
                score: group_rate_percent(standard_group) * 6 + group_rate_percent(dpi_group) * 3,
                better_than_baseline: None,
                invalid_reason: None,
                degraded_reason: None,
            })
        })
        .collect()
}

impl TestResult {
    /// Невалидность всего измерения делает невалидной каждую его группу:
    /// групповой проход не может остаться подтверждённым.
    fn invalidate_groups(&mut self, reason: &str) {
        for group in &mut self.groups {
            group.ok = false;
            group.score = 0;
            group.better_than_baseline = Some(false);
            group.invalid_reason = Some(reason.to_string());
            group.degraded_reason = None;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TestKind {
    Standard,
    Dpi,
    Combined,
}

impl TestKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "standard" => Some(TestKind::Standard),
            "dpi" => Some(TestKind::Dpi),
            "combined" => Some(TestKind::Combined),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Target {
    pub name: String,
    pub url: Option<String>,
    pub host: String,
    /// Предразрешённый адрес (DoH), заполняется один раз в начале теста.
    /// `None` — резолвить на лету (fallback).
    pub addr: Option<std::net::SocketAddr>,
}

pub const DEFAULT_TARGETS: [(&str, &str); 17] = [
    ("Discord Main", "https://discord.com"),
    ("Discord Gateway", "https://gateway.discord.gg"),
    ("Discord CDN", "https://cdn.discordapp.com"),
    ("Discord Updates", "https://updates.discord.com"),
    ("YouTube Web", "https://www.youtube.com"),
    ("YouTube Short", "https://youtu.be"),
    ("YouTube Image", "https://i.ytimg.com"),
    ("YouTube Video", "https://redirector.googlevideo.com"),
    ("Google Main", "https://www.google.com"),
    ("Google Gstatic", "https://www.gstatic.com"),
    ("Cloudflare Web", "https://www.cloudflare.com"),
    ("Cloudflare CDN", "https://cdnjs.cloudflare.com"),
    ("Cloudflare DNS 1.1.1.1", "PING:1.1.1.1"),
    ("Cloudflare DNS 1.0.0.1", "PING:1.0.0.1"),
    ("Google DNS 8.8.8.8", "PING:8.8.8.8"),
    ("Google DNS 8.8.4.4", "PING:8.8.4.4"),
    ("Quad9 DNS 9.9.9.9", "PING:9.9.9.9"),
];

pub const CONCURRENCY: usize = 8;

/// План проб одного прогона.
///
/// Полный план — эталонное измерение baseline и подтверждения лидеров:
/// три попытки на цель и latency-проба. Скрининг всех стратегий идёт по
/// представительному подмножеству целей одной попыткой и с более короткими
/// таймаутами: его результат никогда не становится подтверждённым сам по
/// себе, а только отбирает лидеров для полного последовательного теста.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProbePlan {
    attempts: usize,
    latency: bool,
    handshake_timeout: Duration,
    standard_timeout: Duration,
    dpi_timeout: Duration,
    screening: bool,
}

impl ProbePlan {
    const FULL: Self = Self {
        attempts: 3,
        latency: true,
        handshake_timeout: Duration::from_secs(3),
        standard_timeout: Duration::from_secs(4),
        dpi_timeout: Duration::from_secs(5),
        screening: false,
    };

    const SCREENING: Self = Self {
        attempts: 1,
        latency: false,
        handshake_timeout: Duration::from_secs(2),
        standard_timeout: Duration::from_secs(2),
        dpi_timeout: Duration::from_secs(3),
        screening: true,
    };
}

/// Сколько целей каждого набора входит в скрининг всех стратегий.
const SCREENING_STANDARD_TARGETS: usize = 8;
const SCREENING_DPI_TARGETS: usize = 12;

/// Представительное подмножество целей для скрининга: равномерный шаг по
/// исходному списку сохраняет разнообразие групп (Discord/YouTube/Google/
/// Cloudflare в standard, разные хосты DPI-набора), а не берёт первые цели
/// одного сервиса. Для standard предпочитаем HTTPS-цели: PING-цели не дают
/// HTTP-счёта, по которому отбираются лидеры.
fn screening_targets(targets: &[Target], limit: usize, https_only: bool) -> Vec<Target> {
    let filtered: Vec<&Target> = targets
        .iter()
        .filter(|target| !https_only || target.url.is_some())
        .collect();
    let pool: Vec<&Target> = if filtered.is_empty() {
        targets.iter().collect()
    } else {
        filtered
    };
    if pool.len() <= limit {
        return pool.into_iter().cloned().collect();
    }
    (0..limit)
        .map(|index| pool[index * pool.len() / limit].clone())
        .collect()
}

/// Источник локальных портов проб.
///
/// Baseline и последовательный перепровер используют обычные эфемерные порты.
/// Параллельная стратегия получает отдельный порт на каждое соединение из
/// своего диапазона: повторное использование порта внутри теста запрещено,
/// потому что именно оно раньше давало коллизии и занижало результаты.
#[derive(Clone)]
enum ProbePorts {
    Ephemeral,
    Allocated(Arc<crate::runner::PortAllocator>),
}

impl ProbePorts {
    fn next(&self) -> std::result::Result<Option<u16>, String> {
        match self {
            Self::Ephemeral => Ok(None),
            Self::Allocated(allocator) => allocator
                .next_port()
                .map(Some)
                .ok_or_else(|| "parallel test port range exhausted".to_string()),
        }
    }

    fn concurrency(&self) -> usize {
        match self {
            Self::Ephemeral => CONCURRENCY,
            Self::Allocated(_) => crate::runner::PARALLEL_PROBE_CONCURRENCY,
        }
    }
}

/// Минимальный объём ответа DPI-пробы. Замирание после первых байт или после
/// порога ТСПУ 16–20 КБ не должно засчитываться как успех.
pub const DPI_MIN_BYTES: u64 = 16 * 1024;

pub static TEST_RUNNING: AtomicBool = AtomicBool::new(false);
pub static TEST_CANCELLED: AtomicBool = AtomicBool::new(false);

/// Сериализует только старт тестовых winws2 и проверку готовности.
///
/// Пробы после готовности по-прежнему идут параллельно, но четыре процесса
/// не загружают Lua, списки и WinDivert одновременно: иначе фиксированная
/// пауза готовности на слабой машине могла истечь до открытия захвата.
static WINWS_STARTUP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Счётчик уникальности preflight-файлов фильтра в temp.
static PREFLIGHT_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn is_running() -> bool {
    TEST_RUNNING.load(Ordering::Acquire)
}

pub fn cancel() {
    TEST_CANCELLED.store(true, Ordering::Release);
}

/// Сбрасывает отмену перед запуском нового теста.
///
/// Вызывать непосредственно перед spawn тестовой задачи, без await между
/// сбросом и spawn: отмена, пришедшая уже после завершения предыдущего
/// теста, не должна отравлять следующий, а отмена нового теста после spawn
/// при этом не потеряется.
pub fn clear_cancel() {
    TEST_CANCELLED.store(false, Ordering::Release);
}

pub struct TestGuard;

impl TestGuard {
    pub fn acquire() -> Result<Self> {
        TEST_RUNNING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| DaemonError::Tester("test already running".into()))?;
        // Отмену здесь не сбрасываем: команда могла прийти между spawn задачи
        // и этим захватом, и сброс заставил бы отменённый тест идти целиком.
        // Флаг очищает Drop предыдущего guard.
        Ok(Self)
    }
}

impl Drop for TestGuard {
    fn drop(&mut self) {
        TEST_CANCELLED.store(false, Ordering::Release);
        TEST_RUNNING.store(false, Ordering::Release);
    }
}

/// RAII-откат temporary IPSet override.
pub struct TestIpsetOverride {
    pub path: PathBuf,
    pub original: String,
    pub temporary: String,
}

impl Drop for TestIpsetOverride {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn target_from_value(name: impl Into<String>, value: &str) -> Option<Target> {
    let name = name.into();
    if let Some(host) = value.strip_prefix("PING:") {
        let host = host.trim();
        if host.is_empty() {
            return None;
        }
        return Some(Target {
            name,
            url: None,
            host: host.to_string(),
            addr: None,
        });
    }
    let url = reqwest::Url::parse(value).ok()?;
    if url.scheme() != "https" {
        return None;
    }
    let host = url.host_str()?.to_string();
    Some(Target {
        name,
        url: Some(url.to_string()),
        host,
        addr: None,
    })
}

pub fn parse_target_line(line: &str) -> Option<Target> {
    let line = line.trim().trim_start_matches('\u{feff}');
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (name, value) = line.split_once('=')?;
    let name = name.trim();
    let value = value.trim().trim_matches('"');
    if name.is_empty() || value.is_empty() {
        return None;
    }
    target_from_value(name, value)
}

/// Предельный размер пользовательского `targets.txt`: список целей мал,
/// а неограниченное чтение в службе недопустимо.
const MAX_TARGETS_BYTES: u64 = 256 * 1024;

fn default_standard_targets() -> Vec<Target> {
    DEFAULT_TARGETS
        .iter()
        .filter_map(|(n, v)| target_from_value(*n, v))
        .collect()
}

pub fn load_standard_targets(root: &Path) -> Result<Vec<Target>> {
    use std::io::Read;

    let path = root.join("utils").join("targets.txt");
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        // Отсутствие файла — штатный переход к набору по умолчанию.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(default_standard_targets());
        }
        Err(e) => return Err(e.into()),
    };
    if file.metadata()?.len() > MAX_TARGETS_BYTES {
        return Err(DaemonError::Tester(format!(
            "targets.txt is larger than {MAX_TARGETS_BYTES} bytes"
        )));
    }
    let mut content = String::new();
    // Лимит проверяем и при чтении: файл мог вырасти после metadata.
    file.take(MAX_TARGETS_BYTES + 1)
        .read_to_string(&mut content)?;
    if content.len() as u64 > MAX_TARGETS_BYTES {
        return Err(DaemonError::Tester(format!(
            "targets.txt is larger than {MAX_TARGETS_BYTES} bytes"
        )));
    }
    let configured = content
        .lines()
        .filter_map(parse_target_line)
        .collect::<Vec<_>>();
    Ok(if configured.is_empty() {
        default_standard_targets()
    } else {
        configured
    })
}

async fn load_standard_targets_blocking(root: PathBuf) -> Result<Vec<Target>> {
    tokio::task::spawn_blocking(move || load_standard_targets(&root))
        .await
        .map_err(|e| DaemonError::Tester(format!("targets load task: {e}")))?
}

/// TCP-подключение с привязкой к исходному порту (как `tester::connect`).
///
/// `Err` возвращается только при bind-ошибке занятого порта диапазона:
/// вызывающий обязан взять следующий порт, а не записывать стратегии
/// сетевой провал. Остальные неудачи — обычный `Ok(None)`.
pub async fn tcp_latency_port(
    host: &str,
    src_port: Option<u16>,
    addr_hint: Option<std::net::SocketAddr>,
) -> std::result::Result<Option<i32>, String> {
    let started = Instant::now();
    let addr = match addr_hint {
        Some(a) => a,
        None => match resolve_addr(host).await {
            Ok(a) => a,
            Err(_) => return Ok(None),
        },
    };
    let connected =
        crate::tester::connect_addr_for_test_async(addr, src_port, Duration::from_secs(2)).await;
    let connected = match connected {
        Ok(stream) => stream,
        Err(e) if e.starts_with("bind ") => return Err(e),
        _ => return Ok(None),
    };
    drop(connected);
    Ok(Some(
        started.elapsed().as_millis().min(i32::MAX as u128) as i32
    ))
}

// --- Параллельные пробы: прямой socket2 + rustls с bind к исходному порту ---
//
// reqwest не умеет биндить локальный TCP-порт (проверено: `local_address` — только
// IP). Поэтому для параллельного теста (каждая стратегия в своём диапазоне портов)
// HTTP/1.1 запрос делается вручную поверх rustls, как в `tester::probe_tls`.

/// Одна HTTPS-проба GET с привязкой к `src_port`. Возвращает Ok(прочитано байт) или Err(причина).
pub async fn http_probe_port(
    host: &str,
    path: &str,
    src_port: Option<u16>,
    timeout: Duration,
    handshake_timeout: Duration,
    addr_hint: Option<std::net::SocketAddr>,
) -> std::result::Result<u64, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let host_owned = host.to_string();
    let path_owned = path.to_string();
    // Предразрешённый адрес (DoH в начале теста) или резолв на лету (fallback).
    let addr = match addr_hint {
        Some(a) => a,
        None => resolve_addr(&host_owned).await?,
    };
    // Соединение + TLS: rustls, ALPN http/1.1.
    let mut tls_stream = {
        let stream =
            crate::tester::connect_addr_for_test_async(addr, src_port, handshake_timeout).await?;
        let connector = tls_connector();
        let server_name = rustls::pki_types::ServerName::try_from(host_owned.clone())
            .map_err(|e| format!("bad server name {host_owned}: {e}"))?
            .to_owned();
        tokio::time::timeout(handshake_timeout, connector.connect(server_name, stream))
            .await
            .map_err(|_| "TLS handshake timeout".to_string())?
            .map_err(|e| format!("TLS handshake: {e}"))?
    };

    let request = format!(
        "GET {path_owned} HTTP/1.1\r\nHost: {host_owned}\r\nUser-Agent: otd-strategy-test/{}\r\nAccept: */*\r\nRange: bytes=0-0\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    tokio::time::timeout(timeout, tls_stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| "write timeout".to_string())?
        .map_err(|e| format!("write: {e}"))?;

    // Читаем начало ответа и проверяем, что это настоящий HTTP, а не мусор или
    // страница-заглушка без HTTP-статуса. Обычный статус сервера (включая 404)
    // доказывает, что TLS и HTTP дошли; 403/451/503 считаем блокировкой или
    // заглушкой, а не успешным обходом.
    let mut response = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    while response.len() < 4096 {
        let read = tokio::time::timeout(timeout, tls_stream.read(&mut buf))
            .await
            .map_err(|_| "read timeout".to_string())?
            .map_err(|e| format!("read: {e}"))?;
        if read == 0 {
            break;
        }
        response.extend_from_slice(&buf[..read]);
        if response.windows(2).any(|w| w == b"\r\n") {
            break;
        }
    }
    if response.is_empty() {
        return Err("connection closed".to_string());
    }
    let head = String::from_utf8_lossy(&response);
    let status_line = head.lines().next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let status_code = parts.next().and_then(|s| s.parse::<u16>().ok());
    if !version.starts_with("HTTP/") || status_code.is_none() {
        return Err(format!("not an HTTP response: {status_line}"));
    }
    if let Some(code @ (403 | 451 | 503)) = status_code {
        return Err(format!("HTTP {code} blocked"));
    }
    Ok(response.len() as u64)
}

/// DoH-резолвер для целей теста (Google), без fallback на системный DNS.
///
/// Системный DNS может быть подменён провайдером (Smart DNS Guard это ловит),
/// поэтому пробы резолвят только через DoH — иначе все стратегии «не проходят»
/// из-за резолва в мусорный IP, а не из-за самого обхода.
///
/// Один на весь тест: резолвер держит пул соединений к 8.8.8.8, создавать его
/// на каждую пробу (сотни раз) — дорого и медленно.
#[derive(Clone)]
pub struct TestResolver {
    doh: Option<hickory_resolver::TokioResolver>,
}

impl Default for TestResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl TestResolver {
    pub fn new() -> Self {
        let config =
            hickory_resolver::config::ResolverConfig::https(&hickory_resolver::config::GOOGLE);
        let doh = hickory_resolver::TokioResolver::builder_with_config(
            config,
            hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
        )
        .build()
        .ok();
        Self { doh }
    }

    /// Резолвит `host` только через DoH. Возвращает SocketAddr:443.
    pub async fn resolve_addr(
        &self,
        host: &str,
    ) -> std::result::Result<std::net::SocketAddr, String> {
        // IP-адрес (PING-цели) — резолв не нужен.
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(std::net::SocketAddr::new(ip, 443));
        }
        let resolver = self
            .doh
            .as_ref()
            .ok_or_else(|| "DoH resolver unavailable".to_string())?;
        let lookup = tokio::time::timeout(Duration::from_secs(4), resolver.lookup_ip(host))
            .await
            .map_err(|_| format!("DoH resolve timeout for {host}"))?
            .map_err(|e| format!("DoH resolve {host}: {e}"))?;
        let ip = lookup
            .iter()
            .find(|ip| ip.is_ipv4())
            .or_else(|| lookup.iter().next())
            .ok_or_else(|| format!("DoH returned no address for {host}"))?;
        Ok(std::net::SocketAddr::new(ip, 443))
    }
}

/// Резолвит `host` только через DoH (одноразовый резолвер).
async fn resolve_addr(host: &str) -> std::result::Result<std::net::SocketAddr, String> {
    TestResolver::new().resolve_addr(host).await
}

/// Резолвит все цели через DoH один раз (заполняет `Target.addr`).
/// Конкурентно, но ограниченно; цель без резолва остаётся с `addr=None` (fallback на лету).
async fn pre_resolve(mut targets: Vec<Target>, resolver: &TestResolver) -> Vec<Target> {
    if TEST_CANCELLED.load(Ordering::Acquire) {
        return targets;
    }
    let sem = Arc::new(Semaphore::new(CONCURRENCY));
    let mut set = tokio::task::JoinSet::new();
    for (i, t) in targets.iter().enumerate() {
        let resolver = resolver.clone();
        let host = t.host.clone();
        let sem = Arc::clone(&sem);
        set.spawn(async move {
            let _p = sem.acquire().await.ok();
            (i, resolver.resolve_addr(&host).await.ok())
        });
    }
    loop {
        tokio::select! {
            joined = set.join_next() => {
                match joined {
                    Some(Ok((i, addr))) => {
                        if let Some(a) = addr {
                            targets[i].addr = Some(a);
                        }
                    }
                    Some(Err(_)) => {}
                    None => break,
                }
            }
            _ = cancel_notified() => {
                set.abort_all();
                while set.join_next().await.is_some() {}
                break;
            }
        }
    }
    let resolved = targets.iter().filter(|t| t.addr.is_some()).count();
    tracing::info!(
        resolved,
        total = targets.len(),
        "strategy_test: targets pre-resolved (DoH)"
    );
    targets
}

/// rustls-коннектор для тестовых проб (Mozilla roots, ALPN http/1.1).
/// Кэшируется: RootCertStore (100+ сертов) не парсится на каждую пробу.
fn tls_connector() -> tokio_rustls::TlsConnector {
    static CONNECTOR: std::sync::OnceLock<tokio_rustls::TlsConnector> = std::sync::OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut config = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        })
        .clone()
}

async fn standard_target(
    target: Target,
    ports: ProbePorts,
    plan: ProbePlan,
) -> (String, shared::TestGroup, i32, i32, Option<i32>, bool) {
    let mut port_exhausted = false;
    // Latency-проба обрабатывает занятые порты так же, как HTTP-пробы:
    // берёт следующий порт диапазона вместо ложного ping_fail.
    let mut latency = None;
    // Скрининг latency не меряет: она не влияет на отбор лидеров по HTTP.
    let mut latency_done = !plan.latency;
    for _ in 0..if plan.latency { 8 } else { 0 } {
        let Ok(src_port) = ports.next() else { break };
        match tcp_latency_port(&target.host, src_port, target.addr).await {
            Ok(value) => {
                latency = value;
                latency_done = true;
                break;
            }
            Err(_) => continue,
        }
    }
    if !latency_done {
        port_exhausted = true;
    }
    let mut ok = 0;
    let mut error = 0;
    if let Some(url) = target.url.as_deref() {
        // Путь из URL (`/`, `/path`) для ручного HTTP-запроса.
        let path = reqwest::Url::parse(url)
            .map(|u| {
                let p = u.path();
                if p.is_empty() {
                    "/".to_string()
                } else {
                    p.to_string()
                }
            })
            .unwrap_or_else(|_| "/".to_string());
        // Три пробы: общий HTTP/1.1, затем TLS1.2-only и TLS1.3-only (как zapret-ui).
        // rustls-коннектор один, версии TLS не зажимаем per-probe (сервер сам выберет) —
        // считаем повторные попытки полного плана для устойчивости к флакам;
        // скрининг делает одну попытку и только отбирает лидеров.
        for attempt in 0..plan.attempts {
            if TEST_CANCELLED.load(Ordering::Acquire) {
                break;
            }
            // Занятый чужой программой порт диапазона — не провал стратегии:
            // проба берёт следующий порт. Сеть при этом ещё не трогалась,
            // bind происходит до подключения.
            let mut outcome = None;
            for _ in 0..8 {
                let Ok(src_port) = ports.next() else { break };
                let result = http_probe_port(
                    &target.host,
                    &path,
                    src_port,
                    plan.standard_timeout,
                    plan.handshake_timeout,
                    target.addr,
                )
                .await;
                if matches!(&result, Err(e) if e.starts_with("bind ")) {
                    continue;
                }
                outcome = Some((src_port, result));
                break;
            }
            let Some((src_port, result)) = outcome else {
                port_exhausted = true;
                error += (plan.attempts - attempt) as i32;
                break;
            };
            match result {
                Ok(_) => ok += 1,
                Err(e) => {
                    error += 1;
                    tracing::debug!(target = %target.name, port = ?src_port, error = %e, "standard probe failed");
                }
            }
        }
    }
    (
        target.name,
        target_group(&target.host),
        ok,
        error,
        latency,
        port_exhausted,
    )
}

#[derive(Deserialize)]
struct DpiSuiteEntry {
    #[serde(default)]
    id: String,
    host: String,
}

pub async fn load_dpi_targets() -> Vec<Target> {
    if let Ok(host) = std::env::var("MONITOR_HOST") {
        let host = host
            .trim()
            .trim_start_matches("https://")
            .trim_end_matches('/');
        if let Some(target) = target_from_value("Custom", &format!("https://{host}")) {
            return vec![target];
        }
    }
    // Жёсткий общий дедлайн на загрузку DPI-целей: при подмене DNS (DoH выключен)
    // системный резолвер может висеть дольше таймаута клиента, и тест «не стартует».
    let fetch = async {
        let timeout = Duration::from_secs(5);
        let client = Client::builder()
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(3))
            .build()
            .ok()?;
        let response = client
            .get("https://hyperion-cs.github.io/dpi-checkers/ru/tcp-16-20/suite.v2.json")
            .send()
            .await
            .ok()?;
        response.json::<Vec<DpiSuiteEntry>>().await.ok()
    };
    let entries = tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(6), fetch) => {
            result.ok().flatten()
        }
        _ = cancel_notified() => None,
    };
    if let Some(entries) = entries {
        let targets = entries
            .into_iter()
            .filter_map(|entry| {
                target_from_value(
                    if entry.id.is_empty() {
                        entry.host.clone()
                    } else {
                        entry.id.clone()
                    },
                    &format!("https://{}", entry.host),
                )
            })
            .collect::<Vec<_>>();
        if !targets.is_empty() {
            return targets;
        }
    }
    [
        ("Discord", "https://discord.com"),
        ("YouTube", "https://www.youtube.com"),
        ("Google Video", "https://redirector.googlevideo.com"),
        ("Cloudflare", "https://www.cloudflare.com"),
    ]
    .into_iter()
    .filter_map(|(n, v)| target_from_value(n, v))
    .collect()
}

pub fn dpi_payload() -> Vec<u8> {
    let mut value = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b97f4a7c15);
    let mut payload = vec![0u8; 64 * 1024];
    for byte in &mut payload {
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        *byte = value as u8;
    }
    payload
}

/// DPI-проба: GET с `Range: bytes=0-65535` и чтение тела (объём через DPI).
/// Повторяем 3 раза для устойчивости к флакам, как в zapret-ui.
async fn dpi_target(
    target: Target,
    ports: ProbePorts,
    plan: ProbePlan,
) -> (String, shared::TestGroup, i32, i32, bool) {
    let mut ok = 0;
    let mut error = 0;
    let mut port_exhausted = false;
    let Some(url) = target.url.as_deref() else {
        return (
            target.name,
            target_group(&target.host),
            ok,
            error,
            port_exhausted,
        );
    };
    let path = reqwest::Url::parse(url)
        .map(|u| {
            let p = u.path();
            if p.is_empty() {
                "/".to_string()
            } else {
                p.to_string()
            }
        })
        .unwrap_or_else(|_| "/".to_string());
    for attempt in 0..plan.attempts {
        if TEST_CANCELLED.load(Ordering::Acquire) {
            break;
        }
        // Как и в standard: занятый порт диапазона заменяем следующим,
        // а не записываем стратегии сетевую ошибку.
        let mut outcome = None;
        for _ in 0..8 {
            let Ok(src_port) = ports.next() else { break };
            let result = http_probe_range(
                &target.host,
                &path,
                src_port,
                plan.dpi_timeout,
                plan.handshake_timeout,
                target.addr,
            )
            .await;
            if matches!(&result, Err(e) if e.starts_with("bind ")) {
                continue;
            }
            outcome = Some((src_port, result));
            break;
        }
        let Some((src_port, result)) = outcome else {
            port_exhausted = true;
            error += (plan.attempts - attempt) as i32;
            break;
        };
        match result {
            Ok(_) => ok += 1,
            Err(e) => {
                error += 1;
                tracing::debug!(target = %target.name, port = ?src_port, error = %e, "dpi probe failed");
            }
        }
    }
    (
        target.name,
        target_group(&target.host),
        ok,
        error,
        port_exhausted,
    )
}

/// HTTPS-проба с `Range: bytes=0-65535` (чтение объёма — DPI-признак).
pub async fn http_probe_range(
    host: &str,
    path: &str,
    src_port: Option<u16>,
    timeout: Duration,
    handshake_timeout: Duration,
    addr_hint: Option<std::net::SocketAddr>,
) -> std::result::Result<u64, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let host_owned = host.to_string();
    let path_owned = path.to_string();
    let addr = match addr_hint {
        Some(a) => a,
        None => resolve_addr(&host_owned).await?,
    };
    let mut tls_stream = {
        let stream =
            crate::tester::connect_addr_for_test_async(addr, src_port, handshake_timeout).await?;
        let connector = tls_connector();
        let server_name = rustls::pki_types::ServerName::try_from(host_owned.clone())
            .map_err(|e| format!("bad server name {host_owned}: {e}"))?
            .to_owned();
        tokio::time::timeout(handshake_timeout, connector.connect(server_name, stream))
            .await
            .map_err(|_| "TLS handshake timeout".to_string())?
            .map_err(|e| format!("TLS handshake: {e}"))?
    };

    let request = format!(
        "GET {path_owned} HTTP/1.1\r\nHost: {host_owned}\r\nUser-Agent: otd-strategy-test/{}\r\nAccept: */*\r\nRange: bytes=0-65535\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    tokio::time::timeout(timeout, tls_stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| "write timeout".to_string())?
        .map_err(|e| format!("write: {e}"))?;

    // Читаем до 64 КБ или конца/таймаута прогресса. Начало ответа сохраняем
    // отдельно: большой поток страницы-заглушки с 403/451/503 — не успех.
    let mut buf = vec![0u8; 16 * 1024];
    let mut total = 0u64;
    let mut head = Vec::with_capacity(4096);
    let deadline = Instant::now() + timeout;
    loop {
        if total >= 64 * 1024 {
            return Ok(total);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return if total >= DPI_MIN_BYTES {
                Ok(total)
            } else {
                Err(format!("dpi stream too short: {total} bytes"))
            };
        }
        match tokio::time::timeout(
            remaining.min(Duration::from_millis(900)),
            tls_stream.read(&mut buf),
        )
        .await
        {
            Ok(Ok(0)) => {
                return if total >= DPI_MIN_BYTES {
                    Ok(total)
                } else {
                    Err(format!("dpi stream closed after {total} bytes"))
                };
            }
            Ok(Ok(n)) => {
                total += n as u64;
                if head.len() < 4096 {
                    let take = (4096 - head.len()).min(n);
                    head.extend_from_slice(&buf[..take]);
                }
                if let Some(code) = http_status_code(&head) {
                    if matches!(code, 403 | 451 | 503) {
                        return Err(format!("HTTP {code} blocked"));
                    }
                    if head.len() >= 4096 && !head.windows(2).any(|w| w == b"\r\n") {
                        return Err("not an HTTP response".to_string());
                    }
                } else if head.len() >= 4096 || head.windows(2).any(|w| w == b"\r\n") {
                    return Err("not an HTTP response".to_string());
                }
            }
            Ok(Err(e)) => {
                return if total >= DPI_MIN_BYTES {
                    Ok(total)
                } else {
                    Err(format!("read after {total} bytes: {e}"))
                };
            }
            Err(_) => {
                return if total >= DPI_MIN_BYTES {
                    Ok(total)
                } else {
                    Err(format!("dpi stream stalled after {total} bytes"))
                };
            }
        }
    }
}

fn http_status_code(head: &[u8]) -> Option<u16> {
    let text = String::from_utf8_lossy(head);
    let mut parts = text.lines().next()?.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse().ok()
}

/// temporary IPSet override для DPI: `ipset-test-any.txt`, RAII-remove.
pub fn test_ipset_override(root: &Path) -> Result<TestIpsetOverride> {
    let temporary = root.join("lists").join("ipset-test-any.txt");
    std::fs::write(&temporary, b"")?;
    Ok(TestIpsetOverride {
        path: temporary,
        // В аргументах стратегии плейсхолдер ещё не раскрыт: раскрытие {LISTS}
        // происходит только внутри winws::spawn. Поэтому заменяем именно
        // плейсхолдерную форму, а не готовый абсолютный путь.
        original: "{LISTS}ipset-all.txt".to_string(),
        temporary: "{LISTS}ipset-test-any.txt".to_string(),
    })
}

async fn test_ipset_override_blocking(root: PathBuf) -> Result<TestIpsetOverride> {
    tokio::task::spawn_blocking(move || test_ipset_override(&root))
        .await
        .map_err(|e| DaemonError::Tester(format!("ipset override task: {e}")))?
}

/// Возвращает результаты и признак потерянной задачи: паника пробы не должна
/// молча уменьшать знаменатель и обходить последовательный перепровер.
async fn run_with_concurrency<F, Fut, T>(
    items: Vec<T>,
    concurrency: usize,
    make: F,
) -> (Vec<Fut::Output>, bool)
where
    F: Fn(T) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future + Send + 'static,
    Fut::Output: Send + 'static,
    T: Send + 'static,
{
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let make = Arc::new(make);
    let mut set = tokio::task::JoinSet::new();
    for item in items {
        if TEST_CANCELLED.load(Ordering::Acquire) {
            break;
        }
        let sem = sem.clone();
        let make = make.clone();
        set.spawn(async move {
            let _permit = sem.acquire().await.ok();
            make(item).await
        });
    }
    let mut out = Vec::new();
    let mut lost = false;
    // Отмена слушается немедленно, а не только между завершениями задач.
    loop {
        tokio::select! {
            res = set.join_next() => {
                match res {
                    Some(Ok(v)) => out.push(v),
                    Some(Err(e)) => {
                        lost = true;
                        tracing::warn!(error = %e, "strategy test probe task lost");
                    }
                    None => break,
                }
                if TEST_CANCELLED.load(Ordering::Acquire) {
                    set.abort_all();
                    while set.join_next().await.is_some() {}
                    break;
                }
            }
            _ = cancel_notified() => {
                set.abort_all();
                while set.join_next().await.is_some() {}
                break;
            }
        }
    }
    (out, lost)
}

/// Просыпается, когда выставлен `TEST_CANCELLED` (поллинг, AtomicBool не является async).
async fn cancel_notified() {
    while !TEST_CANCELLED.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// standard-набор: счёт проб и признак исчерпания диапазона портов.
async fn run_standard_counts(
    ports: ProbePorts,
    targets: Vec<Target>,
    plan: ProbePlan,
) -> (i32, i32, i32, i32, i64, i64, bool, bool, GroupCounts) {
    let concurrency = ports.concurrency();
    let (results, probe_lost) = run_with_concurrency(targets, concurrency, move |target| {
        let ports = ports.clone();
        async move { standard_target(target, ports, plan).await }
    })
    .await;
    let (mut http_ok, mut http_error, mut ping_ok, mut ping_fail) = (0, 0, 0, 0);
    let (mut ping_sum, mut ping_count) = (0i64, 0i64);
    let mut port_exhausted = false;
    let mut groups = GroupCounts::default();
    let mut first_err: Option<String> = None;
    for (target, group, ok, error, latency, exhausted) in results {
        http_ok += ok;
        http_error += error;
        // Только HTTP-пробы: latency/ping в групповой счёт не входит.
        groups.add(group, ok, error);
        port_exhausted |= exhausted;
        if error > 0 && first_err.is_none() {
            first_err = Some(format!("{target}: ok={ok} err={error}"));
        }
        if plan.latency {
            if let Some(ms) = latency {
                ping_ok += 1;
                ping_sum += i64::from(ms);
                ping_count += 1;
            } else {
                ping_fail += 1;
            }
        }
    }
    if let Some(fe) = first_err {
        tracing::debug!(first_error = %fe, "standard counts first failing target");
    }
    (
        http_ok,
        http_error,
        ping_ok,
        ping_fail,
        ping_sum,
        ping_count,
        port_exhausted,
        probe_lost,
        groups,
    )
}

/// dpi-набор: (ok, error, диапазон портов исчерпан).
async fn run_dpi_counts(
    ports: ProbePorts,
    targets: Vec<Target>,
    plan: ProbePlan,
) -> (i32, i32, bool, bool, GroupCounts) {
    let concurrency = ports.concurrency();
    let (results, probe_lost) = run_with_concurrency(targets, concurrency, move |target| {
        let ports = ports.clone();
        async move { dpi_target(target, ports, plan).await }
    })
    .await;
    let mut ok = 0;
    let mut error = 0;
    let mut port_exhausted = false;
    let mut groups = GroupCounts::default();
    for (_t, group, o, e, exhausted) in results {
        ok += o;
        error += e;
        groups.add(group, o, e);
        port_exhausted |= exhausted;
    }
    (ok, error, port_exhausted, probe_lost, groups)
}

/// Помечает результат невалидным, если пробам не хватило портов диапазона
/// или задача пробы потеряна. Такой счёт нельзя показывать как измеренный:
/// стратегию перепроверят последовательно на эфемерных портах.
fn invalidate_if_probe_invalid(
    mut result: TestResult,
    exhausted: bool,
    probe_lost: bool,
) -> TestResult {
    if exhausted || probe_lost {
        result.status = "failed".to_string();
        result.score = 0;
        result.invalid_reason = Some(if probe_lost {
            "test probe task was lost".to_string()
        } else {
            "parallel test could not allocate a usable local port".to_string()
        });
        result.better_than_baseline = Some(false);
        if let Some(reason) = result.invalid_reason.clone() {
            result.invalidate_groups(&reason);
        }
    }
    result
}

/// Собрать `standard` `TestResult`.
async fn run_standard(
    config: String,
    ports: ProbePorts,
    targets: Vec<Target>,
    plan: ProbePlan,
) -> TestResult {
    let (
        http_ok,
        http_error,
        ping_ok,
        ping_fail,
        ping_sum,
        ping_count,
        exhausted,
        probe_lost,
        groups,
    ) = run_standard_counts(ports, targets, plan).await;
    let avg = if ping_count > 0 {
        ((ping_sum + ping_count / 2) / ping_count) as i32
    } else {
        0
    };
    let mut result = TestResult::from_counts(config, http_ok, http_error, ping_ok, ping_fail, avg);
    result.groups = build_group_outcomes(&groups);
    invalidate_if_probe_invalid(result, exhausted, probe_lost)
}

/// Собрать `dpi` `TestResult`.
async fn run_dpi(
    config: String,
    ports: ProbePorts,
    targets: Vec<Target>,
    plan: ProbePlan,
) -> TestResult {
    let (ok, error, exhausted, probe_lost, groups) = run_dpi_counts(ports, targets, plan).await;
    let mut result = TestResult::from_counts(config, ok, error, 0, 0, 0);
    result.groups = build_group_outcomes(&groups);
    invalidate_if_probe_invalid(result, exhausted, probe_lost)
}

/// Префлайт перед тестом (`PrecheckTestsResult` в zapret-ui).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PrecheckTestsResult {
    pub service_installed: bool,
    pub service_running: bool,
    pub winws_running: bool,
    pub is_admin: bool,
    pub strategies_count: usize,
}

pub fn precheck(
    is_admin: bool,
    service_running: bool,
    winws_running: bool,
    strategies_count: usize,
) -> PrecheckTestsResult {
    PrecheckTestsResult {
        service_installed: true,
        service_running,
        winws_running,
        is_admin,
        strategies_count,
    }
}

/// `is_local` хелпер для temp ipset/локальных целей.
pub fn ip_is_local(ip: IpAddr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || match ip {
            IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_unique_local(),
        }
}

/// RAII: остановить winws2 при drop (как RunningStrategy).
struct RunningStrategy {
    child: crate::winws::WinwsProcess,
}

// Drop RunningStrategy не вызывает блокирующий kill(): поле child само
// неблокирующе убьёт winws2 и закроет Job Object в WinwsProcess::drop.
// Подтверждённая остановка делается только через stop_running_strategy.

/// Отказ от измерения при чужом winws2: его фильтр загрязнит все пробы.
/// Сканирование процессов унесено из Tokio worker в spawn_blocking.
async fn ensure_no_external_winws() -> Result<()> {
    let pids = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::task::spawn_blocking(crate::winws::running_winws_pids),
    )
    .await
    .map_err(|_| DaemonError::Tester("winws2 scan timed out".into()))?
    .map_err(|e| DaemonError::Tester(format!("winws2 scan task failed: {e}")))??;
    if pids.is_empty() {
        return Ok(());
    }
    Err(DaemonError::Tester(format!(
        "Найден запущенный winws2 (PID {}). Остановите другой обход перед тестом, иначе результат будет ложным.",
        pids.iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    )))
}

/// Останавливает тестовый winws2 вне Tokio worker и ждёт освобождения
/// WinDivert-фильтра. Используется на всех выходах после spawn, включая
/// отмену и раннее падение, а не только после успешных проб.
async fn stop_running_strategy(process: RunningStrategy) -> bool {
    let stopped = tokio::task::spawn_blocking(move || {
        let mut process = process;
        process.child.kill()
    })
    .await;
    let stopped = match stopped {
        Ok(Ok(())) => true,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "test winws stop failed");
            false
        }
        Err(e) => {
            tracing::warn!(error = %e, "test winws stop task failed");
            false
        }
    };
    tokio::time::sleep(Duration::from_millis(250)).await;
    stopped
}

/// Контекст теста (общие данные всех стратегий и последовательного перепроверa).
struct TestCtx {
    provider: Arc<crate::core_provider::FlowsealProvider>,
    test_kind: TestKind,
    standard_targets: Arc<Vec<Target>>,
    dpi_targets: Arc<Vec<Target>>,
    ipset_override: Option<Arc<TestIpsetOverride>>,
    plan: ProbePlan,
    /// Результаты контрольного прогона «без winws2» (baseline честности).
    baseline: Option<Arc<BaselineStats>>,
}

/// Контрольные параметры прогона «без обхода» по тем же наборам проб,
/// которые потом гоняются под стратегией (standard и/или dpi).
#[derive(Debug, Clone, Copy)]
struct BaselineStats {
    http_ok: i32,
    http_error: i32,
    /// Разбивка того же baseline-прогона по группам; отдельный прогон
    /// для групп не делается.
    groups: GroupCounts,
}

/// Порог «лучше голой сети»: не пара случайных проб, а заметный прирост
/// и по числу, и по доле успешных проб.
///
/// Порог смягчён после живого прогона у Ростелекома: baseline дал 44/144,
/// лучшие стратегии — 52/144, и прежнее требование +9 проб записало все
/// 21 стратегию в провалы из-за одной пробы. Теперь для полного прогона
/// достаточно +6 проб и +4 процентных пункта; цена — чуть больший риск
/// ложного победителя, поэтому прирост в 2–5 проб на полном прогоне
/// по-прежнему не считается подтверждённым.
fn counts_better_than_baseline(
    http_ok: i32,
    total: i32,
    baseline_http_ok: i32,
    baseline_total: i32,
) -> bool {
    if total <= 0 || baseline_total <= 0 {
        return false;
    }
    let required_gain = if total >= 72 {
        6
    } else if total >= 36 {
        4
    } else {
        2
    };
    let rate = http_ok * 100 / total;
    let baseline_rate = baseline_http_ok * 100 / baseline_total;
    http_ok >= baseline_http_ok + required_gain && rate >= baseline_rate + 4
}

fn is_better_than_baseline(result: &TestResult, baseline: &BaselineStats) -> bool {
    counts_better_than_baseline(
        result.http_ok,
        result.http_ok + result.http_error,
        baseline.http_ok,
        baseline.http_ok + baseline.http_error,
    )
}

/// Завершает групповые результаты после суммарного вердикта измерения.
///
/// Групповой `better_than_baseline` считается тем же пороговым кодом, что и
/// суммарный. Отсутствующая в baseline группа не становится провалом:
/// сравнение остаётся `None`, а проход группы честно понижается до degraded.
/// Invalid/degraded всего измерения, скрининг и отсутствие сигнала готовности
/// не дают группе стать confirmed.
fn finalize_group_outcomes(
    result: &mut TestResult,
    baseline: Option<&BaselineStats>,
    screening: bool,
    ready_signal_seen: bool,
) {
    if let Some(reason) = result.invalid_reason.clone() {
        result.invalidate_groups(&reason);
        return;
    }
    let overall_degraded = result.degraded_reason.clone();
    for group in &mut result.groups {
        group.better_than_baseline = match baseline {
            Some(baseline) => {
                let baseline_group = baseline.groups.get(group.group);
                (group.http_total > 0 && baseline_group.total() > 0).then(|| {
                    counts_better_than_baseline(
                        i32::try_from(group.http_ok).unwrap_or(i32::MAX),
                        i32::try_from(group.http_total).unwrap_or(i32::MAX),
                        baseline_group.http_ok,
                        baseline_group.total(),
                    )
                })
            }
            None => None,
        };
        if group.better_than_baseline == Some(false) {
            group.ok = false;
        }
        let mut degraded = Vec::new();
        if let Some(reason) = overall_degraded.as_deref() {
            degraded.push(reason.to_string());
        } else if screening {
            degraded.push("screening measurement was not sequentially confirmed".to_string());
        }
        if group.ok
            && !ready_signal_seen
            && !degraded
                .iter()
                .any(|reason| reason.contains("capture ready signal"))
        {
            degraded.push("winws capture ready signal was not seen".to_string());
        }
        match baseline {
            None if group.ok && !degraded.iter().any(|reason| reason.contains("baseline")) => {
                degraded.push("baseline without bypass was not measured".to_string());
            }
            Some(baseline) if group.ok && baseline.groups.get(group.group).total() <= 0 => {
                degraded
                    .push("baseline without bypass was not measured for this group".to_string());
            }
            _ => {}
        }
        group.invalid_reason = None;
        group.degraded_reason = if degraded.is_empty() {
            None
        } else {
            Some(degraded.join("; "))
        };
    }
}

/// Тест одной стратегии.
///
/// При `slot = None` это эталонный последовательный запуск как в проде:
/// полный пресет и обычные эфемерные порты. При `Some(slot)` к тому же
/// пресету добавляется только `--wf-raw-filter` по диапазону локальных
/// портов (AND, а не замена и не OR) и разный приоритет; `--wf-dup-check`
/// не отключаем, потому что фильтры диапазонов различны. Перед пробами
/// отдельный `--wf-save` доказывает, что диапазон попал в итоговый фильтр
/// отдельным конъюнктом; без этого доказательства результат невалиден.
async fn run_one_strategy(
    ctx: Arc<TestCtx>,
    preset_id: String,
    slot: Option<crate::runner::PortSlot>,
) -> TestResult {
    let mut strategy = match crate::core_provider::CoreProvider::parse_strategy(
        ctx.provider.as_ref(),
        &preset_id,
    ) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(strategy = preset_id.as_str(), error = %e, "test parse_strategy failed");
            return TestResult::failed_with_reason(
                preset_id,
                format!("winws start: parse strategy failed: {e}"),
            );
        }
    };
    if let Some(ipset) = ctx.ipset_override.as_ref() {
        for arg in &mut strategy.args {
            *arg = arg.replace(&ipset.original, &ipset.temporary);
        }
        if strategy
            .args
            .iter()
            .any(|arg| arg.to_ascii_lowercase().contains("ipset-all"))
        {
            return TestResult::failed_with_reason(
                preset_id,
                "ipset override did not apply to strategy args".to_string(),
            );
        }
    }
    if let Some(slot) = slot {
        if let Err(e) = crate::runner::insert_isolation_args(&mut strategy.args, slot) {
            return TestResult::failed_with_reason(preset_id, e);
        }
        // Предварительная проверка фильтра отдельным процессом. Старая схема
        // верила факту запуска, хотя изоляция фактически не применялась.
        // Доказательство фильтра лежит не в общем temp, а в каталоге данных
        // службы. Непредсказуемое имя дополнительно защищает от подмены, а
        // symlink вместо каталога честно инвалидирует измерение.
        let preflight_dir = match crate::paths::data_dir() {
            Ok(dir) => dir.join("preflight"),
            Err(e) => {
                return TestResult::failed_with_reason(
                    preset_id,
                    format!("parallel filter preflight dir failed: {e}"),
                );
            }
        };
        match tokio::fs::symlink_metadata(&preflight_dir).await {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return TestResult::failed_with_reason(
                    preset_id,
                    "parallel filter preflight dir is not a real directory".to_string(),
                );
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Err(e) = tokio::fs::create_dir_all(&preflight_dir).await {
                    return TestResult::failed_with_reason(
                        preset_id,
                        format!("parallel filter preflight dir failed: {e}"),
                    );
                }
            }
            Err(e) => {
                return TestResult::failed_with_reason(
                    preset_id,
                    format!("parallel filter preflight dir failed: {e}"),
                );
            }
        }
        // Повторная проверка после create_dir_all: каталог мог появиться как
        // symlink между первой проверкой и созданием.
        match tokio::fs::symlink_metadata(&preflight_dir).await {
            Ok(metadata) if !metadata.file_type().is_symlink() && metadata.is_dir() => {}
            _ => {
                return TestResult::failed_with_reason(
                    preset_id,
                    "parallel filter preflight dir is not a real directory".to_string(),
                );
            }
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let counter = PREFLIGHT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let filter_path = preflight_dir.join(format!(
            "otd-wf-{}-{}-{}-{}-{}.txt",
            std::process::id(),
            nonce,
            counter,
            slot.first,
            slot.last
        ));
        // Старый файл с тем же диапазоном не должен подтвердить новый запуск.
        let _ = tokio::fs::remove_file(&filter_path).await;
        // Preflight тоже загружает winws2: сериализуем его тем же замком,
        // что и боевой старт, чтобы четыре процесса не делили процессор.
        let _preflight_guard = tokio::select! {
            guard = WINWS_STARTUP_LOCK.lock() => guard,
            _ = cancel_notified() => {
                return TestResult::failed_with_reason(preset_id, "test cancelled".to_string());
            }
        };
        let check_strategy = strategy.clone();
        let check_path = filter_path.clone();
        let saved = tokio::task::spawn_blocking(move || {
            crate::winws::WinwsProcess::save_filter(&check_strategy, &check_path)
        })
        .await;
        let _ = tokio::fs::remove_file(&filter_path).await;
        match saved {
            Ok(Ok(contents)) if crate::runner::saved_filter_matches(&contents, slot) => {}
            Ok(Ok(_)) => {
                return TestResult::failed_with_reason(
                    preset_id,
                    "parallel isolation missing from final WinDivert filter".to_string(),
                );
            }
            Ok(Err(e)) => {
                return TestResult::failed_with_reason(
                    preset_id,
                    format!("parallel filter preflight failed: {e}"),
                );
            }
            Err(e) => {
                return TestResult::failed_with_reason(
                    preset_id,
                    format!("parallel filter preflight task failed: {e}"),
                );
            }
        }
        if TEST_CANCELLED.load(Ordering::Acquire) {
            return TestResult::failed_with_reason(preset_id, "test cancelled".to_string());
        }
    }
    // Старт и готовность — по одному экземпляру за раз даже внутри
    // параллельной группы. Замок отпускается перед пробами ниже.
    if TEST_CANCELLED.load(Ordering::Acquire) {
        return TestResult::failed_with_reason(preset_id, "test cancelled".to_string());
    }
    // Отмена не должна ждать освобождения замка текущим экземпляром.
    let startup_guard = tokio::select! {
        guard = WINWS_STARTUP_LOCK.lock() => guard,
        _ = cancel_notified() => {
            return TestResult::failed_with_reason(preset_id, "test cancelled".to_string());
        }
    };
    if TEST_CANCELLED.load(Ordering::Acquire) {
        return TestResult::failed_with_reason(preset_id, "test cancelled".to_string());
    }
    // Spawn синхронный: уносим из Tokio worker, замок старта при этом держим.
    let spawn_strategy = strategy.clone();
    let mut process = match tokio::task::spawn_blocking(move || {
        crate::winws::WinwsProcess::spawn(&spawn_strategy)
    })
    .await
    {
        Ok(Ok(p)) => {
            tracing::info!(
                strategy = preset_id.as_str(),
                pid = p.pid(),
                "test winws started"
            );
            RunningStrategy { child: p }
        }
        Ok(Err(e)) => {
            tracing::warn!(strategy = preset_id.as_str(), error = %e, "test winws spawn failed");
            return TestResult::failed_with_reason(preset_id, format!("winws start failed: {e}"));
        }
        Err(e) => {
            tracing::warn!(strategy = preset_id.as_str(), error = %e, "test winws spawn task failed");
            return TestResult::failed_with_reason(
                preset_id,
                format!("winws start task failed: {e}"),
            );
        }
    };
    // Готовность: сигнал захвата из stdout, но не дольше паузы — pipe может
    // буферизоваться. Отмена во время ожидания немедленная, cleanup всё равно
    // дожидается смерти процесса и освобождения WinDivert.
    let ready_deadline = tokio::time::Instant::now() + crate::runner::TEST_WINWS_READY_DELAY;
    let mut ready_signal_seen = false;
    let mut cancelled = false;
    loop {
        if TEST_CANCELLED.load(Ordering::Acquire) {
            cancelled = true;
            break;
        }
        match process.child.try_wait() {
            Ok(Some(status)) => {
                tracing::warn!(strategy = preset_id.as_str(), %status, "test winws exited early");
                stop_running_strategy(process).await;
                return TestResult::failed_with_reason(
                    preset_id,
                    format!("winws exited early ({status})"),
                );
            }
            Ok(None) if process.child.is_ready() => {
                ready_signal_seen = true;
                break;
            }
            Ok(None) if tokio::time::Instant::now() >= ready_deadline => {
                tracing::warn!(
                    strategy = preset_id.as_str(),
                    "test winws ready signal not seen; proceeding on liveness after delay"
                );
                break;
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(strategy = preset_id.as_str(), error = %e, "test winws try_wait failed");
                stop_running_strategy(process).await;
                return TestResult::failed_with_reason(
                    preset_id,
                    format!("winws liveness check failed: {e}"),
                );
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            _ = cancel_notified() => {
                cancelled = true;
                break;
            }
        }
    }
    if cancelled {
        stop_running_strategy(process).await;
        return TestResult::failed_with_reason(preset_id, "test cancelled".to_string());
    }

    drop(startup_guard);

    let name = preset_id.clone();
    // Один аллокатор на standard+dpi: порт не повторяется внутри всего теста.
    let ports = match slot {
        Some(slot) => {
            ProbePorts::Allocated(Arc::new(crate::runner::PortAllocator::new_randomized(slot)))
        }
        None => ProbePorts::Ephemeral,
    };
    let mut result = match ctx.test_kind {
        TestKind::Standard => {
            run_standard(
                name.clone(),
                ports,
                (*ctx.standard_targets).clone(),
                ctx.plan,
            )
            .await
        }
        TestKind::Dpi => run_dpi(name.clone(), ports, (*ctx.dpi_targets).clone(), ctx.plan).await,
        TestKind::Combined => {
            let standard = run_standard(
                name.clone(),
                ports.clone(),
                (*ctx.standard_targets).clone(),
                ctx.plan,
            )
            .await;
            if TEST_CANCELLED.load(Ordering::Acquire) {
                standard
            } else {
                let dpi = run_dpi(name.clone(), ports, (*ctx.dpi_targets).clone(), ctx.plan).await;
                TestResult::from_combined(standard, dpi)
            }
        }
    };
    // winws2 обязан быть жив до конца проб. Если он умер посреди теста,
    // оставшиеся пробы шли по голой сети — это невалидный тест, а не
    // честный провал стратегии.
    let mut invalid_reason = match process.child.try_wait() {
        Ok(Some(status)) => {
            tracing::warn!(strategy = preset_id.as_str(), %status, "test winws exited during probes");
            Some(format!("winws exited during test ({status})"))
        }
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(strategy = preset_id.as_str(), error = %e, "test winws try_wait after probes failed");
            Some(format!("winws liveness check failed: {e}"))
        }
    };
    if invalid_reason.is_none() && TEST_CANCELLED.load(Ordering::Acquire) {
        // Неполный combined-прогон нельзя сравнивать с полными результатами.
        invalid_reason = Some("test cancelled".to_string());
    }
    if !stop_running_strategy(process).await && invalid_reason.is_none() {
        // Неподтверждённая смерть winws2 может загрязнить следующую группу.
        invalid_reason = Some("winws stop was not confirmed".to_string());
    }

    if let Some(reason) = invalid_reason {
        result.status = "failed".to_string();
        result.invalid_reason = Some(reason.clone());
        result.score = 0;
        result.better_than_baseline = Some(false);
        result.invalidate_groups(&reason);
    } else if let Some(reason) = result.invalid_reason.clone() {
        result.status = "failed".to_string();
        result.score = 0;
        result.better_than_baseline = Some(false);
        result.invalidate_groups(&reason);
    } else if let Some(b) = ctx.baseline.as_ref() {
        result.better_than_baseline = Some(is_better_than_baseline(&result, b));
    }

    if result.invalid_reason.is_none() {
        let mut degraded = Vec::new();
        // Screening — неполное измерение и для отрицательного результата:
        // он не должен выглядеть окончательным провалом полной проверки.
        if ctx.plan.screening {
            degraded.push("screening measurement was not sequentially confirmed");
        }
        if result.status == "success" || result.status == "partial" {
            if !ready_signal_seen {
                degraded.push("winws capture ready signal was not seen");
            }
            if ctx.baseline.is_none() {
                degraded.push("baseline without bypass was not measured");
            }
        }
        if !degraded.is_empty() {
            result.degraded_reason = Some(degraded.join("; "));
        }
    }
    finalize_group_outcomes(
        &mut result,
        ctx.baseline.as_deref(),
        ctx.plan.screening,
        ready_signal_seen,
    );

    tracing::info!(
        strategy = preset_id.as_str(),
        status = %result.status,
        http_ok = result.http_ok,
        http_error = result.http_error,
        ping_ok = result.ping_ok,
        ping_fail = result.ping_fail,
        score = result.score,
        better_than_baseline = result.better_than_baseline,
        invalid_reason = result.invalid_reason.as_deref(),
        "test strategy done"
    );
    result
}

/// Нужен ли последовательный перепровер параллельной группы.
///
/// Старые попытки показали два опасных признака: экземпляры падали сразу
/// после запуска либо все стратегии давали одинаковый счёт. Частичная утечка
/// изоляции может развести счёт всего на одну-две пробы из-за сетевого шума,
/// поэтому подозрительна и почти одинаковая группа, а не только полностью
/// совпадающая. Отмена перепровер не запускает.
fn batch_needs_sequential_recheck(
    results: &[TestResult],
    expected: usize,
    cancelled: bool,
) -> bool {
    if cancelled {
        return false;
    }
    // Потерянная задача группы: недостающую стратегию нельзя потом честно
    // назвать отменённой, группу надо измерить заново по очереди.
    if results.len() != expected {
        return true;
    }
    if results.iter().any(|result| {
        result
            .invalid_reason
            .as_deref()
            .is_some_and(|reason| reason != "test cancelled")
    }) {
        return true;
    }
    // Параллельный результат без сигнала захвата нельзя оставлять финальным:
    // последовательный перепровер даёт winws2 шанс подтвердить готовность.
    if results.iter().any(|result| {
        result
            .degraded_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("capture ready signal"))
    }) {
        return true;
    }
    if results.len() < 2 {
        return false;
    }
    let total = results[0].http_ok + results[0].http_error;
    if total <= 0
        || results
            .iter()
            .any(|result| result.http_ok + result.http_error != total)
    {
        // У всех стратегий один набор целей: разный знаменатель означает
        // потерянную пробу или неполный прогон, а не честный результат.
        return true;
    }
    let min_ok = results
        .iter()
        .map(|result| result.http_ok)
        .min()
        .unwrap_or(0);
    let max_ok = results
        .iter()
        .map(|result| result.http_ok)
        .max()
        .unwrap_or(0);
    // Разброс в пределах 5% проб при одинаковом знаменателе неотличим от
    // признака старых попыток «все стратегии одинаковые» с сетевым шумом и
    // частичной утечкой изоляции. Честно похожие стратегии от этого не
    // пострадают: их просто измерят последовательно, а параллельный счёт
    // не покажут как окончательный.
    max_ok - min_ok <= (total / 20).max(2)
}

/// Помечает все результаты группы невалидными и добивает отсутствующие.
fn invalidate_one_result(result: &mut TestResult, reason: &str) {
    result.status = "failed".to_string();
    result.score = 0;
    result.invalid_reason = Some(reason.to_string());
    result.better_than_baseline = Some(false);
    result.invalidate_groups(reason);
}

fn invalidate_batch_results(
    results: &mut Vec<TestResult>,
    batch: &[(usize, String)],
    reason: &str,
) {
    for result in results.iter_mut() {
        invalidate_one_result(result, reason);
    }
    for (_, preset_id) in batch {
        if !results.iter().any(|r| &r.config == preset_id) {
            results.push(TestResult::failed_with_reason(
                preset_id.clone(),
                reason.to_string(),
            ));
        }
    }
}

/// Эталонный последовательный путь: перед каждой стратегией проверяем, что
/// предыдущий winws2 действительно умер и чужой не появился. При блокировке
/// оставшиеся стратегии честно не измерены, а не стартуют поверх зомби.
async fn run_sequential_batch(
    ctx: Arc<TestCtx>,
    batch: &[(usize, String)],
    progress: Option<ProgressCallback>,
) -> (Vec<TestResult>, Option<String>) {
    let mut results = Vec::with_capacity(batch.len());
    for (index, (_, preset_id)) in batch.iter().enumerate() {
        if TEST_CANCELLED.load(Ordering::Acquire) {
            break;
        }
        if let Err(e) = ensure_no_external_winws().await {
            let reason = e.to_string();
            tracing::warn!(
                error = %e,
                strategy = preset_id.as_str(),
                "sequential strategy test blocked: winws2 still running"
            );
            // Чужой winws2 мог появиться во время предыдущей стратегии и
            // загрязнить её пробы: её результат тоже не измерен.
            if let Some(previous) = results.last_mut() {
                invalidate_one_result(previous, &reason);
            }
            for (_, remaining_id) in &batch[index..] {
                results.push(TestResult::failed_with_reason(
                    remaining_id.clone(),
                    reason.clone(),
                ));
            }
            if let Some(progress) = &progress {
                progress(u32::try_from(results.len()).unwrap_or(u32::MAX));
            }
            return (results, Some(reason));
        }
        results.push(run_one_strategy(Arc::clone(&ctx), preset_id.clone(), None).await);
        if let Some(progress) = &progress {
            progress(u32::try_from(results.len()).unwrap_or(u32::MAX));
        }
    }
    (results, None)
}

/// Запускает группу стратегий параллельно, если для каждой есть отдельный
/// диапазон портов. Одна стратегия и стратегии без диапазона идут эталонным
/// последовательным путём: параллельный запуск без изоляции запрещён.
/// Третий элемент — причина блокировки оставшихся групп оставшимся winws2.
async fn run_strategy_batch(
    ctx: Arc<TestCtx>,
    batch: &[(usize, String)],
    progress: Option<ProgressCallback>,
) -> (Vec<TestResult>, bool, Option<String>) {
    let parallel = batch.len() > 1
        && batch
            .iter()
            .all(|(index, _)| crate::runner::port_slot(*index).is_some());
    if !parallel {
        let (results, blocked_reason) = run_sequential_batch(ctx, batch, progress).await;
        return (results, false, blocked_reason);
    }

    let mut set = tokio::task::JoinSet::new();
    for (index, preset_id) in batch {
        let ctx = Arc::clone(&ctx);
        let preset_id = preset_id.clone();
        let slot = crate::runner::port_slot(*index);
        set.spawn(async move { run_one_strategy(ctx, preset_id, slot).await });
    }
    let mut results = Vec::with_capacity(batch.len());
    let mut completed = 0_u32;
    while let Some(joined) = set.join_next().await {
        completed = completed.saturating_add(1);
        if let Some(progress) = &progress {
            progress(completed);
        }
        match joined {
            Ok(result) => results.push(result),
            Err(e) => {
                tracing::warn!(error = %e, "parallel strategy test task failed");
            }
        }
    }
    (results, true, None)
}

/// Сколько лидеров параллельного прогона подтверждаем последовательно.
const CONFIRMATION_LIMIT: usize = 5;

/// Кандидаты на последовательное подтверждение: топ-5 измеренных стратегий,
/// заметно превзошедших baseline; если baseline потерян, топ-5 по доле
/// успешных проб подтверждается всё равно, иначе параллельный результат
/// остался бы окончательным без эталонной проверки. Для Ростелекома
/// (AS12389) и при ещё не определённом ASN `flowseal-exp` подтверждается
/// обязательно, даже если параллельный прогон не вывел его в лидеры или не
/// смог измерить: именно эта стратегия заточена под ASN.
fn confirmation_candidate_ids(
    results: &[TestResult],
    priorities: &HashMap<&str, i32>,
    provider_asn: Option<&str>,
) -> Vec<String> {
    let mut ranked: Vec<&TestResult> = results
        .iter()
        .filter(|result| {
            result.invalid_reason.is_none()
                && result.better_than_baseline != Some(false)
                && result.http_ok + result.http_error > 0
        })
        .collect();
    ranked.sort_by(|a, b| {
        let rate =
            |result: &TestResult| result.http_ok * 1000 / (result.http_ok + result.http_error);
        rate(b)
            .cmp(&rate(a))
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| {
                priorities
                    .get(a.config.as_str())
                    .copied()
                    .unwrap_or(i32::MAX)
                    .cmp(
                        &priorities
                            .get(b.config.as_str())
                            .copied()
                            .unwrap_or(i32::MAX),
                    )
            })
    });
    let mut ids: Vec<String> = ranked
        .into_iter()
        .take(CONFIRMATION_LIMIT)
        .map(|result| result.config.clone())
        .collect();
    // Объединение с суммарными лидерами: лучший скрининговый кандидат каждой
    // группы, превзошедший групповой baseline, подтверждается полностью даже
    // если суммарный счёт не вывел его в топ. Дубли не добавляются.
    for group in shared::TestGroup::ALL {
        let best = results
            .iter()
            .filter(|result| result.invalid_reason.is_none())
            .filter_map(|result| {
                result
                    .groups
                    .iter()
                    .find(|item| {
                        item.group == group
                            && item.better_than_baseline == Some(true)
                            && item.invalid_reason.is_none()
                            && item.http_total > 0
                    })
                    .map(|item| (result, item))
            })
            .max_by(|(a_result, a_group), (b_result, b_group)| {
                let rate = |item: &shared::GroupTestOutcome| {
                    i64::from(item.http_ok) * 1000 / i64::from(item.http_total)
                };
                rate(a_group)
                    .cmp(&rate(b_group))
                    .then_with(|| a_group.score.cmp(&b_group.score))
                    .then_with(|| a_result.score.cmp(&b_result.score))
                    .then_with(|| {
                        priorities
                            .get(b_result.config.as_str())
                            .copied()
                            .unwrap_or(i32::MAX)
                            .cmp(
                                &priorities
                                    .get(a_result.config.as_str())
                                    .copied()
                                    .unwrap_or(i32::MAX),
                            )
                    })
                    .then_with(|| b_result.config.cmp(&a_result.config))
            });
        if let Some((result, _)) = best
            && !ids.iter().any(|id| id == &result.config)
        {
            ids.push(result.config.clone());
        }
    }
    let confirm_exp = provider_asn.is_none()
        || provider_asn.is_some_and(|asn| {
            asn.chars()
                .filter(|ch| ch.is_ascii_digit())
                .collect::<String>()
                == "12389"
        });
    if confirm_exp
        && priorities.contains_key("flowseal-exp")
        && !ids.iter().any(|id| id == "flowseal-exp")
    {
        ids.push("flowseal-exp".to_string());
    }
    ids
}

/// Последовательный результат лидера заменяет параллельный целиком:
/// эталонный прогон одним winws2 — то измерение, которому доверяем.
fn merge_confirmation_results(results: &mut [TestResult], confirmations: Vec<TestResult>) {
    for confirmation in confirmations {
        if let Some(slot) = results
            .iter_mut()
            .find(|result| result.config == confirmation.config)
        {
            *slot = confirmation;
        }
    }
}

/// Baseline без winws2 по заданному плану и наборам целей.
///
/// Скрининг сравнивается только со скрининг-baseline, а подтверждение
/// лидеров — только с полным baseline по полному набору целей.
async fn measure_baseline(
    runs_standard: bool,
    runs_dpi: bool,
    standard_targets: &[Target],
    dpi_targets: &[Target],
    plan: ProbePlan,
) -> Option<BaselineStats> {
    let mut http_ok = 0;
    let mut http_error = 0;
    let mut groups = GroupCounts::default();
    let mut baseline_lost = false;
    if runs_standard {
        let (ok, error, ping_ok, ping_fail, _ps, _pc, _exhausted, lost, standard_groups) =
            run_standard_counts(ProbePorts::Ephemeral, standard_targets.to_vec(), plan).await;
        baseline_lost |= lost;
        http_ok += ok;
        http_error += error;
        groups.merge(&standard_groups);
        tracing::info!(
            ok,
            error,
            ping_ok,
            ping_fail,
            screening = plan.screening,
            "strategy_test: baseline standard done"
        );
    }
    if runs_dpi && !TEST_CANCELLED.load(Ordering::Acquire) {
        let (ok, error, _exhausted, lost, dpi_groups) =
            run_dpi_counts(ProbePorts::Ephemeral, dpi_targets.to_vec(), plan).await;
        baseline_lost |= lost;
        http_ok += ok;
        http_error += error;
        groups.merge(&dpi_groups);
        tracing::info!(
            ok,
            error,
            screening = plan.screening,
            "strategy_test: baseline dpi done"
        );
    }
    if baseline_lost {
        tracing::warn!("strategy_test: baseline probe task lost; baseline discarded");
    }
    if http_ok + http_error > 0 && !baseline_lost {
        tracing::info!(
            http_ok,
            http_error,
            screening = plan.screening,
            "strategy_test: baseline (no bypass) done"
        );
        Some(BaselineStats {
            http_ok,
            http_error,
            groups,
        })
    } else {
        None
    }
}

/// Оставляет только выбранные стратегии в порядке манифеста.
///
/// Пустой выбор, дубли и неизвестные id — ошибка: молча проверять другой
/// набор вместо запрошенного нельзя.
fn select_presets(
    presets: Vec<shared::StrategyPreset>,
    selected_strategy_ids: Option<&[String]>,
) -> Result<Vec<shared::StrategyPreset>> {
    // Дубли id в манифесте схлопываем до выбора: одна стратегия не должна
    // измеряться дважды и ломать проверку длины выборочного набора.
    let mut seen: Vec<String> = Vec::new();
    let presets: Vec<_> = presets
        .into_iter()
        .filter(|preset| {
            if seen.contains(&preset.id) {
                false
            } else {
                seen.push(preset.id.clone());
                true
            }
        })
        .collect();
    let Some(selected) = selected_strategy_ids else {
        return Ok(presets);
    };
    if selected.is_empty() {
        return Err(DaemonError::Tester(
            "no strategies selected for test".into(),
        ));
    }
    let filtered: Vec<_> = presets
        .into_iter()
        .filter(|preset| selected.iter().any(|id| id == &preset.id))
        .collect();
    if filtered.len() != selected.len() {
        return Err(DaemonError::Tester(
            "selected strategies contain unknown or duplicate ids".into(),
        ));
    }
    Ok(filtered)
}

/// Нужен ли сразу полный последовательный план без скрининга.
///
/// Полная проверка пользователя не отсеивает никого: даже все 21 стратегия
/// проходят полный план по очереди. Небольшой выборочный прогон сохраняет
/// прежнее поведение, а обычный тест всех и большой выбор идут через
/// скрининг с подтверждением лидеров.
fn should_run_full_sequential(
    full_check: bool,
    selected_strategy_ids: Option<&[String]>,
    preset_count: usize,
) -> bool {
    full_check || (selected_strategy_ids.is_some() && preset_count <= CONFIRMATION_LIMIT)
}

/// Канал прогресса теста в daemon: процент хранится в статусе и
/// рассылается интерфейсу событием с идентификатором прогона.
pub type TestProgressSender = tokio::sync::mpsc::UnboundedSender<shared::TestProgress>;

type ProgressCallback = Arc<dyn Fn(u32) + Send + Sync>;

// Веса этапов в условных единицах работы. Полная стратегия заметно
// тяжелее скрининга, а параллельная группа скрининга считается одной
// порцией работы, а не четырьмя последовательными стратегиями.
const PREPARATION_UNITS: f64 = 1.0;
const SCREENING_BASELINE_UNITS: f64 = 1.0;
const SCREENING_BATCH_UNITS: f64 = 2.0;
const RECHECK_BATCH_UNITS: f64 = 4.0;
const FULL_BASELINE_UNITS: f64 = 4.0;
const FULL_STRATEGY_UNITS: f64 = 5.0;

struct ProgressState {
    completed_units: f64,
    total_units: f64,
    last: Option<shared::TestProgress>,
}

/// Считает процент по выполненным этапам, а не по времени.
///
/// Если по ходу теста появляется дополнительная работа (последовательный
/// перепровер группы или шестой лидер), знаменатель растёт, но уже
/// показанный процент не откатывается назад: он просто некоторое время
/// не растёт, пока выполненная работа не догонит новую оценку.
pub struct TestProgressReporter {
    tx: Option<TestProgressSender>,
    state: Mutex<ProgressState>,
}

impl TestProgressReporter {
    fn new(tx: Option<TestProgressSender>, total_units: f64) -> Arc<Self> {
        Arc::new(Self {
            tx,
            state: Mutex::new(ProgressState {
                completed_units: 0.0,
                total_units: total_units.max(1.0),
                last: None,
            }),
        })
    }

    fn report(&self, stage: &str, completed: u32, total: u32, completed_units: f64) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.completed_units = state.completed_units.max(completed_units);
        let calculated = ((state.completed_units / state.total_units) * 100.0).floor();
        let percent = if calculated.is_finite() {
            calculated.clamp(1.0, 99.0) as u8
        } else {
            1
        };
        let percent = percent.max(state.last.as_ref().map_or(1, |last| last.percent));
        let progress = shared::TestProgress {
            percent,
            stage: stage.to_string(),
            completed,
            total,
        };
        if state.last.as_ref() == Some(&progress) {
            return;
        }
        state.last = Some(progress.clone());
        if let Some(tx) = &self.tx {
            let _ = tx.send(progress);
        }
    }

    fn add_total(&self, units: f64) {
        self.adjust_total(units);
    }

    fn adjust_total(&self, delta_units: f64) {
        if let Ok(mut state) = self.state.lock() {
            state.total_units = (state.total_units + delta_units).max(state.completed_units + 0.1);
        }
    }

    fn finish(&self, total_strategies: u32) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.completed_units = state.total_units;
        let progress = shared::TestProgress {
            percent: 99,
            stage: "finishing".to_string(),
            completed: total_strategies,
            total: total_strategies,
        };
        if state.last.as_ref() == Some(&progress) {
            return;
        }
        state.last = Some(progress.clone());
        if let Some(tx) = &self.tx {
            let _ = tx.send(progress);
        }
    }
}

fn progress_callback(
    reporter: &Arc<TestProgressReporter>,
    stage: &'static str,
    completed_offset: u32,
    total: u32,
    base_units: f64,
    units_per_strategy: f64,
) -> ProgressCallback {
    let reporter = Arc::clone(reporter);
    Arc::new(move |completed_in_stage| {
        reporter.report(
            stage,
            completed_offset.saturating_add(completed_in_stage),
            total,
            base_units + units_per_strategy * f64::from(completed_in_stage),
        );
    })
}

/// Параметры одного прогона тестера стратегий.
#[derive(Debug, Clone)]
pub struct TestRunOptions<'a> {
    /// `None` — все стратегии манифеста, `Some(ids)` — только выбранные.
    pub selected_strategy_ids: Option<&'a [String]>,
    /// Каждая стратегия проходит полный план без скрининга и отсева.
    pub full_check: bool,
    /// Только скрининг всех стратегий без подтверждения лидеров.
    pub quick_check: bool,
    /// Куда сообщать процент и этап; `None` — прогресс не нужен.
    pub progress_tx: Option<TestProgressSender>,
}

/// Адаптировано под OTD CoreProvider + winws2.exe. Стратегии идут группами
/// по четыре с изоляцией диапазонами портов; подозрительная группа
/// перепроверяется последовательно, а лидеры подтверждаются эталонно.
///
/// `selected_strategy_ids: None` проверяет все стратегии манифеста.
/// `Some(ids)` проверяет только выбранные: небольшой выбор сразу проходит
/// полную последовательную проверку, большой — скрининг только среди
/// выбранных и полное подтверждение лидеров. Чужие стратегии, включая
/// обязательную для AS12389 `flowseal-exp`, в выборочный прогон не добавляются.
/// `full_check=true` — отдельный режим полной проверки: скрининга и отсева
/// нет, каждая стратегия по очереди проходит `ProbePlan::FULL` с одним
/// полным baseline в начале прогона. `quick_check=true` — наоборот, только
/// скрининг всех стратегий без полного baseline и без подтверждения
/// лидеров: результат честно остаётся неподтверждённым и нужен, чтобы
/// сразу включить лучшего кандидата вручную и дать watchdog порядок
/// резервных стратегий.
pub async fn run(
    provider: &dyn crate::core_provider::CoreProvider,
    test_type: &str,
    lists_root: &std::path::Path,
    events: Option<tokio::sync::broadcast::Sender<shared::DaemonEvent>>,
    provider_asn: Option<&str>,
    options: TestRunOptions<'_>,
) -> Result<Vec<TestResult>> {
    let TestRunOptions {
        selected_strategy_ids,
        full_check,
        quick_check,
        progress_tx,
    } = options;
    let _guard = TestGuard::acquire()?;
    let test_kind = TestKind::parse(test_type)
        .ok_or_else(|| DaemonError::Tester("wizard_error_invalid_test_type".into()))?;
    tracing::info!(
        test_type,
        batch_size = crate::runner::PARALLEL_BATCH_SIZE,
        "strategy_test: started (parallel strategy batches, sequential fallback)"
    );
    let presets = select_presets(provider.strategies()?, selected_strategy_ids)?;
    if presets.is_empty() {
        return Err(DaemonError::Tester("wizard_no_strategies".into()));
    }
    tracing::info!(
        count = presets.len(),
        selected = selected_strategy_ids.is_some(),
        full_check,
        quick_check,
        "strategy_test: strategies to test"
    );
    let total_strategies = u32::try_from(presets.len()).unwrap_or(u32::MAX);
    let full_sequential = !quick_check
        && should_run_full_sequential(full_check, selected_strategy_ids, presets.len());
    let batch_count = presets.len().div_ceil(crate::runner::PARALLEL_BATCH_SIZE);
    let expected_confirmation_count =
        (CONFIRMATION_LIMIT + shared::TestGroup::ALL.len() + 1).min(presets.len());
    let total_units = if full_sequential {
        PREPARATION_UNITS + FULL_BASELINE_UNITS + FULL_STRATEGY_UNITS * presets.len() as f64
    } else if quick_check {
        PREPARATION_UNITS + SCREENING_BASELINE_UNITS + SCREENING_BATCH_UNITS * batch_count as f64
    } else {
        PREPARATION_UNITS
            + SCREENING_BASELINE_UNITS
            + SCREENING_BATCH_UNITS * batch_count as f64
            + FULL_BASELINE_UNITS
            + FULL_STRATEGY_UNITS * expected_confirmation_count as f64
    };
    let progress = TestProgressReporter::new(progress_tx, total_units);
    progress.report("preparing", 0, total_strategies, 0.0);
    ensure_no_external_winws().await?;

    let runs_dpi = test_kind != TestKind::Standard;
    let runs_standard = test_kind != TestKind::Dpi;

    // DoH-резолв целей ОДИН раз в начале теста (не на каждую пробу).
    let resolver = TestResolver::new();
    let standard_targets: Arc<Vec<Target>> = Arc::new(if runs_standard {
        pre_resolve(
            load_standard_targets_blocking(lists_root.to_path_buf()).await?,
            &resolver,
        )
        .await
    } else {
        Vec::new()
    });
    tracing::info!(
        count = standard_targets.len(),
        "strategy_test: standard targets"
    );
    if TEST_CANCELLED.load(Ordering::Acquire) {
        return Err(DaemonError::Tester(
            "test cancelled during preparation".into(),
        ));
    }
    let dpi_targets: Arc<Vec<Target>> = Arc::new(if runs_dpi {
        pre_resolve(load_dpi_targets().await, &resolver).await
    } else {
        Vec::new()
    });
    tracing::info!(count = dpi_targets.len(), "strategy_test: dpi targets");
    if TEST_CANCELLED.load(Ordering::Acquire) {
        return Err(DaemonError::Tester(
            "test cancelled during preparation".into(),
        ));
    }
    let ipset_override = if runs_dpi {
        Some(Arc::new(
            test_ipset_override_blocking(lists_root.to_path_buf()).await?,
        ))
    } else {
        None
    };
    if TEST_CANCELLED.load(Ordering::Acquire) {
        return Err(DaemonError::Tester(
            "test cancelled during preparation".into(),
        ));
    }
    progress.report("baseline", 0, 0, PREPARATION_UNITS);

    // Полная проверка и небольшой выборочный прогон не нуждаются в
    // скрининге: каждая стратегия сразу получает полное эталонное измерение
    // по очереди. Иначе проверка одной ALT7 могла закончиться
    // degraded-скринингом только потому, что она не попала в лидеры, хотя
    // пользователь просил именно её, а полная проверка всех снова отсекла бы
    // стратегии до подтверждения.
    if full_sequential {
        let full_baseline = measure_baseline(
            runs_standard,
            runs_dpi,
            &standard_targets,
            &dpi_targets,
            ProbePlan::FULL,
        )
        .await;
        if TEST_CANCELLED.load(Ordering::Acquire) {
            return Err(DaemonError::Tester("test cancelled during baseline".into()));
        }
        // Чужой winws2 во время baseline загрязнил контрольный прогон.
        ensure_no_external_winws().await?;
        let ctx = Arc::new(TestCtx {
            provider: Arc::new(crate::core_provider::FlowsealProvider::new(
                provider_manifest_clone(provider)?,
            )),
            test_kind,
            standard_targets: Arc::clone(&standard_targets),
            dpi_targets: Arc::clone(&dpi_targets),
            ipset_override,
            plan: ProbePlan::FULL,
            baseline: full_baseline.map(Arc::new),
        });
        let batch: Vec<(usize, String)> = presets
            .iter()
            .enumerate()
            .map(|(index, preset)| (index, preset.id.clone()))
            .collect();
        if let Some(events) = events.as_ref() {
            let _ = events.send(shared::DaemonEvent::StrategySwitched {
                from: String::new(),
                to: batch[0].1.clone(),
                reason: if full_check {
                    format!("full 1/{}", presets.len())
                } else {
                    format!("confirmation {}/{}", presets.len(), presets.len())
                },
            });
        }
        let full_base_units = PREPARATION_UNITS + FULL_BASELINE_UNITS;
        progress.report("full", 0, total_strategies, full_base_units);
        let (mut results, blocked_reason) = run_sequential_batch(
            ctx,
            &batch,
            Some(progress_callback(
                &progress,
                "full",
                0,
                total_strategies,
                full_base_units,
                FULL_STRATEGY_UNITS,
            )),
        )
        .await;
        if blocked_reason.is_none() && !TEST_CANCELLED.load(Ordering::Acquire) {
            // Оставшийся winws2 после последней стратегии мог загрязнить её
            // пробы; предыдущие отделены проверками перед каждой следующей.
            if let Err(e) = ensure_no_external_winws().await {
                let reason = e.to_string();
                tracing::warn!(
                    error = %e,
                    "strategy_test: selected full test invalidated, winws2 still running"
                );
                if let Some(last) = results.last_mut() {
                    invalidate_one_result(last, &reason);
                }
            }
        }
        for preset in &presets {
            if !results.iter().any(|result| result.config == preset.id) {
                let reason = blocked_reason
                    .clone()
                    .unwrap_or_else(|| "test cancelled before strategy started".to_string());
                results.push(TestResult::failed_with_reason(preset.id.clone(), reason));
            }
        }
        results.sort_by_key(|result| {
            presets
                .iter()
                .position(|preset| preset.id == result.config)
                .unwrap_or(usize::MAX)
        });
        if !TEST_CANCELLED.load(Ordering::Acquire) {
            progress.finish(total_strategies);
        }
        return Ok(results);
    }

    // Скрининг всех стратегий идёт по представительному подмножеству целей.
    // Полные наборы сохраняем для baseline и подтверждения лидеров ниже:
    // сравнивать скрининг с полным baseline по абсолютному счёту нельзя.
    let screening_standard_targets: Arc<Vec<Target>> = Arc::new(screening_targets(
        &standard_targets,
        SCREENING_STANDARD_TARGETS,
        true,
    ));
    let screening_dpi_targets: Arc<Vec<Target>> = Arc::new(screening_targets(
        &dpi_targets,
        SCREENING_DPI_TARGETS,
        false,
    ));
    tracing::info!(
        standard = screening_standard_targets.len(),
        dpi = screening_dpi_targets.len(),
        "strategy_test: screening targets"
    );

    // ---------- Baseline скрининга (контроль «без обхода») ----------
    // Перед стратегиями: те же пробы, но БЕЗ winws2 — прямой коннект.
    // Это единственный способ отличить «стратегия по-настоящему работает» от
    // «стратегия даёт то же, что и голая сеть». Если baseline ~= всем стратегиям,
    // тест верно покажет «эффекта нет», а не врёт, что всё «работает».
    // Baseline меряем по тем же наборам, что и стратегии: для combined это
    // standard+dpi, иначе сравнение несопоставимо и вердикт врёт.
    let baseline = measure_baseline(
        runs_standard,
        runs_dpi,
        &screening_standard_targets,
        &screening_dpi_targets,
        ProbePlan::SCREENING,
    )
    .await;
    if TEST_CANCELLED.load(Ordering::Acquire) {
        return Err(DaemonError::Tester("test cancelled during baseline".into()));
    }
    // Чужой winws2, появившийся во время baseline, загрязнил контрольный
    // прогон: весь тест честно невалиден, а не сравнивается с ложной базой.
    ensure_no_external_winws().await?;

    // Стратегии идут группами по четыре. В отличие от старых попыток:
    // прод-пресет не заменяется и не расширяется через OR, а сужается через
    // AND до непересекающегося диапазона локальных портов; каждая проба
    // получает отдельный порт; итоговый фильтр проверяется до проб.
    // Если группа подозрительна, она целиком перепроверяется последовательно.
    let ctx = Arc::new(TestCtx {
        provider: Arc::new(crate::core_provider::FlowsealProvider::new(
            provider_manifest_clone(provider)?,
        )),
        test_kind,
        standard_targets: screening_standard_targets,
        dpi_targets: screening_dpi_targets,
        ipset_override,
        plan: ProbePlan::SCREENING,
        baseline: baseline.map(Arc::new),
    });
    let total = presets.len();
    let mut screening_units_done = PREPARATION_UNITS + SCREENING_BASELINE_UNITS;
    progress.report("screening", 0, total_strategies, screening_units_done);
    let mut results = Vec::with_capacity(total);
    for chunk_start in (0..total).step_by(crate::runner::PARALLEL_BATCH_SIZE) {
        if TEST_CANCELLED.load(Ordering::Acquire) {
            break;
        }
        // Между группами тестовых экземпляров быть не должно: любой winws2
        // здесь — зомби или чужой процесс, загрязняющий следующую группу.
        // Уже измеренные группы не выбрасываем: оставшиеся честно не измерены.
        if let Err(e) = ensure_no_external_winws().await {
            let reason = e.to_string();
            tracing::warn!(
                error = %e,
                batch_start = chunk_start + 1,
                "strategy test stopped before batch: winws2 still running"
            );
            for preset in &presets[chunk_start..] {
                results.push(TestResult::failed_with_reason(
                    preset.id.clone(),
                    reason.clone(),
                ));
            }
            break;
        }
        let chunk_end = (chunk_start + crate::runner::PARALLEL_BATCH_SIZE).min(total);
        let batch: Vec<(usize, String)> = presets[chunk_start..chunk_end]
            .iter()
            .enumerate()
            .map(|(offset, preset)| (chunk_start + offset, preset.id.clone()))
            .collect();
        if let Some(e) = events.as_ref() {
            let _ = e.send(shared::DaemonEvent::StrategySwitched {
                from: String::new(),
                to: batch[0].1.clone(),
                reason: format!("test {}-{}/{}", chunk_start + 1, chunk_end, total),
            });
        }
        let batch_base_units = screening_units_done;
        progress.report(
            "screening",
            u32::try_from(chunk_start).unwrap_or(u32::MAX),
            total_strategies,
            batch_base_units,
        );
        let (mut batch_results, parallel_used, mut blocked_reason) = run_strategy_batch(
            Arc::clone(&ctx),
            &batch,
            Some(progress_callback(
                &progress,
                "screening",
                u32::try_from(chunk_start).unwrap_or(u32::MAX),
                total_strategies,
                batch_base_units,
                SCREENING_BATCH_UNITS / batch.len() as f64,
            )),
        )
        .await;
        let mut recheck_units_used = 0.0;
        let mut final_parallel = parallel_used;
        if parallel_used
            && batch_needs_sequential_recheck(
                &batch_results,
                batch.len(),
                TEST_CANCELLED.load(Ordering::Acquire),
            )
        {
            // Перед перепровером тестовых экземпляров быть не должно: зомби
            // или чужой winws2 загрязнит и последовательный эталон.
            match ensure_no_external_winws().await {
                Ok(()) => {
                    tracing::warn!(
                        batch_start = chunk_start + 1,
                        batch_end = chunk_end,
                        "parallel strategy batch is suspicious; rechecking sequentially"
                    );
                    recheck_units_used = RECHECK_BATCH_UNITS * batch.len() as f64
                        / crate::runner::PARALLEL_BATCH_SIZE as f64;
                    progress.add_total(recheck_units_used);
                    progress.report(
                        "recheck",
                        0,
                        u32::try_from(batch.len()).unwrap_or(u32::MAX),
                        batch_base_units + SCREENING_BATCH_UNITS,
                    );
                    let (sequential_results, sequential_blocked) = run_sequential_batch(
                        Arc::clone(&ctx),
                        &batch,
                        Some(progress_callback(
                            &progress,
                            "recheck",
                            0,
                            u32::try_from(batch.len()).unwrap_or(u32::MAX),
                            batch_base_units + SCREENING_BATCH_UNITS,
                            recheck_units_used / batch.len() as f64,
                        )),
                    )
                    .await;
                    batch_results = sequential_results;
                    blocked_reason = sequential_blocked;
                    final_parallel = false;
                }
                Err(e) => {
                    let reason = e.to_string();
                    tracing::warn!(
                        error = %e,
                        batch_start = chunk_start + 1,
                        batch_end = chunk_end,
                        "sequential recheck skipped: winws2 still running"
                    );
                    invalidate_batch_results(&mut batch_results, &batch, &reason);
                    blocked_reason = Some(reason);
                }
            }
        }
        // Пост-проверка перед принятием группы, включая последнюю: оставшийся
        // winws2 мог загрязнить параллельную группу целиком, а в
        // последовательной — как минимум последнюю стратегию. Предыдущие
        // последовательные результаты отделены проверками перед каждой
        // следующей стратегией и сохраняются.
        if blocked_reason.is_none()
            && let Err(e) = ensure_no_external_winws().await
        {
            let reason = e.to_string();
            tracing::warn!(
                error = %e,
                batch_start = chunk_start + 1,
                batch_end = chunk_end,
                "strategy batch invalidated: winws2 still running after batch"
            );
            if final_parallel {
                invalidate_batch_results(&mut batch_results, &batch, &reason);
            } else if let Some(last) = batch_results.last_mut() {
                invalidate_one_result(last, &reason);
            }
            blocked_reason = Some(reason);
        }
        results.extend(batch_results);
        screening_units_done = batch_base_units + SCREENING_BATCH_UNITS + recheck_units_used;
        progress.report(
            "screening",
            u32::try_from(chunk_end).unwrap_or(u32::MAX),
            total_strategies,
            screening_units_done,
        );
        if let Some(reason) = blocked_reason {
            for preset in presets.iter() {
                if !results.iter().any(|r| r.config == preset.id) {
                    results.push(TestResult::failed_with_reason(
                        preset.id.clone(),
                        reason.clone(),
                    ));
                }
            }
            break;
        }
    }

    // Лидеры параллельного прогона подтверждаются последовательно одним
    // winws2 за раз. Если подтверждение заблокировал оставшийся winws2 или
    // тест отменили, подтверждения выбрасываем целиком: загрязнённый эталон
    // не должен ни подтверждать, ни опровергать параллельный результат.
    let blocked_by_external_winws = results.iter().any(|result| {
        result.invalid_reason.as_deref().is_some_and(|reason| {
            reason.contains("Найден запущенный winws2") || reason.contains("winws2 scan")
        })
    });
    if !quick_check
        && !TEST_CANCELLED.load(Ordering::Acquire)
        && results.len() == presets.len()
        && !blocked_by_external_winws
    {
        let priorities: HashMap<&str, i32> = presets
            .iter()
            .map(|preset| (preset.id.as_str(), preset.priority))
            .collect();
        let candidate_ids = confirmation_candidate_ids(&results, &priorities, provider_asn);
        if candidate_ids.is_empty() {
            // Подтверждать некого: запланированные полный baseline и
            // подтверждение лидеров из оценки оставшейся работы убираем.
            progress.adjust_total(
                -(FULL_BASELINE_UNITS + FULL_STRATEGY_UNITS * expected_confirmation_count as f64),
            );
        } else {
            progress.adjust_total(
                FULL_STRATEGY_UNITS
                    * (candidate_ids.len() as f64 - expected_confirmation_count as f64),
            );
            match ensure_no_external_winws().await {
                Ok(()) => {
                    tracing::info!(
                        count = candidate_ids.len(),
                        "strategy_test: confirming leaders sequentially"
                    );
                    if let Some(events) = events.as_ref() {
                        let _ = events.send(shared::DaemonEvent::StrategySwitched {
                            from: String::new(),
                            to: candidate_ids[0].clone(),
                            reason: format!(
                                "confirmation {}/{}",
                                candidate_ids.len(),
                                presets.len()
                            ),
                        });
                    }
                    let batch: Vec<(usize, String)> = candidate_ids
                        .iter()
                        .filter_map(|id| {
                            presets
                                .iter()
                                .position(|preset| &preset.id == id)
                                .map(|index| (index, id.clone()))
                        })
                        .collect();
                    progress.report("baseline", 0, 0, screening_units_done);
                    // Полный baseline меряем только перед подтверждением:
                    // если лидеров нет или тест отменили, эта работа не нужна,
                    // а условия сети ближе к полному прогону лидеров.
                    let full_baseline = measure_baseline(
                        runs_standard,
                        runs_dpi,
                        &standard_targets,
                        &dpi_targets,
                        ProbePlan::FULL,
                    )
                    .await;
                    let (confirmations, blocked_reason) = if TEST_CANCELLED.load(Ordering::Acquire)
                    {
                        (Vec::new(), Some("test cancelled".to_string()))
                    } else if let Err(e) = ensure_no_external_winws().await {
                        (Vec::new(), Some(e.to_string()))
                    } else {
                        let full_ctx = Arc::new(TestCtx {
                            provider: Arc::clone(&ctx.provider),
                            test_kind,
                            standard_targets: Arc::clone(&standard_targets),
                            dpi_targets: Arc::clone(&dpi_targets),
                            ipset_override: ctx.ipset_override.clone(),
                            plan: ProbePlan::FULL,
                            baseline: full_baseline.map(Arc::new),
                        });
                        let confirmation_base_units = screening_units_done + FULL_BASELINE_UNITS;
                        progress.report(
                            "confirmation",
                            0,
                            u32::try_from(batch.len()).unwrap_or(u32::MAX),
                            confirmation_base_units,
                        );
                        run_sequential_batch(
                            full_ctx,
                            &batch,
                            Some(progress_callback(
                                &progress,
                                "confirmation",
                                0,
                                u32::try_from(batch.len()).unwrap_or(u32::MAX),
                                confirmation_base_units,
                                FULL_STRATEGY_UNITS,
                            )),
                        )
                        .await
                    };
                    if blocked_reason.is_none() && !TEST_CANCELLED.load(Ordering::Acquire) {
                        match ensure_no_external_winws().await {
                            Ok(()) => {
                                merge_confirmation_results(&mut results, confirmations);
                            }
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    "strategy_test: confirmation discarded, winws2 still running"
                                );
                            }
                        }
                    } else {
                        tracing::warn!("strategy_test: confirmation discarded");
                    }
                }
                Err(e) => {
                    progress.adjust_total(
                        -(FULL_BASELINE_UNITS + FULL_STRATEGY_UNITS * candidate_ids.len() as f64),
                    );
                    tracing::warn!(
                        error = %e,
                        "strategy_test: confirmation skipped, winws2 still running"
                    );
                }
            }
        }
    } else if !quick_check && !TEST_CANCELLED.load(Ordering::Acquire) {
        // Подтверждение не состоится из-за блокировки или неполного
        // скрининга: его запланированный вес не должен держать процент внизу.
        progress.adjust_total(
            -(FULL_BASELINE_UNITS + FULL_STRATEGY_UNITS * expected_confirmation_count as f64),
        );
    }

    // Добиваем стратегии, которые не успели запуститься (отмена) — иначе GUI
    // получит неполный список как валидный успех.
    for preset in presets.iter() {
        if !results.iter().any(|r| r.config == preset.id) {
            results.push(TestResult::failed_with_reason(
                preset.id.clone(),
                "test cancelled before strategy started".to_string(),
            ));
        }
    }
    // Стабильный порядок: как в манифесте.
    results.sort_by_key(|r| {
        presets
            .iter()
            .position(|p| p.id == r.config)
            .unwrap_or(usize::MAX)
    });
    if !TEST_CANCELLED.load(Ordering::Acquire) {
        progress.finish(total_strategies);
    }
    Ok(results)
}

/// Получить клон манифеста у провайдера для Arc (CoreProvider не отдаёт Manifest).
fn provider_manifest_clone(
    provider: &dyn crate::core_provider::CoreProvider,
) -> Result<shared::Manifest> {
    // FlowsealProvider построен на манифесте; strategies() возвращает пресеты.
    // Собираем минимальный манифест только со стратегиями (остальное не нужно тесту).
    let strategies = provider.strategies()?;
    Ok(shared::Manifest {
        version: 1,
        rules_version: String::new(),
        services: vec![],
        strategies,
        providers: vec![],
        anticheat_processes: vec![],
        ui_controls: vec![],
        public_key: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_reporter_is_monotonic_and_finishes_at_99() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let progress = TestProgressReporter::new(Some(tx), 10.0);
        progress.report("screening", 5, 10, 5.0);
        // Перепровер добавляет работу в знаменатель, но процент не откатывается.
        progress.add_total(10.0);
        progress.report("recheck", 0, 4, 5.0);
        progress.finish(10);

        let first = rx.try_recv().unwrap();
        assert_eq!(first.percent, 50);
        assert_eq!(first.stage, "screening");
        let second = rx.try_recv().unwrap();
        assert_eq!(second.percent, 50);
        assert_eq!(second.stage, "recheck");
        let third = rx.try_recv().unwrap();
        assert_eq!(third.percent, 99);
        assert_eq!(third.stage, "finishing");
    }

    #[test]
    fn parses_configured_targets_and_rejects_unsafe_schemes() {
        let target = parse_target_line("YouTube = \"https://youtube.com/path\"").unwrap();
        assert_eq!(target.name, "YouTube");
        assert_eq!(target.host, "youtube.com");
        assert!(parse_target_line("Bad = \"http://example.com\"").is_none());
        assert!(parse_target_line("# comment").is_none());
    }

    #[test]
    fn oversized_targets_file_is_an_error_not_default_targets() {
        let root = std::env::temp_dir().join(format!("otd-bypass-targets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("utils")).unwrap();
        std::fs::write(
            root.join("utils").join("targets.txt"),
            vec![b'a'; (MAX_TARGETS_BYTES + 1) as usize],
        )
        .unwrap();
        let result = load_standard_targets(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(result.is_err());
    }

    #[test]
    fn creates_incompressible_sized_dpi_payload() {
        let payload = dpi_payload();
        assert_eq!(payload.len(), 65_536);
        assert!(payload.windows(2).any(|pair| pair[0] != pair[1]));
    }

    #[test]
    fn combined_score_weights_each_suite_independently() {
        let standard = TestResult::from_counts("test".into(), 3, 0, 2, 0, 15);
        let dpi = TestResult::from_counts("test".into(), 12, 0, 0, 0, 0);
        let result = TestResult::from_combined(standard, dpi);
        assert_eq!(result.score, 1_000);
        assert_eq!(result.avg_ping_ms, 15);
    }

    #[test]
    fn softened_baseline_threshold_keeps_real_gain() {
        let result = |ok, total| TestResult::from_counts("s".to_string(), ok, total - ok, 0, 0, 0);
        let baseline = |ok, total| BaselineStats {
            http_ok: ok,
            http_error: total - ok,
            groups: GroupCounts::default(),
        };

        // Живой случай: baseline 44/144, ALT2 и ALT5 дали 52/144.
        assert!(is_better_than_baseline(
            &result(52, 144),
            &baseline(44, 144)
        ));
        // Граница полного прогона — ровно +6 проб.
        assert!(is_better_than_baseline(
            &result(50, 144),
            &baseline(44, 144)
        ));
        assert!(!is_better_than_baseline(
            &result(49, 144),
            &baseline(44, 144)
        ));
        // 46/144 лучше голой сети, но прирост слишком мал для подтверждения.
        assert!(!is_better_than_baseline(
            &result(46, 144),
            &baseline(44, 144)
        ));

        // На очень длинном прогоне решает доля: +6 проб дают только +3 п.п.
        assert!(!is_better_than_baseline(
            &result(66, 200),
            &baseline(60, 200)
        ));
        assert!(is_better_than_baseline(
            &result(68, 200),
            &baseline(60, 200)
        ));

        // Средний и короткий (скрининг на 20 проб) прогоны смягчены так же.
        assert!(is_better_than_baseline(&result(14, 36), &baseline(10, 36)));
        assert!(!is_better_than_baseline(&result(13, 36), &baseline(10, 36)));
        assert!(is_better_than_baseline(&result(9, 20), &baseline(7, 20)));
        assert!(!is_better_than_baseline(&result(8, 20), &baseline(7, 20)));
    }

    #[test]
    fn full_check_never_uses_screening() {
        let selected = vec!["flowseal-alt7".to_string()];
        let many_selected: Vec<String> = (0..21).map(|index| format!("s{index}")).collect();

        // Полная проверка всех: 21 стратегия, скрининга нет.
        assert!(should_run_full_sequential(true, None, 21));
        // Обычный тест всех сохраняет скрининг с подтверждением лидеров.
        assert!(!should_run_full_sequential(false, None, 21));
        // Небольшой выбор по-прежнему сразу проверяется полностью.
        assert!(should_run_full_sequential(
            false,
            Some(&selected),
            selected.len()
        ));
        // Большой выбор без режима полной проверки идёт через скрининг.
        assert!(!should_run_full_sequential(
            false,
            Some(&many_selected),
            many_selected.len()
        ));
    }

    #[test]
    fn seventeen_default_targets() {
        assert_eq!(DEFAULT_TARGETS.len(), 17);
    }

    #[test]
    fn screening_targets_prefer_https_and_spread_across_list() {
        let mut targets = Vec::new();
        for index in 0..12 {
            targets.push(Target {
                name: format!("https-{index}"),
                url: Some(format!("https://example{index}.com")),
                host: format!("example{index}.com"),
                addr: None,
            });
            targets.push(Target {
                name: format!("ping-{index}"),
                url: None,
                host: "1.1.1.1".to_string(),
                addr: None,
            });
        }
        let selected = screening_targets(&targets, SCREENING_STANDARD_TARGETS, true);
        assert_eq!(selected.len(), SCREENING_STANDARD_TARGETS);
        assert!(selected.iter().all(|target| target.url.is_some()));
        assert_eq!(
            selected.first().map(|target| target.name.as_str()),
            Some("https-0")
        );
        assert_eq!(
            selected.last().map(|target| target.name.as_str()),
            Some("https-10")
        );
    }

    #[test]
    fn test_kind_parse() {
        assert_eq!(TestKind::parse("standard"), Some(TestKind::Standard));
        assert_eq!(TestKind::parse("dpi"), Some(TestKind::Dpi));
        assert_eq!(TestKind::parse("combined"), Some(TestKind::Combined));
        assert!(TestKind::parse("nope").is_none());
    }

    #[test]
    fn status_and_score() {
        assert_eq!(
            TestResult::from_counts("x".into(), 3, 0, 2, 0, 15).status,
            "success"
        );
        assert_eq!(
            TestResult::from_counts("x".into(), 2, 1, 1, 1, 0).status,
            "partial"
        );
        assert_eq!(TestResult::failed("x".into()).status, "failed");
    }

    #[test]
    fn suspicious_parallel_batches_get_sequential_recheck() {
        let measured =
            |id: &str, ok: i32| TestResult::from_counts(id.into(), ok, 144 - ok, 0, 0, 0);
        // Разный счёт у живых экземпляров — параллельному результату верим.
        let healthy = vec![measured("a", 40), measured("b", 12), measured("c", 25)];
        assert!(!batch_needs_sequential_recheck(&healthy, 3, false));
        // Признак старых попыток: все стратегии дали одинаковый счёт.
        let identical = vec![measured("a", 25), measured("b", 25), measured("c", 25)];
        assert!(batch_needs_sequential_recheck(&identical, 3, false));
        // Частичная утечка изоляции с сетевым шумом: счёт почти одинаковый.
        let near_identical = vec![measured("a", 25), measured("b", 26), measured("c", 24)];
        assert!(batch_needs_sequential_recheck(&near_identical, 3, false));
        assert!(!batch_needs_sequential_recheck(&near_identical, 3, true));
        // Упавший экземпляр и потерянная задача тоже уходят в перепровер.
        let crashed = vec![
            measured("a", 40),
            TestResult::failed_with_reason("b".into(), "winws exited early".into()),
        ];
        assert!(batch_needs_sequential_recheck(&crashed, 2, false));
        assert!(batch_needs_sequential_recheck(&healthy, 4, false));
        // Отмена перепровер не запускает.
        assert!(!batch_needs_sequential_recheck(&identical, 3, true));
    }

    #[test]
    fn select_presets_keeps_manifest_order_and_rejects_bad_selection() {
        let preset = |id: &str| shared::StrategyPreset {
            id: id.to_string(),
            title: id.to_string(),
            description: String::new(),
            args: Vec::new(),
            provider_asns: Vec::new(),
            regions: Vec::new(),
            priority: 0,
        };
        let presets = || vec![preset("a"), preset("b"), preset("c")];

        let all = select_presets(presets(), None).unwrap();
        assert_eq!(
            all.iter()
                .map(|preset| preset.id.as_str())
                .collect::<Vec<_>>(),
            vec!["a", "b", "c"]
        );

        let selected = vec!["c".to_string(), "a".to_string()];
        let filtered = select_presets(presets(), Some(&selected)).unwrap();
        assert_eq!(
            filtered
                .iter()
                .map(|preset| preset.id.as_str())
                .collect::<Vec<_>>(),
            vec!["a", "c"]
        );

        assert!(select_presets(presets(), Some(&[])).is_err());
        assert!(select_presets(presets(), Some(&["a".to_string(), "a".to_string()])).is_err());
        assert!(select_presets(presets(), Some(&["missing".to_string()])).is_err());
    }

    #[test]
    fn confirmation_takes_top_five_and_mandatory_flowseal_exp() {
        let measured = |id: &str, ok: i32, better: bool| {
            let mut result = TestResult::from_counts(id.into(), ok, 144 - ok, 0, 0, 0);
            result.better_than_baseline = Some(better);
            result
        };
        let results = vec![
            measured("a", 90, true),
            measured("b", 80, true),
            measured("c", 70, true),
            measured("d", 60, true),
            measured("e", 50, true),
            measured("f", 40, true),
            // Не превзошёл baseline в параллельном прогоне, но для AS12389
            // подтверждается обязательно.
            measured("flowseal-exp", 12, false),
        ];
        let priorities: HashMap<&str, i32> = [
            ("a", 1),
            ("b", 2),
            ("c", 3),
            ("d", 4),
            ("e", 5),
            ("f", 6),
            ("flowseal-exp", 7),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            confirmation_candidate_ids(&results, &priorities, Some("AS12389")),
            vec!["a", "b", "c", "d", "e", "flowseal-exp"]
        );
        // Чужой ASN: обязательного кандидата нет, шестой лидер не подтверждается.
        assert_eq!(
            confirmation_candidate_ids(&results, &priorities, Some("AS8359")),
            vec!["a", "b", "c", "d", "e"]
        );
        // ASN ещё не определён: flowseal-exp подтверждается на всякий случай.
        assert_eq!(
            confirmation_candidate_ids(&results, &priorities, None),
            vec!["a", "b", "c", "d", "e", "flowseal-exp"]
        );
        // Baseline потерян: топ-5 всё равно подтверждается последовательно,
        // а не остаётся окончательным только по параллельному прогону.
        let mut no_baseline = vec![
            measured("a", 90, true),
            measured("b", 80, true),
            measured("c", 70, true),
            measured("d", 60, true),
            measured("e", 50, true),
            measured("f", 40, true),
            measured("flowseal-exp", 12, false),
        ];
        for result in &mut no_baseline {
            result.better_than_baseline = None;
        }
        assert_eq!(
            confirmation_candidate_ids(&no_baseline, &priorities, Some("AS8359")),
            vec!["a", "b", "c", "d", "e"]
        );
    }

    #[test]
    fn target_groups_classify_hosts_and_unknown_targets_are_general() {
        for host in [
            "discord.com",
            "gateway.discord.gg",
            "cdn.discordapp.com",
            "media.discordapp.net",
            "updates.discord.com",
        ] {
            assert_eq!(target_group(host), shared::TestGroup::Discord, "{host}");
        }
        for host in [
            "www.youtube.com",
            "youtu.be",
            "i.ytimg.com",
            "redirector.googlevideo.com",
            "www.google.com",
            "www.gstatic.com",
            "youtubei.googleapis.com",
            "mail.google.de",
            "www.google.co.uk",
        ] {
            assert_eq!(
                target_group(host),
                shared::TestGroup::YoutubeGoogle,
                "{host}"
            );
        }
        for host in [
            "example.org",
            "www.cloudflare.com",
            "8.8.8.8",
            "youtube.com.evil.example",
            "notyoutube.com",
            "discord.com.evil.example",
            "google.com.evil.example",
        ] {
            assert_eq!(target_group(host), shared::TestGroup::General, "{host}");
        }

        let custom = parse_target_line("Custom = https://example.org/path").unwrap();
        assert_eq!(target_group(&custom.host), shared::TestGroup::General);
    }

    #[test]
    fn group_http_sums_match_combined_total_without_ping() {
        let mut standard_counts = GroupCounts::default();
        standard_counts.add(shared::TestGroup::YoutubeGoogle, 3, 1);
        standard_counts.add(shared::TestGroup::Discord, 2, 2);
        let mut standard = TestResult::from_counts("s".into(), 5, 3, 4, 1, 10);
        standard.groups = build_group_outcomes(&standard_counts);

        let mut dpi_counts = GroupCounts::default();
        dpi_counts.add(shared::TestGroup::YoutubeGoogle, 1, 3);
        dpi_counts.add(shared::TestGroup::General, 4, 0);
        let mut dpi = TestResult::from_counts("s".into(), 5, 3, 0, 0, 0);
        dpi.groups = build_group_outcomes(&dpi_counts);

        let combined = TestResult::from_combined(standard, dpi);
        assert_eq!(combined.http_ok, 10);
        assert_eq!(combined.http_error, 6);
        assert_eq!(combined.ping_ok, 4);
        assert_eq!(
            combined
                .groups
                .iter()
                .map(|group| group.http_ok)
                .sum::<u32>(),
            combined.http_ok as u32
        );
        assert_eq!(
            combined
                .groups
                .iter()
                .map(|group| group.http_total)
                .sum::<u32>(),
            (combined.http_ok + combined.http_error) as u32
        );
        assert_eq!(combined.groups.len(), 3);
    }

    #[test]
    fn absent_group_is_not_a_failure_and_missing_group_baseline_only_degrades() {
        let mut counts = GroupCounts::default();
        counts.add(shared::TestGroup::Discord, 2, 0);
        let mut result = TestResult::from_counts("s".into(), 2, 0, 0, 0, 0);
        result.groups = build_group_outcomes(&counts);
        assert_eq!(result.groups.len(), 1);
        assert_eq!(result.groups[0].group, shared::TestGroup::Discord);

        let mut baseline_groups = GroupCounts::default();
        baseline_groups.add(shared::TestGroup::General, 0, 2);
        let baseline = BaselineStats {
            http_ok: 0,
            http_error: 2,
            groups: baseline_groups,
        };
        finalize_group_outcomes(&mut result, Some(&baseline), false, true);

        let group = &result.groups[0];
        assert!(group.ok);
        assert_eq!(group.better_than_baseline, None);
        assert!(group.degraded_reason.is_some());
        assert!(!group.is_confirmed());
        assert!(
            !result
                .groups
                .iter()
                .any(|item| item.group == shared::TestGroup::YoutubeGoogle)
        );
    }

    #[test]
    fn invalid_degraded_and_screening_groups_are_never_confirmed() {
        let measured = || {
            let mut counts = GroupCounts::default();
            counts.add(shared::TestGroup::Discord, 9, 11);
            let mut result = TestResult::from_counts("s".into(), 9, 11, 0, 0, 0);
            result.groups = build_group_outcomes(&counts);
            result
        };
        let mut baseline_groups = GroupCounts::default();
        baseline_groups.add(shared::TestGroup::Discord, 7, 13);
        let baseline = BaselineStats {
            http_ok: 7,
            http_error: 13,
            groups: baseline_groups,
        };

        let mut degraded = measured();
        degraded.degraded_reason = Some("whole measurement degraded".to_string());
        finalize_group_outcomes(&mut degraded, Some(&baseline), false, true);
        assert_eq!(degraded.groups[0].better_than_baseline, Some(true));
        assert!(degraded.groups[0].ok);
        assert_eq!(
            degraded.groups[0].verdict(),
            shared::OutcomeVerdict::Degraded
        );
        assert!(!degraded.groups[0].is_confirmed());

        // Быстрая проверка использует тот же screening-план: её группа тоже
        // не может стать confirmed до полного подтверждения.
        let mut screening = measured();
        finalize_group_outcomes(&mut screening, Some(&baseline), true, true);
        assert_eq!(
            screening.groups[0].verdict(),
            shared::OutcomeVerdict::Degraded
        );
        assert!(!screening.groups[0].is_confirmed());

        let mut invalid = measured();
        invalid.invalid_reason = Some("winws exited during test".to_string());
        finalize_group_outcomes(&mut invalid, Some(&baseline), false, true);
        assert!(!invalid.groups[0].ok);
        assert_eq!(invalid.groups[0].better_than_baseline, Some(false));
        assert_eq!(invalid.groups[0].verdict(), shared::OutcomeVerdict::Invalid);
        assert!(!invalid.groups[0].is_confirmed());
    }

    #[test]
    fn best_group_candidate_joins_confirmation_candidates_without_duplicates() {
        let measured = |id: &str, ok: i32, better: bool| {
            let mut result = TestResult::from_counts(id.into(), ok, 144 - ok, 0, 0, 0);
            result.better_than_baseline = Some(better);
            result
        };
        let group_outcome = |group, http_ok, http_total, better| shared::GroupTestOutcome {
            group,
            ok: true,
            http_ok,
            http_total,
            score: http_ok as i32 * 10,
            better_than_baseline: Some(better),
            invalid_reason: None,
            degraded_reason: None,
        };
        let mut group_leader = measured("f", 40, false);
        group_leader.groups = vec![group_outcome(shared::TestGroup::Discord, 9, 10, true)];
        let mut second_group_candidate = measured("g", 30, false);
        second_group_candidate.groups =
            vec![group_outcome(shared::TestGroup::Discord, 8, 10, true)];
        let mut invalid_group_leader = measured("h", 20, false);
        invalid_group_leader.invalid_reason = Some("winws exited".to_string());
        invalid_group_leader.groups = vec![group_outcome(shared::TestGroup::Discord, 10, 10, true)];
        let results = vec![
            measured("a", 90, true),
            measured("b", 80, true),
            measured("c", 70, true),
            measured("d", 60, true),
            measured("e", 50, true),
            group_leader,
            second_group_candidate,
            invalid_group_leader,
        ];
        let priorities: HashMap<&str, i32> = [
            ("a", 1),
            ("b", 2),
            ("c", 3),
            ("d", 4),
            ("e", 5),
            ("f", 6),
            ("g", 7),
            ("h", 8),
        ]
        .into_iter()
        .collect();

        assert_eq!(
            confirmation_candidate_ids(&results, &priorities, Some("AS8359")),
            vec!["a", "b", "c", "d", "e", "f"]
        );

        // Если лучший кандидат группы уже входит в суммарные лидеры, второй
        // кандидат той же группы не добавляется и дубля не возникает.
        let mut deduplicated = results.clone();
        deduplicated[0].groups = vec![group_outcome(shared::TestGroup::Discord, 10, 10, true)];
        assert_eq!(
            confirmation_candidate_ids(&deduplicated, &priorities, Some("AS8359")),
            vec!["a", "b", "c", "d", "e"]
        );
    }

    #[test]
    fn confirmation_replaces_parallel_result() {
        let mut results = vec![
            TestResult::from_counts("a".into(), 90, 54, 0, 0, 0),
            TestResult::from_counts("b".into(), 80, 64, 0, 0, 0),
        ];
        merge_confirmation_results(
            &mut results,
            vec![TestResult::from_counts("a".into(), 12, 132, 0, 0, 0)],
        );
        assert_eq!(results[0].http_ok, 12);
        assert_eq!(results[1].http_ok, 80);
    }
}
