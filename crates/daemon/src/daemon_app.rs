//! Главный цикл daemon: инициализация, фоновые задачи (watchdog, античиты),
//! сервер Named Pipe и диспетчер команд gui.
//!
//! Все долгие операции (тест стратегий, сниффер, обновление правил) выполняются
//! в отдельных задачах и общаются с диспетчером через `InternalEvent`, поэтому
//! gui не блокирует обработку остальных команд.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use shared::{
    ANTICHEAT_MAX_RULES, AnticheatConfig, AnticheatPauseMode, AppliedDomainChange, DaemonEvent,
    DomainChangePlan, ExperimentalBypassConfig, GuiCommand, Manifest, MixStrategySelection,
    PIPE_NAME, PROTOCOL_VERSION,
    PauseReason, PipeResponse, ResponseData, StatusSnapshot, Strategy, StrategyMode,
    StrategyStatus, TestOutcome, TestProgress, UserListChanged, WatchdogConfig,
};
use tokio::sync::{Semaphore, broadcast, mpsc, oneshot, watch};

use crate::mix_builder::{GeneratedFile, MixDomains, MixOptions, MixSelection, build_mix};

use crate::anticheet::AnticheatMonitor;
use crate::asn;
use crate::core_provider::CoreProvider;
use crate::error::{DaemonError, Result};
use crate::failed_domains;
use crate::manifest_store;
use crate::pipe::PipeServerEvent;
use crate::sniffer::{Sniffer, SnifferEvent};
use crate::state::SharedState;
use crate::tester::{ResolvedTarget, StrategyTester, TestTarget};
use crate::updater;
use crate::user_lists;
use crate::watchdog::Watchdog;
use crate::winws::WinwsProcess;

/// Сколько планов/бэкапов изменений доменов держим в памяти.
const MAX_REMEMBERED_CHANGES: usize = 8;
/// План добавления доменов живёт только до подтверждения в GUI.
const DOMAIN_PLAN_TTL: Duration = Duration::from_secs(15 * 60);
/// Ограничение параллельных сетевых проб, чтобы один gui-клиент не захлебнул
/// SERVICE исходящими DoH/TLS-соединениями.
const MAX_CONCURRENT_PROBES: usize = 8;
/// Пауза между повторами записи состояния после временной ошибки диска.
const STATE_SAVE_RETRY_INTERVAL: Duration = Duration::from_secs(30);
/// Предел ожидания завершения деинсталляции после успешной подготовки.
///
/// GUI при своей ошибке отменяет подготовку сразу отдельной командой, а этот
/// fallback нужен, если GUI исчез или пользователь отменил UAC уже после
/// spawn лаунчера: служба всё ещё жива, значит удаление не состоялось и
/// включённый Telegram-прокси нельзя держать мёртвым бессрочно. Десять минут
/// с запасом покрывают проверку отпечатка, UAC и остановку службы при
/// нормальном удалении; раньше срока прокси не воскресает.
const UNINSTALL_PREPARATION_FALLBACK: Duration = Duration::from_secs(10 * 60);

/// Бэкап user-листов с данными для кнопки отката в GUI.
#[derive(Debug, Clone)]
struct TrackedBackup {
    created_ms: u64,
    backup: user_lists::Backup,
    added: Vec<String>,
}

/// Конфигурация daemon.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Имя Named Pipe.
    pub pipe_name: String,
    /// Манифест (правила).
    pub manifest: Manifest,
    /// Настройки фонового самолечения (из watchdog.json).
    pub watchdog: WatchdogConfig,
}

impl DaemonConfig {
    /// Собирает конфигурацию: локальный манифест + вкомпилированный trust anchor.
    pub fn load() -> Result<Self> {
        let trusted = trusted_verifying_key();

        let manifest = match manifest_store::local_manifest_path() {
            Ok(path) if path.exists() => match &trusted {
                Some(key) => match manifest_store::load_verified(&path, key) {
                    Ok(manifest) => manifest,
                    Err(e) => {
                        tracing::warn!(error = %e, "local manifest signature invalid, using embedded rules");
                        embedded_manifest()
                    }
                },
                None => {
                    tracing::warn!(
                        "OTD_MANIFEST_PUBLIC_KEY is not compiled in; local manifest loaded without signature check"
                    );
                    manifest_store::load_unverified(&path).unwrap_or_else(|e| {
                        tracing::warn!(error = %e, "local manifest unreadable, using embedded rules");
                        embedded_manifest()
                    })
                }
            },
            _ => embedded_manifest(),
        };

        let watchdog = match crate::watchdog::load_config() {
            Ok(cfg) => cfg,
            Err(e) => {
                tracing::warn!(error = %e, "watchdog config unreadable, using recommended values");
                WatchdogConfig::default()
            }
        };

        Ok(Self {
            pipe_name: PIPE_NAME.to_string(),
            manifest,
            watchdog,
        })
    }
}

/// Доверенный ключ Ed25519, вкомпилированный при сборке.
///
/// Ключ из самого манифеста не используется: иначе атакующий подменил бы
/// и правила, и ключ проверки.
pub fn trusted_verifying_key() -> Option<VerifyingKey> {
    // Вшитый ключ — основной; env-переменная остаётся для ротации при сборке.
    let b64 =
        option_env!("OTD_MANIFEST_PUBLIC_KEY").unwrap_or(shared::update::MANIFEST_PUBLIC_KEY_B64);
    match manifest_store::parse_public_key(b64) {
        Ok(key) => Some(key),
        Err(e) => {
            tracing::error!(error = %e, "invalid OTD_MANIFEST_PUBLIC_KEY, updates disabled");
            None
        }
    }
}

/// Встроенный fallback-манифест: те же правила, что лежат в `assets/`.
///
/// Нужен, если локальный манифест отсутствует или его подпись не прошла
/// проверку — daemon все равно должен предложить рабочие стратегии.
fn embedded_manifest() -> Manifest {
    match serde_json::from_str::<Manifest>(include_str!("../../../assets/manifest.json")) {
        Ok(mut manifest) => {
            manifest.deduplicate_strategies();
            manifest
        }
        Err(e) => {
            tracing::error!(error = %e, "embedded manifest is broken, using empty fallback");
            Manifest {
                version: 1,
                rules_version: "embedded".into(),
                services: vec![],
                strategies: vec![],
                providers: vec![],
                anticheat_processes: default_anticheat_list(),
                ui_controls: vec![],
                public_key: String::new(),
            }
        }
    }
}

/// Стандартный список античитов (если манифест не задан).
fn default_anticheat_list() -> Vec<String> {
    vec![
        "vgc.exe".into(),
        "vgtray.exe".into(),
        "faceitclient.exe".into(),
        "faceit-service.exe".into(),
        "EasyAntiCheat_EOS.exe".into(),
        "EasyAntiCheat.exe".into(),
        "BEService.exe".into(),
        "BedrockAntiCheat.exe".into(),
    ]
}

/// Единая конфигурация обхода: одна стратегия или адаптивный микс.
///
/// В миксе суммарный `active_strategy` всегда равен `selection.general`,
/// но сам по себе этот id никогда не означает одиночный запуск general.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BypassConfig {
    Single { id: String },
    AdaptiveMix { selection: MixStrategySelection },
}

impl BypassConfig {
    fn single(id: String) -> Self {
        Self::Single { id }
    }

    fn adaptive_mix(selection: MixStrategySelection) -> Self {
        Self::AdaptiveMix { selection }
    }

    fn active_id(&self) -> &str {
        match self {
            Self::Single { id } => id,
            Self::AdaptiveMix { selection } => &selection.general,
        }
    }

    fn mode(&self) -> StrategyMode {
        match self {
            Self::Single { .. } => StrategyMode::Single,
            Self::AdaptiveMix { .. } => StrategyMode::AdaptiveMix,
        }
    }

    fn selection(&self) -> Option<&MixStrategySelection> {
        match self {
            Self::Single { .. } => None,
            Self::AdaptiveMix { selection } => Some(selection),
        }
    }

    fn ids(&self) -> Vec<&str> {
        match self {
            Self::Single { id } => vec![id.as_str()],
            Self::AdaptiveMix { selection } => vec![
                selection.youtube_google.as_str(),
                selection.discord.as_str(),
                selection.general.as_str(),
            ],
        }
    }

    fn contains(&self, id: &str) -> bool {
        self.ids().contains(&id)
    }

    fn with_general(&self, general: String) -> Self {
        match self {
            Self::Single { .. } => Self::single(general),
            Self::AdaptiveMix { selection } => {
                let mut selection = selection.clone();
                selection.general = general;
                Self::adaptive_mix(selection)
            }
        }
    }

    fn from_saved_run(run: &crate::run_state::RunState) -> Option<Self> {
        match run.strategy_mode {
            StrategyMode::AdaptiveMix => run.mix_selection.clone().map(Self::adaptive_mix),
            StrategyMode::Single => run.strategy_id.clone().map(Self::single),
        }
    }

    fn from_state(
        active_strategy: Option<&str>,
        mode: StrategyMode,
        selection: Option<&MixStrategySelection>,
    ) -> Option<Self> {
        if let Some(selection) = selection {
            return Some(Self::adaptive_mix(selection.clone()));
        }
        match mode {
            // Микс без выбора нельзя честно восстановить как Single(general).
            StrategyMode::AdaptiveMix => None,
            StrategyMode::Single => active_strategy.map(|id| Self::single(id.to_owned())),
        }
    }
}

/// Один запускаемый вариант подготовленной конфигурации.
#[derive(Debug, Clone)]
struct PreparedVariant {
    strategy: Strategy,
    generated_files: Vec<GeneratedFile>,
}

/// Полностью проверенная конфигурация, готовая к запуску.
///
/// Для микса `strategy.id` полного и UDP-вариантов равен
/// `selection.general`, а UDP-вариант строится только через
/// `BuiltMix::without_udp()` по provenance профилей.
#[derive(Debug, Clone)]
struct PreparedBypass {
    config: BypassConfig,
    full: PreparedVariant,
    without_udp: Option<PreparedVariant>,
    mix_key: Option<String>,
    warnings: Vec<String>,
    /// Ротация реально встроена в подготовленные аргументы; в live-состояние
    /// переносится только после успешного старта этого процесса.
    general_rotation_applied: bool,
    /// Shadow-observer реально встроен в GoogleVideoTcp подготовленных
    /// аргументов; в live-состояние переносится только после старта.
    googlevideo_shadow_applied: bool,
    /// Безопасные enum-предупреждения о fallback экспериментальных функций.
    feature_warnings: Vec<crate::experimental_bypass::FeatureWarning>,
}

impl PreparedBypass {
    fn variant(&self, mode: Option<AnticheatPauseMode>) -> Option<&PreparedVariant> {
        match mode {
            Some(AnticheatPauseMode::Udp) => self.without_udp.as_ref(),
            _ => Some(&self.full),
        }
    }
}

/// План восстановления обхода после теста стратегий.
#[derive(Debug, Clone)]
struct ResumePlan {
    status: StrategyStatus,
    strategy_id: Option<String>,
    /// Полная конфигурация до теста; `strategy_id` синхронизируется с ней
    /// и в миксе равен только `selection.general`.
    config: Option<BypassConfig>,
    /// Исходная причина паузы до теста: античит не должен создавать
    /// обязательство resume, если обход был выключен или на ручной паузе.
    pause_reason: Option<PauseReason>,
    pause_mode: Option<AnticheatPauseMode>,
    /// Тест запущен стартовым автоподбором, а не кнопкой пользователя.
    auto_pick: bool,
    /// Выбранные стратегии выборочной проверки; `None` — проверялись все.
    /// Нужен при завершении, чтобы слить свежие итоги с прежними и не
    /// запускать автоподбор по частичному набору.
    selected_strategy_ids: Option<Vec<String>>,
    /// Быстрая проверка: только скрининг, без автоподбора. Прежние
    /// подтверждённые итоги сохраняются, а кандидаты с успешными пробами
    /// становятся резервом watchdog после подтверждённых стратегий.
    quick_check: bool,
    /// Идентификатор прогона, которому принадлежит план восстановления.
    test_run_id: Option<u64>,
}

impl ResumePlan {
    fn config(&self) -> Option<BypassConfig> {
        // `strategy_id` сам по себе не восстанавливает конфигурацию: в миксе
        // это только general, и превращать его в Single нельзя.
        self.config.clone()
    }

    fn set_config(&mut self, config: Option<BypassConfig>) {
        self.strategy_id = config.as_ref().map(|config| config.active_id().to_owned());
        self.config = config;
    }
}

/// Идентификатор запуска текущего процесса daemon. Генерируется один раз
/// на процесс и не меняется во всех снимках статуса этого процесса:
/// интерфейс по смене значения отличает перезапуск службы от временной
/// ошибки чтения статуса. Значение устанавливается ровно один раз: первый
/// кандидат, успевший занять `OnceLock`, выигрывает, а поздний кандидат
/// (например, CSPRNG-задача, завершившаяся уже после таймаута прогрева)
/// отбрасывается и не может заменить уже отдаваемый идентификатор.
static DAEMON_BOOT_ID: OnceLock<String> = OnceLock::new();

/// Предел ожидания прогрева идентификатора запуска. CSPRNG и загрузка
/// `bcrypt.dll` в норме занимают миллисекунды; две секунды дают запас на
/// холодную загрузку, но зависший системный вызов не сериализует старт
/// службы и не откладывает обработку shutdown бесконечно.
const DAEMON_BOOT_ID_WARM_UP_TIMEOUT: Duration = Duration::from_secs(2);

/// Идентификатор запуска текущего процесса daemon.
///
/// CSPRNG здесь намеренно не вызывается: к моменту первого статуса прогрев
/// уже установил значение, а если по какой-то причине этого не случилось,
/// синхронно ставится быстрый fallback из времени, PID и уже разрешённых
/// монотонных тиков (без загрузки DLL на потоке диспетчера, см.
/// `fallback_daemon_boot_id`). Поэтому запрос статуса никогда не блокирует
/// диспетчер на зависшем системном источнике случайности, но служба при
/// этом всегда отдаёт `Some(...)`.
fn daemon_boot_id() -> &'static str {
    DAEMON_BOOT_ID.get_or_init(fallback_daemon_boot_id)
}

/// Чистая логика выбора идентификатора: первый установленный кандидат
/// выигрывает, последующие отбрасываются без замены значения.
fn install_boot_id_candidate(lock: &OnceLock<String>, candidate: String) -> &str {
    lock.get_or_init(|| candidate)
}

/// Прогревает идентификатор запуска при старте службы, до главного цикла
/// команд: первый запрос статуса, `CancelTest` и shutdown не должны ждать
/// первый синхронный вызов CSPRNG на потоке диспетчера.
///
/// Генерация идёт в отдельном отсоединённом `std::thread`, а не в
/// blocking-пуле Tokio: drop runtime дожидается задач blocking-пула,
/// поэтому зависший системный вызов там задержал бы не только старт, но и
/// финальную остановку службы уже после обработки shutdown. Отсоединённый
/// поток runtime не держит: его `JoinHandle` никто не дожидается.
///
/// Ожидание ограничено таймаутом. По его истечении, при ошибке создания
/// потока или при закрытии канала без установленного кандидата сразу
/// ставится fallback, чтобы старт шёл дальше, а статус с первого запроса
/// отдавал стабильное значение. Зависший поток прервать нельзя, но его
/// поздний кандидат проиграет уже установленному fallback в
/// `install_boot_id_candidate`: первая успешная установка выигрывает.
async fn warm_up_daemon_boot_id() {
    warm_up_boot_id(
        &DAEMON_BOOT_ID,
        || spawn_boot_id_generation(&DAEMON_BOOT_ID, generate_daemon_boot_id),
        DAEMON_BOOT_ID_WARM_UP_TIMEOUT,
        fallback_daemon_boot_id,
    )
    .await;
}

/// Тестируемое ядро прогрева: запуск потока передаётся замыканием, чтобы
/// ветку ошибки создания потока можно было проверить без искусственного
/// сбоя в рабочем коде. При такой ошибке сразу устанавливается fallback.
async fn warm_up_boot_id<S, F>(lock: &OnceLock<String>, spawn: S, timeout: Duration, fallback: F)
where
    S: FnOnce() -> std::io::Result<oneshot::Receiver<()>>,
    F: FnOnce() -> String,
{
    let mut done = match spawn() {
        Ok(done) => done,
        Err(e) => {
            // Сбой создания потока не должен ронять старт службы: ставим
            // fallback сейчас, чтобы первый статус не повторял генерацию
            // на потоке диспетчера.
            tracing::warn!(error = %e, "daemon_boot_id generation thread could not start, using fallback");
            install_boot_id_candidate(lock, fallback());
            return;
        }
    };
    wait_for_boot_id_warm_up(lock, &mut done, timeout, fallback).await;
    // Приёмник отбрасывается здесь: если поток завис и завершится позже,
    // его сигнал просто никуда не уйдёт, а поздний кандидат отбросит
    // `install_boot_id_candidate`.
}

/// Запускает генерацию кандидата в отсоединённом потоке и возвращает
/// приёмник сигнала «кандидат установлен (или отброшен как поздний)».
///
/// Поток намеренно не принадлежит Tokio: ни drop runtime, ни остановка
/// службы его не дожидаются, даже если системный вызов внутри завис.
fn spawn_boot_id_generation<F>(
    lock: &'static OnceLock<String>,
    generate: F,
) -> std::io::Result<oneshot::Receiver<()>>
where
    F: FnOnce() -> String + Send + 'static,
{
    let (done_tx, done_rx) = oneshot::channel();
    // `JoinHandle` намеренно отбрасываем: поток отсоединён, и дожидаться
    // его не должен никто — в этом и состоит гарантия при зависшем CSPRNG.
    let _ = std::thread::Builder::new()
        .name("daemon-boot-id".into())
        .spawn(move || {
            let candidate = generate();
            install_boot_id_candidate(lock, candidate);
            // Приёмник мог быть отброшен по таймауту прогрева: тогда
            // сигнал просто теряется, это не ошибка потока.
            let _ = done_tx.send(());
        })?;
    Ok(done_rx)
}

/// Тестируемое ядро прогрева: ждёт сигнал потока генерации не дольше
/// `timeout` и ставит fallback при таймауте или при закрытии канала без
/// установленного кандидата.
///
/// Приёмник берётся по `&mut`, а не по значению: вызывающий решает, когда
/// его отбросить, а сама установка остаётся «первый кандидат выигрывает»
/// через `install_boot_id_candidate`, поэтому гонка таймаута с только что
/// завершившимся потоком значение не меняет.
async fn wait_for_boot_id_warm_up(
    lock: &OnceLock<String>,
    done: &mut oneshot::Receiver<()>,
    timeout: Duration,
    fallback: impl FnOnce() -> String,
) {
    match tokio::time::timeout(timeout, &mut *done).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            // Канал закрыт: поток завершился или упал, не послав сигнал.
            // Если кандидат всё же успел установиться, трогать его нельзя.
            if lock.get().is_none() {
                tracing::warn!(
                    "daemon_boot_id generation ended without a candidate, using fallback"
                );
                install_boot_id_candidate(lock, fallback());
            }
        }
        Err(_) => {
            tracing::warn!(
                "daemon_boot_id warm-up timed out, using fallback; a late CSPRNG result will be discarded"
            );
            install_boot_id_candidate(lock, fallback());
        }
    }
}

/// Генерирует идентификатор запуска прежде всего из 128 бит системного
/// CSPRNG: значение не зависит от часов и повторно использованного PID.
/// Детерминированная схема остаётся только fallback при ошибке CSPRNG,
/// чтобы сбой системного источника случайности не ронял службу при старте.
///
/// Вызывается только в потоке генерации прогрева: разрешение указателей на
/// системные функции (загрузка DLL) происходит здесь, а не на async-потоке
/// или потоке диспетчера.
fn generate_daemon_boot_id() -> String {
    // Сначала разрешаем `QueryPerformanceCounter` в этом же потоке: если
    // `BCryptGenRandom` зависнет и прогрев по таймауту уйдёт в fallback,
    // fallback возьмёт уже кэшированный указатель тиков, а не будет
    // синхронно загружать DLL на async-потоке.
    let _ = resolve_query_performance_counter();
    daemon_boot_id_from_system_random(
        guarded_system_random_bytes(),
        fallback_daemon_boot_id_resolving_ticks,
    )
}

/// Сигнатура `BCryptGenRandom` из `bcrypt.dll`: статус `NTSTATUS`, `0` —
/// успех. Указатель разрешается явно через `LoadLibraryExW`/`GetProcAddress`,
/// а не ленивой загрузкой `windows::core::link!`: та при неудаче паникует,
/// а в релизной сборке workspace задан `panic = "abort"`, поэтому паника
/// завершала бы процесс и fallback был бы недостижим. Явное разрешение
/// возвращает ошибку значением, и fallback достижим в любой сборке.
type BCryptGenRandomFn = unsafe extern "system" fn(*mut std::ffi::c_void, *mut u8, u32, u32) -> i32;

/// Сигнатура `QueryPerformanceCounter` из `kernel32.dll`: ненулевой
/// результат — успех. Разрешается так же явно, по той же причине.
type QueryPerformanceCounterFn = unsafe extern "system" fn(*mut i64) -> i32;

/// Кэш разрешённого указателя `BCryptGenRandom`: `None` внутри означает
/// «DLL или символ недоступны», и повторных попыток загрузки не делается.
static BCRYPT_GEN_RANDOM: OnceLock<Option<BCryptGenRandomFn>> = OnceLock::new();

/// Кэш разрешённого указателя `QueryPerformanceCounter`, аналогично.
static QUERY_PERFORMANCE_COUNTER: OnceLock<Option<QueryPerformanceCounterFn>> = OnceLock::new();

/// Разрешает `BCryptGenRandom`, кэшируя результат на весь процесс.
/// Вызывать только из потока генерации: первая загрузка DLL синхронна.
#[cfg(windows)]
fn resolve_bcrypt_gen_random() -> Option<BCryptGenRandomFn> {
    *BCRYPT_GEN_RANDOM.get_or_init(|| load_system_function("bcrypt.dll", b"BCryptGenRandom\0"))
}

/// Вне Windows системного источника здесь нет: служба Windows-only,
/// а сборка и тесты на других платформах уйдут в fallback.
#[cfg(not(windows))]
fn resolve_bcrypt_gen_random() -> Option<BCryptGenRandomFn> {
    None
}

/// Разрешает `QueryPerformanceCounter`, кэшируя результат на весь процесс.
/// Вызывать только из потока генерации: первая загрузка DLL синхронна.
#[cfg(windows)]
fn resolve_query_performance_counter() -> Option<QueryPerformanceCounterFn> {
    *QUERY_PERFORMANCE_COUNTER
        .get_or_init(|| load_system_function("kernel32.dll", b"QueryPerformanceCounter\0"))
}

/// Вне Windows монотонного источника здесь нет: служба Windows-only,
/// а сборка и тесты на других платформах опираются на время и PID.
#[cfg(not(windows))]
fn resolve_query_performance_counter() -> Option<QueryPerformanceCounterFn> {
    None
}

/// Явно загружает системную DLL и ищет в ней символ, возвращая `None`
/// вместо паники при недоступной DLL или отсутствующем символе.
///
/// Поиск ограничен каталогом `System32` флагом
/// `LOAD_LIBRARY_SEARCH_SYSTEM32`: каталог исполняемого файла, текущий
/// каталог и `PATH` не участвуют, поэтому менее привилегированный
/// пользователь не может подменить DLL, загружаемую службой под SYSTEM,
/// файлом в доступном для записи месте.
///
/// `LoadLibraryExW`/`GetProcAddress` объявляются прямым импортом из
/// `kernel32.dll`, который и так слинкован со службой: новая зависимость и
/// feature крейта `windows` для этого не нужны.
#[cfg(windows)]
fn load_system_function<T: Copy>(dll: &str, symbol: &[u8]) -> Option<T> {
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    // SAFETY: сигнатуры `LoadLibraryExW` и `GetProcAddress` соответствуют
    // WinAPI, а `kernel32.dll` уже слинкована со службой, поэтому прямой
    // импорт не требует отдельной загрузки библиотеки.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(
            file_name: *const u16,
            file: *mut std::ffi::c_void,
            flags: u32,
        ) -> *mut std::ffi::c_void;
        fn GetProcAddress(
            module: *mut std::ffi::c_void,
            proc_name: *const u8,
        ) -> Option<unsafe extern "system" fn() -> isize>;
    }

    if std::mem::size_of::<T>() != std::mem::size_of::<unsafe extern "system" fn() -> isize>() {
        return None;
    }
    let dll_wide: Vec<u16> = dll.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `dll_wide` — нуль-терминированная UTF-16 строка, живущая весь
    // вызов; зарезервированный дескриптор файла обязан быть NULL, а флаг
    // ограничивает поиск DLL каталогом `System32`.
    let module = unsafe {
        LoadLibraryExW(
            dll_wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return None;
    }
    // Дескриптор модуля намеренно не освобождаем (`FreeLibrary` не
    // вызываем): разрешённый указатель на функцию кэшируется на весь
    // процесс и должен оставаться валидным до его завершения. Цена — одна
    // загруженная системная DLL, что для службы приемлемо.
    // SAFETY: `module` — живой дескриптор только что загруженной DLL, а
    // `symbol` у обоих вызывающих — нуль-терминированный литерал байтов.
    let proc = unsafe { GetProcAddress(module, symbol.as_ptr()) }?;
    // SAFETY: вызывающие передают `T` как указатель на функцию с
    // документированной сигнатурой именно этого символа (`BCryptGenRandom`
    // либо `QueryPerformanceCounter`), а размер `T` проверен выше и равен
    // размеру указателя на функцию, возвращаемого `GetProcAddress`.
    Some(unsafe { std::mem::transmute_copy(&proc) })
}

/// Случайные байты системного CSPRNG: `None` и при недоступной DLL или
/// символе, и при ненулевом статусе вызова — без паники в любом случае.
fn guarded_system_random_bytes() -> Option<[u8; 16]> {
    guarded_system_random_bytes_with(resolve_bcrypt_gen_random)
}

/// Ядро `guarded_system_random_bytes` с параметризованным резолвером
/// указателя: тесты подставляют недоступный символ и фейковые функции с
/// ошибочным и успешным статусом.
fn guarded_system_random_bytes_with(
    resolve: impl FnOnce() -> Option<BCryptGenRandomFn>,
) -> Option<[u8; 16]> {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    let Some(gen_random) = resolve() else {
        tracing::warn!("BCryptGenRandom unavailable for daemon_boot_id, using fallback");
        return None;
    };
    let mut bytes = [0_u8; 16];
    let length = u32::try_from(bytes.len()).ok()?;
    // SAFETY: при `BCRYPT_USE_SYSTEM_PREFERRED_RNG` дескриптор алгоритма
    // обязан быть NULL, а буфер живёт весь вызов и его длина передана точно
    // по размеру массива. Статус проверяется до использования байтов:
    // частично заполненный буфер при ошибке не используется.
    let status = unsafe {
        gen_random(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            length,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        tracing::warn!(
            status,
            "BCryptGenRandom failed for daemon_boot_id, using fallback"
        );
        return None;
    }
    Some(bytes)
}

/// Монотонные тики с разрешением указателя: `0` и при недоступной DLL или
/// символе, и при ошибке статуса — без паники в любом случае. Вызывать
/// только из потока генерации, где синхронная загрузка допустима.
fn guarded_monotonic_ticks() -> u64 {
    guarded_monotonic_ticks_with(resolve_query_performance_counter)
}

/// Ядро `guarded_monotonic_ticks` с параметризованным резолвером
/// указателя, аналогично `guarded_system_random_bytes_with`.
fn guarded_monotonic_ticks_with(
    resolve: impl FnOnce() -> Option<QueryPerformanceCounterFn>,
) -> u64 {
    let Some(query) = resolve() else {
        tracing::warn!(
            "QueryPerformanceCounter unavailable for daemon_boot_id fallback, using 0 ticks"
        );
        return 0;
    };
    let mut counter = 0_i64;
    // SAFETY: указатель ведёт на живую локальную переменную, которая
    // переживает вызов; возвращаемый статус проверяется до чтения значения.
    let succeeded = unsafe { query(&mut counter) };
    if succeeded == 0 {
        tracing::warn!("QueryPerformanceCounter failed for daemon_boot_id fallback, using 0 ticks");
        return 0;
    }
    u64::try_from(counter).unwrap_or(0)
}

/// Монотонные тики только из уже разрешённого кэшированного указателя, без
/// синхронной загрузки DLL: если поток генерации ещё не разрешил
/// `QueryPerformanceCounter` (или символ недоступен), возвращаются `0`
/// тиков. Именно этот путь используют fallback по таймауту прогрева и
/// `daemon_boot_id()` на потоке диспетчера.
fn cached_monotonic_ticks() -> u64 {
    cached_monotonic_ticks_from(&QUERY_PERFORMANCE_COUNTER)
}

/// Ядро `cached_monotonic_ticks` с явным кэшем указателя: тест может
/// проверить ещё не разрешённое состояние, не трогая глобальный кэш и не
/// инициируя загрузку DLL. Неинициализированный кэш здесь не заполняется.
fn cached_monotonic_ticks_from(cache: &OnceLock<Option<QueryPerformanceCounterFn>>) -> u64 {
    match cache.get() {
        Some(Some(query)) => guarded_monotonic_ticks_with(|| Some(*query)),
        _ => 0,
    }
}

/// Выбирает источник идентификатора запуска: случайные байты CSPRNG либо,
/// если системный источник недоступен, fallback-генерацию.
fn daemon_boot_id_from_system_random(
    random_bytes: Option<[u8; 16]>,
    fallback: impl FnOnce() -> String,
) -> String {
    match random_bytes {
        Some(bytes) => format_random_daemon_boot_id(bytes),
        None => {
            tracing::warn!(
                "system CSPRNG unavailable for daemon_boot_id, using time/PID/monotonic fallback"
            );
            fallback()
        }
    }
}

/// Форматирует 128 случайных бит как 32 строчных hex-символа, включая
/// ведущие нули.
fn format_random_daemon_boot_id(bytes: [u8; 16]) -> String {
    let value = u128::from_be_bytes(bytes);
    format!("{value:032x}")
}

/// Fallback-генерация из времени с наносекундной точностью, PID и
/// монотонных тиков: используется только при недоступности системного
/// CSPRNG. Монотонные тики различают перезапуски даже при сбитых часах
/// и повторно использованном PID, в отличие от процессного счётчика,
/// который в каждом новом процессе начинался бы с нуля.
fn fallback_daemon_boot_id() -> String {
    // Только уже разрешённый кэшированный указатель тиков: этот fallback
    // ставится по таймауту прогрева на async-потоке и из `daemon_boot_id()`
    // на потоке диспетчера, где синхронная загрузка DLL недопустима.
    fallback_daemon_boot_id_with_ticks(cached_monotonic_ticks())
}

/// Fallback внутри потока генерации, где синхронное разрешение указателя
/// `QueryPerformanceCounter` допустимо: тики берутся через guarded-обёртку
/// с загрузкой DLL при первом вызове.
fn fallback_daemon_boot_id_resolving_ticks() -> String {
    fallback_daemon_boot_id_with_ticks(guarded_monotonic_ticks())
}

/// Собирает fallback из текущего времени, PID и заданных монотонных тиков.
fn fallback_daemon_boot_id_with_ticks(monotonic_ticks: u64) -> String {
    // Системное время может оказаться раньше UNIX_EPOCH при сбитых часах:
    // тогда остаются PID и монотонные тики, а не паника службы.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format_daemon_boot_id(nanos, std::process::id(), monotonic_ticks)
}

/// Собирает fallback-идентификатор запуска из входных значений процесса.
/// Перемешивание убирает видимую связь между соседними значениями.
fn format_daemon_boot_id(nanos: u128, pid: u32, monotonic_ticks: u64) -> String {
    let low = mix_daemon_boot_id_word(
        nanos as u64
            ^ (u64::from(pid) << 32)
            ^ monotonic_ticks.rotate_left(17)
            ^ 0x9e37_79b9_7f4a_7c15,
    );
    let high = mix_daemon_boot_id_word(
        (nanos >> 64) as u64 ^ u64::from(pid) ^ monotonic_ticks.rotate_left(41) ^ low,
    );
    format!("{high:016x}{low:016x}")
}

/// Финализатор MurmurHash3: биективное перемешивание 64-битного слова.
fn mix_daemon_boot_id_word(mut value: u64) -> u64 {
    value ^= value >> 33;
    value = value.wrapping_mul(0xff51_afd7_ed55_8ccd);
    value ^= value >> 33;
    value = value.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    value ^= value >> 33;
    value
}

/// Начальное поколение теста уникально между перезапусками службы, но
/// остаётся в безопасном диапазоне целых чисел JavaScript: GUI сравнивает
/// идентификаторы прогонов и не должен принять новый тест за завершённый.
fn initial_test_generation() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let mut value = nanos ^ ((std::process::id() as u64) << 32) ^ 0x9e37_79b9_7f4a_7c15;
    value ^= value >> 33;
    value = value.wrapping_mul(0xff51_afd7_ed55_8ccd);
    value ^= value >> 29;
    (value & ((1_u64 << 53) - 1)) | 1
}

/// Внутренние события фоновых задач.
#[derive(Debug)]
enum InternalEvent {
    /// ASN определён (или истёк таймаут) — можно запустить стартовый подбор.
    AutoPickStart,
    /// Параллельный тест завершен.
    TestFinished {
        generation: u64,
        results: Vec<TestOutcome>,
        resume: ResumePlan,
    },
    /// Тестер сообщил новый этап и процент выполненной работы.
    TestProgress {
        generation: u64,
        progress: TestProgress,
    },
    /// Сниффер закончил сбор доменов.
    SnifferFinished(Vec<String>),
    /// Обнаружен античит (с режимом паузы из сработавшего правила).
    AnticheatDetected {
        /// Имя процесса.
        process: String,
        /// Какую паузу применить.
        mode: AnticheatPauseMode,
        /// Подтверждение ядра: `true` — пауза действительно применена,
        /// `false` — сканер обязан повторить остановку на следующем проходе.
        ack: oneshot::Sender<bool>,
    },
    /// Античит закрылся.
    AnticheatClosed,
    /// Watchdog просит переключить стратегию.
    WatchdogSwitch { from: String, to: String },
    /// Подписанный манифест успешно установлен; `applied` подтверждает,
    /// что ядро действительно приняло новые правила (до ответа GUI).
    ManifestUpdated {
        manifest: Box<Manifest>,
        applied: oneshot::Sender<()>,
    },
}

/// Собственный winws2 ещё может жить: статус, активную стратегию и сессию
/// в этом случае трогать нельзя.
fn is_winws_still_running(error: &DaemonError) -> bool {
    matches!(error, DaemonError::WinwsStillRunning(_))
}

/// Запуск заблокирован живым winws2 (собственным неподтверждённо остановленным
/// или чужим/оставшимся): намерение пользователя запустить обход сохраняем.
fn is_winws_live_blocker(error: &DaemonError) -> bool {
    matches!(
        error,
        DaemonError::WinwsStillRunning(_) | DaemonError::WinwsAlreadyRunning(_)
    )
}

/// Стирает подавление автоподбора текущей версии правил с меткой из будущего.
///
/// Такая метка не действует сейчас, но без перезаписи файла «дозрела» бы
/// после наступления своей даты и подавила автоподбор ещё на срок свежести.
/// Подавление для другой версии правил не трогаем: текущая загрузка его не
/// активирует, но запись привязана к своей версии и должна пережить
/// временный откат манифеста. Возвращает `true`, если состояние нужно один
/// раз сохранить при старте.
fn clear_future_auto_pick_suppression(
    saved_run: &mut crate::run_state::RunState,
    now_ms: u64,
    rules_version: &str,
) -> bool {
    if !saved_run.suppress_auto_pick
        || saved_run.suppress_auto_pick_rules_version != rules_version
        || saved_run.suppress_auto_pick_at_ms <= now_ms
    {
        return false;
    }
    saved_run.suppress_auto_pick = false;
    saved_run.suppress_auto_pick_at_ms = 0;
    saved_run.suppress_auto_pick_rules_version.clear();
    true
}

/// Сохранённое подавление автоподбора, включая неактивную запись другой
/// версии правил: она должна пережить временный откат манифеста и снова
/// стать действующей только после возврата своей версии.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredAutoPickSuppression {
    at_ms: u64,
    rules_version: String,
}

impl StoredAutoPickSuppression {
    /// Выделяет запись, которую нужно хранить в памяти и записывать обратно.
    ///
    /// Действующее подавление текущей версии и неактивное другой версии
    /// храним. Устаревшая или будущая запись уже текущей версии не хранится:
    /// следующий `persist_session` её сотрёт.
    fn from_saved_run(
        saved_run: &crate::run_state::RunState,
        now_ms: u64,
        current_rules_version: &str,
    ) -> Option<Self> {
        if !saved_run.suppress_auto_pick || saved_run.suppress_auto_pick_rules_version.is_empty() {
            return None;
        }
        let suppression = Self {
            at_ms: saved_run.suppress_auto_pick_at_ms,
            rules_version: saved_run.suppress_auto_pick_rules_version.clone(),
        };
        if suppression.rules_version == current_rules_version
            && !suppression.is_active(now_ms, current_rules_version)
        {
            None
        } else {
            Some(suppression)
        }
    }

    /// Действует ли подавление сейчас: та же версия правил и свежая,
    /// не будущая метка.
    fn is_active(&self, now_ms: u64, rules_version: &str) -> bool {
        self.rules_version == rules_version
            && crate::auto_pick_state::timestamp_is_fresh(
                now_ms,
                self.at_ms,
                crate::auto_pick_state::RERUN_AFTER,
            )
    }
}

/// Что делать с сохранённым подавлением при обновлении манифеста.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuppressionOnRulesUpdate {
    /// Версия правил не изменилась, а запись относится к другой версии.
    Keep,
    /// Манифест вернулся к версии подавления и метка ещё свежая.
    Activate,
    /// Новые правила или невалидная для своей версии метка.
    Clear,
}

fn suppression_on_rules_update(
    suppression: &StoredAutoPickSuppression,
    old_rules_version: &str,
    new_rules_version: &str,
    now_ms: u64,
) -> SuppressionOnRulesUpdate {
    if suppression.rules_version == new_rules_version {
        if suppression.is_active(now_ms, new_rules_version) {
            SuppressionOnRulesUpdate::Activate
        } else {
            SuppressionOnRulesUpdate::Clear
        }
    } else if suppression.rules_version == old_rules_version
        || new_rules_version != old_rules_version
    {
        // Существующая семантика обновления: подавление прежних правил не
        // переносится на новые. Текущий запуск при этом не трогаем.
        SuppressionOnRulesUpdate::Clear
    } else {
        SuppressionOnRulesUpdate::Keep
    }
}

/// Собирает `run_state.json` из текущего намерения сессии и сохранённого
/// подавления, включая неактивную запись другой версии правил.
fn session_run_state(
    running: bool,
    config: Option<&BypassConfig>,
    suppression: Option<&StoredAutoPickSuppression>,
) -> crate::run_state::RunState {
    crate::run_state::RunState {
        running,
        strategy_id: config.map(|config| config.active_id().to_owned()),
        strategy_mode: config.map_or(StrategyMode::Single, BypassConfig::mode),
        mix_selection: config.and_then(|config| config.selection().cloned()),
        suppress_auto_pick: suppression.is_some(),
        suppress_auto_pick_at_ms: suppression.map_or(0, |suppression| suppression.at_ms),
        suppress_auto_pick_rules_version: suppression
            .map_or_else(String::new, |suppression| suppression.rules_version.clone()),
    }
}

/// Состояние, загруженное до создания ядра, и незавершённые очистки файлов.
///
/// `Default` намеренно нет: пустое состояние при сбое загрузки потеряло бы
/// сохранённые `running`, стратегию, подавление и незавершённые очистки.
#[derive(Debug)]
struct LoadedSavedState {
    saved_run: crate::run_state::RunState,
    run_state_save_pending: bool,
    auto_pick_state_save_pending: Option<crate::auto_pick_state::AutoPickState>,
}

/// Блокирующая загрузка сохранённого состояния для `spawn_blocking`.
///
/// Будущие метки текущей версии подавления и последнего автоподбора сразу
/// очищаются в файлах, чтобы не «дозреть». Если запись временно не удалась,
/// признак или очищенное состояние возвращается ядру для надёжного повтора.
fn load_saved_state(rules_version: &str) -> LoadedSavedState {
    // Намерение «обход должен работать» переживает переустановку exe:
    // без него каждая сборка оставляла пользователя без обхода.
    let mut saved_run = crate::run_state::load();
    let now_ms = crate::auto_pick_state::now_ms();
    let mut run_state_save_pending = false;
    if clear_future_auto_pick_suppression(&mut saved_run, now_ms, rules_version) {
        // Переписываем только невалидное подавление: сохранённые `running`
        // и стратегия остаются в том же состоянии, поэтому намерение
        // «обход работает» не гасится ради очистки метки.
        if let Err(e) = crate::run_state::save(&saved_run) {
            tracing::warn!(error = %e, "future auto-pick suppression cleanup save failed");
            run_state_save_pending = true;
        }
    }

    let mut auto_pick_state_save_pending = None;
    if let Some(mut state) = crate::auto_pick_state::load()
        && crate::auto_pick_state::clear_future_last_run(&mut state, now_ms)
        && let Err(e) = crate::auto_pick_state::save(&state)
    {
        tracing::warn!(error = %e, "future auto-pick state cleanup save failed");
        auto_pick_state_save_pending = Some(state);
    }

    LoadedSavedState {
        saved_run,
        run_state_save_pending,
        auto_pick_state_save_pending,
    }
}

/// Пишет `run_state.json` в `spawn_blocking` и дожидается завершения.
///
/// Вызывающий держит `&mut AppCore` на всё время ожидания, поэтому следующая
/// команда GUI, повтор `pending_run_state_save` или финальная попытка при
/// остановке физически не могут начать запись раньше этой: снимки ложатся на
/// диск строго в порядке вызовов, а не гоняются как fire-and-forget задачи.
async fn save_run_state_blocking<F>(
    state: crate::run_state::RunState,
    save: F,
) -> std::result::Result<Result<()>, tokio::task::JoinError>
where
    F: FnOnce(&crate::run_state::RunState) -> Result<()> + Send + 'static,
{
    tokio::task::spawn_blocking(move || save(&state)).await
}

/// Загружает сохранённое состояние до создания ядра, fail-closed при панике.
///
/// Сама загрузка идемпотентна (повторная очистка будущих меток безвредна),
/// поэтому `JoinError` один раз повторяем. Если задача упала и во второй раз,
/// старт службы завершается ошибкой: ядро не создаётся, автоподбор не
/// запускается поверх неизвестного подавления, а первый `persist_session` не
/// может стереть сохранённые `running`, `strategy_id` и подавление другой
/// версии правил пустым состоянием.
async fn load_saved_state_fail_closed<F>(rules_version: &str, load: F) -> Result<LoadedSavedState>
where
    F: Fn(&str) -> LoadedSavedState + Send + Sync + 'static,
{
    let load = Arc::new(load);
    // Версия правил разделяется между попытками через `Arc`, без копий строки.
    let rules_version: Arc<str> = Arc::from(rules_version);
    let mut last_error = None;
    for attempt in 1..=2 {
        let load = Arc::clone(&load);
        let rules_version = Arc::clone(&rules_version);
        match tokio::task::spawn_blocking(move || load(&rules_version)).await {
            Ok(state) => return Ok(state),
            Err(error) => {
                tracing::warn!(error = %error, attempt, "saved state load task failed");
                last_error = Some(error);
            }
        }
    }
    let message = match last_error {
        Some(error) => format!(
            "saved state load task failed twice, refusing to start with unknown run state: {error}"
        ),
        None => "saved state load did not run, refusing to start with unknown run state".into(),
    };
    tracing::error!(error = %message, "daemon startup aborted");
    Err(DaemonError::Sync(message))
}

/// Пора ли повторять запись состояния, не устраивая плотный цикл ошибок.
fn state_save_retry_due(last_attempt: Option<Instant>, now: Instant, force: bool) -> bool {
    if force {
        return true;
    }
    match last_attempt {
        None => true,
        Some(at) => now
            .checked_duration_since(at)
            .is_some_and(|elapsed| elapsed >= STATE_SAVE_RETRY_INTERVAL),
    }
}

/// Гарантирует сброс флага обновления при любом завершении задачи.
/// HTTP-клиент обновлений: ограниченные редиректы GitHub и свой User-Agent.
fn update_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(concat!("otd-zapret-frame/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .connect_timeout(std::time::Duration::from_secs(15))
        // Каждый переход должен оставаться в GitHub Releases: проверки начального
        // и финального URL сами по себе не контролируют середину цепочки.
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() > 5 {
                return attempt.error("too many redirects");
            }
            let url = attempt.url().as_str();
            let allowed = shared::update::validate_download_url(url).is_ok()
                || shared::update::validate_rules_asset_url(url).is_ok()
                || shared::update::validate_github_api_url(url).is_ok();
            if !allowed {
                return attempt.stop();
            }
            attempt.follow()
        }))
        .build()
        .map_err(|e| DaemonError::Updater(format!("http client: {e}")))
}

struct UpdateGuard(Arc<AtomicBool>);

impl Drop for UpdateGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Каналы, общие для ядра и фоновых задач.
struct AppChannels {
    events: broadcast::Sender<DaemonEvent>,
    internal_tx: mpsc::Sender<InternalEvent>,
    manifest_tx: watch::Sender<Manifest>,
    watchdog_tx: watch::Sender<WatchdogConfig>,
    anticheat_tx: watch::Sender<AnticheatConfig>,
    /// Ручное управление обходом сбрасывает флаг сканера античитов.
    anticheat_reset_tx: watch::Sender<u64>,
    /// Правка правил требует немедленного пересканирования с новым режимом.
    anticheat_rescan_tx: watch::Sender<u64>,
    results_tx: watch::Sender<Vec<TestOutcome>>,
    targets_tx: watch::Sender<Arc<Vec<ResolvedTarget>>>,
}

/// Ядро daemon: состояние, winws, каналы событий.
struct AppCore {
    config: DaemonConfig,
    state: SharedState,
    tester: Arc<StrategyTester>,
    /// Актуальные цели теста: обновляются фоновым резолвером.
    /// Нужен только как держатель канала для фонового резолвера (watchdog читает rx-сторону).
    #[allow(dead_code)]
    targets_tx: watch::Sender<Arc<Vec<ResolvedTarget>>>,
    winws: Option<WinwsProcess>,
    /// Фактический вариант запущенного winws2: `Some(Udp)` — UDP-пауза,
    /// `None` — полная стратегия. Нужен, чтобы статус описывал живой процесс.
    winws_variant: Option<AnticheatPauseMode>,
    /// Остановка собственного winws2 не подтверждена, а handle потерян:
    /// повторная остановка обязана подтвердить отсутствие процесса сканом.
    winws_unconfirmed: bool,
    /// Ограничение автоматического перезапуска winws после неожиданного выхода.
    winws_restarts: u8,
    last_winws_restart: Option<Instant>,
    events: broadcast::Sender<DaemonEvent>,
    internal_tx: mpsc::Sender<InternalEvent>,
    test_cancel: Option<watch::Sender<bool>>,
    /// Закрывается, когда тестовая задача вернулась из тестера. Сам по себе
    /// сигнал не доказывает смерть тестового winws2: отмена дополнительно
    /// подтверждает отсутствие процесса сканированием.
    test_done: Option<oneshot::Receiver<()>>,
    test_generation: u64,
    testing: bool,
    /// Идентификатор идущего или ещё не подтверждённо остановленного теста.
    active_test_run_id: Option<u64>,
    /// Фактически проверяемые стратегии активного теста; для полного теста
    /// здесь перечислены все стратегии манифеста.
    active_testing_strategy_ids: Option<Vec<String>>,
    /// Последний прогресс активного теста для статуса и заново открытого окна.
    active_test_progress: Option<TestProgress>,
    /// Исходное намерение до текущего теста (для античита и late-finish).
    test_resume: Option<ResumePlan>,
    /// Тестовая задача завершилась, но живой winws2 ещё найден сканом.
    test_winws_unconfirmed: bool,
    /// Нормально завершённый прогон, чья смерть winws2 ещё не подтверждена:
    /// восстановление после очистки зомби не должно слать `TestCancelled`.
    blocked_test_finished: bool,
    /// `TestCancelled` уже отправлен для активного прогона, хотя его
    /// идентичность ещё нужна статусу до подтверждения смерти winws2.
    test_cancelled_notice_sent: bool,
    /// Отложенный повтор стартового автоподбора после блокировки или
    /// системной отмены; `None` — повтор не запланирован.
    auto_pick_retry_not_before: Option<Instant>,
    /// Уведомление о невосстановленном обходе после позднего завершения теста.
    test_cancel_notice: Option<String>,
    /// Тест отменил античит: после подтверждённой остановки и закрытия
    /// античита обход надо восстановить по исходному плану, а не гасить.
    test_restore_after_cancel: bool,
    /// Стартовый автоподбор надо повторить после завершения текущего теста.
    auto_pick_retry_after_test: bool,
    /// Отмена из-за обновления правил или правки списков не должна сама
    /// запускать автоподбор: пользователь не просил новый полный тест.
    suppress_auto_pick_after_cancel: bool,
    /// Тест стартового автоподбора уже запускался в этой жизни службы.
    auto_pick_started: bool,
    /// Автоподбор ещё ждёт результатов; ручной тест тоже может их дать.
    auto_pick_pending: bool,
    /// Пользователь сам включил/выключил/поставил на паузу обход.
    user_interacted: bool,
    /// Сохранённое подавление стартового автоподбора после selective:
    /// переживает перезапуск daemon через `run_state.json`. Запись другой
    /// версии правил неактивна, но записывается обратно при каждой сессии.
    auto_pick_suppression: Option<StoredAutoPickSuppression>,
    /// Последняя запись `run_state.json` не удалась и должна повториться
    /// с актуальными `running`, стратегией и подавлением.
    pending_run_state_save: bool,
    /// Момент последней неудачной записи `run_state.json` для ограничения
    /// частоты повторов в tick.
    run_state_save_last_attempt: Option<Instant>,
    /// Очищенное или более новое состояние автоподбора, которое не удалось
    /// записать в `auto_pick_state.json`.
    pending_auto_pick_state_save: Option<crate::auto_pick_state::AutoPickState>,
    /// Момент последней неудачной записи `auto_pick_state.json`.
    auto_pick_state_save_last_attempt: Option<Instant>,
    /// Последнее сохранённое намерение «обход должен работать»: selective
    /// фиксируется до валидации и не должен гасить это намерение.
    session_running: bool,
    sniffing: bool,
    /// Защита от параллельного обновления правил.
    updating: Arc<AtomicBool>,
    /// Защита от параллельной проверки релизов.
    checking_update: Arc<AtomicBool>,
    /// Трансляция обновленного манифеста фоновым задачам (watchdog).
    manifest_tx: watch::Sender<Manifest>,
    /// Настройки watchdog: изменение применяется без перезапуска службы.
    watchdog_tx: watch::Sender<WatchdogConfig>,
    /// Последние результаты теста — для выбора резервной стратегии.
    results_tx: watch::Sender<Vec<TestOutcome>>,
    /// Планы добавления доменов, ожидающие подтверждения (по токенам).
    pending_domains: HashMap<String, (Instant, DomainChangePlan)>,
    /// Семафор для проб хостов (см. `MAX_CONCURRENT_PROBES`).
    probe_slots: Arc<Semaphore>,
    /// Резервные копии user-листов после применения (по `backup_id`).
    domain_backups: HashMap<String, TrackedBackup>,
    /// Действующая конфигурация паузы для игр (для `GetAnticheat`).
    anticheat_config: AnticheatConfig,
    /// Desired-флаги экспериментальных функций из
    /// `experimental_bypass.json`; применяются со следующего prepare/start.
    experimental_bypass: ExperimentalBypassConfig,
    /// Ротация применена в фактически живом `winws2`.
    live_general_rotation_applied: bool,
    /// Shadow-монитор применён в фактически живом `winws2`.
    live_googlevideo_shadow_applied: bool,
    /// Канал живых правил сканера античитов.
    anticheat_tx: watch::Sender<AnticheatConfig>,
    /// Сигнал сканеру сбросить свою память после ручного Start/Resume.
    anticheat_reset_tx: watch::Sender<u64>,
    /// Сигнал сканеру немедленно пересканировать процесс с новыми правилами.
    anticheat_rescan_tx: watch::Sender<u64>,
    /// Активная пауза из-за античита и её режим; сохраняется при рестартах.
    anticheat_pause: Option<AnticheatPauseMode>,
    /// Античит сейчас обнаружен сканером, даже если обход не работал и
    /// паузу применять не к чему. Тест стратегий в этом состоянии запрещён.
    anticheat_present: Option<(String, AnticheatPauseMode)>,
    /// Состояние, сохранённое перед прошлым остановом службы.
    saved_run: crate::run_state::RunState,
    /// Последняя запущенная стратегия: попадает в `run_state.json`.
    last_strategy: Option<String>,
    /// Желаемая конфигурация пользователя/восстановления. Сохраняется в
    /// `run_state.json` целиком, включая выбор микса.
    desired_config: Option<BypassConfig>,
    /// Конфигурация фактически живого `winws2`; отличается от желаемой при
    /// заблокированном переключении, паузе и неподтверждённой остановке.
    live_config: Option<BypassConfig>,
    /// Smart DNS Guard: диагностика подмены DNS + локальный DoH + откат.
    dns_guard: crate::dns_guard::DnsGuard,
    /// Встроенный Telegram MTProto WS-прокси.
    telegram_proxy: crate::telegram_proxy::TelegramProxy,
    /// Дедлайн отката успешной подготовки деинсталляции: если к этому
    /// моменту служба всё ещё жива, удаление не довели до конца и включённый
    /// Telegram-прокси надо вернуть. `None` — подготовки нет.
    uninstall_preparation_deadline: Option<Instant>,
}

impl AppCore {
    /// Провайдер движка (Stage 1 `CoreProvider`): сейчас всегда `Flowseal`.
    /// `winws` pinned, no arbitrary args, no shell, no UI-путь к `winws`.
    fn provider(&self) -> crate::core_provider::FlowsealProvider {
        crate::core_provider::FlowsealProvider::new(self.config.manifest.clone())
    }

    /// Создает ядро, загружая split tunneling с диска.
    fn new(
        config: DaemonConfig,
        state: SharedState,
        tester: Arc<StrategyTester>,
        channels: AppChannels,
        saved_backups: Vec<(user_lists::Backup, Vec<String>, u64)>,
        anticheat_config: AnticheatConfig,
        loaded_saved_state: LoadedSavedState,
    ) -> Result<Self> {
        let AppChannels {
            events,
            internal_tx,
            manifest_tx,
            watchdog_tx,
            anticheat_tx,
            anticheat_reset_tx,
            anticheat_rescan_tx,
            results_tx,
            targets_tx,
        } = channels;
        // Файлы состояния уже загружены и очищены в `spawn_blocking` до
        // создания ядра: здесь нет блокирующего ввода-вывода и гонки с
        // командами GUI или `persist_session`.
        let LoadedSavedState {
            saved_run,
            run_state_save_pending,
            auto_pick_state_save_pending,
        } = loaded_saved_state;
        let now_ms = crate::auto_pick_state::now_ms();
        let desired_config = BypassConfig::from_saved_run(&saved_run);
        let last_strategy = desired_config
            .as_ref()
            .map(|config| config.active_id().to_owned())
            .or_else(|| saved_run.strategy_id.clone());
        // Подавление другой версии сохраняем неактивным, чтобы первый же
        // `persist_session` не стёр его при временном откате манифеста.
        // Действует оно только для той же версии и со свежей меткой.
        let auto_pick_suppression = StoredAutoPickSuppression::from_saved_run(
            &saved_run,
            now_ms,
            &config.manifest.rules_version,
        );
        let suppression_active = auto_pick_suppression.as_ref().is_some_and(|suppression| {
            suppression.is_active(now_ms, &config.manifest.rules_version)
        });
        let session_running = saved_run.running;
        let domain_backups: HashMap<String, TrackedBackup> = saved_backups
            .into_iter()
            .map(|(backup, added, created_ms)| {
                (
                    backup.id.clone(),
                    TrackedBackup {
                        created_ms,
                        backup,
                        added,
                    },
                )
            })
            .collect();

        Ok(Self {
            config,
            state,
            tester,
            targets_tx,
            winws: None,
            winws_variant: None,
            winws_unconfirmed: false,
            winws_restarts: 0,
            last_winws_restart: None,
            events,
            internal_tx,
            test_cancel: None,
            test_done: None,
            test_generation: initial_test_generation(),
            testing: false,
            active_test_run_id: None,
            active_testing_strategy_ids: None,
            active_test_progress: None,
            test_resume: None,
            test_winws_unconfirmed: false,
            blocked_test_finished: false,
            test_cancelled_notice_sent: false,
            auto_pick_retry_not_before: None,
            test_cancel_notice: None,
            test_restore_after_cancel: false,
            auto_pick_retry_after_test: false,
            suppress_auto_pick_after_cancel: false,
            auto_pick_started: suppression_active,
            auto_pick_pending: !suppression_active,
            user_interacted: suppression_active,
            sniffing: false,
            updating: Arc::new(AtomicBool::new(false)),
            checking_update: Arc::new(AtomicBool::new(false)),
            manifest_tx,
            watchdog_tx,
            results_tx,
            pending_domains: HashMap::new(),
            probe_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES)),
            domain_backups,
            anticheat_config,
            experimental_bypass: ExperimentalBypassConfig::default(),
            live_general_rotation_applied: false,
            live_googlevideo_shadow_applied: false,
            anticheat_tx,
            anticheat_reset_tx,
            anticheat_rescan_tx,
            anticheat_pause: None,
            anticheat_present: None,
            saved_run,
            last_strategy,
            desired_config,
            live_config: None,
            auto_pick_suppression,
            pending_run_state_save: run_state_save_pending,
            run_state_save_last_attempt: None,
            pending_auto_pick_state_save: auto_pick_state_save_pending,
            auto_pick_state_save_last_attempt: None,
            session_running,
            dns_guard: crate::dns_guard::DnsGuard::new()?,
            telegram_proxy: crate::telegram_proxy::TelegramProxy::new(),
            uninstall_preparation_deadline: None,
        })
    }

    /// Главный цикл: команды gui + внутренние события + shutdown.
    async fn run(
        mut self,
        mut cmd_rx: mpsc::Receiver<PipeServerEvent>,
        mut internal_rx: mpsc::Receiver<InternalEvent>,
        shutdown: Option<oneshot::Receiver<()>>,
    ) -> Result<()> {
        let shutdown_fut = async move {
            match shutdown {
                Some(rx) => {
                    let _ = rx.await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(shutdown_fut);

        // Desired-флаги экспериментальных функций загружаются fail-closed до
        // восстановления обхода: отсутствующий/повреждённый конфиг — оба
        // `false`, daemon из-за него не падает.
        self.experimental_bypass =
            tokio::task::spawn_blocking(crate::experimental_bypass::load)
                .await
                .unwrap_or_default();

        // Smart DNS Guard: если сохранённый обход не будет восстановлен, а
        // адаптер остался на нашем DoH после падения — вернуть DNS из бэкапа.
        // Если обход восстанавливается, guard применится в start_strategy и
        // исходный бэкап не перезапишется текущим 127.0.0.1.
        if !self.saved_run.running {
            let _ = self.restore_dns_guard().await;
        }

        // Telegram-прокси независим от обхода: включённый в настройках
        // поднимается вместе со службой, ошибка bind не роняет daemon.
        self.telegram_proxy.initialize().await;
        self.send_telegram_proxy_state();

        // Поднимаем обход, если он работал до остановки службы (переустановка
        // exe, обновление, падение daemon): домены уже в списках, сайты ждут.
        self.restore_saved_session().await;

        // Стартовый подбор ждёт ASN не дольше 12 секунд: сеть может быть
        // недоступна, но задерживать pipe-сервер из-за этого нельзя.
        let auto_state = self.state.clone();
        let auto_tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let mut changes = auto_state.subscribe();
            let deadline = Instant::now() + Duration::from_secs(12);
            loop {
                if auto_state.snapshot().await.provider.is_some() {
                    break;
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero()
                    || tokio::time::timeout(remaining, changes.changed())
                        .await
                        .is_err()
                {
                    break;
                }
            }
            let _ = auto_tx.send(InternalEvent::AutoPickStart).await;
        });

        // winws может упасть в любой момент: проверяем процесс, а не только
        // сетевой watchdog, иначе статус останется Running при мёртвом обходе.
        let mut winws_tick = tokio::time::interval(Duration::from_secs(2));
        winws_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = &mut shutdown_fut => {
                    tracing::info!("shutdown signal received");
                    break;
                }
                _ = winws_tick.tick() => {
                    self.recover_unconfirmed_test().await;
                    self.check_winws_alive().await;
                    self.retry_pending_state_saves(false).await;
                    if self
                        .auto_pick_retry_not_before
                        .is_some_and(|at| at <= Instant::now())
                    {
                        let _ = self.maybe_start_auto_pick().await;
                    }
                    if self.dns_guard.maintain_proxy_health().await {
                        self.send_dns_guard_state();
                    }
                    if uninstall_preparation_expired(
                        self.uninstall_preparation_deadline,
                        Instant::now(),
                    ) {
                        // GUI исчез или UAC отменили, а служба жива: удаление
                        // не состоялось. Возвращаем только Telegram-прокси;
                        // обход и DNS Guard без действия пользователя не
                        // перезапускаем.
                        self.uninstall_preparation_deadline = None;
                        tracing::warn!(
                            "uninstall preparation was not completed; resuming Telegram proxy if enabled"
                        );
                        self.telegram_proxy.restart_if_enabled().await;
                        self.send_telegram_proxy_state();
                    }
                    if self.telegram_proxy.maintain_health().await {
                        self.send_telegram_proxy_state();
                    }
                }
                event = cmd_rx.recv() => {
                    match event {
                        Some(PipeServerEvent::Command { cmd, respond }) => {
                            self.handle_command(cmd, respond).await;
                        }
                        None => break,
                    }
                }
                event = internal_rx.recv() => {
                    match event {
                        Some(event) => self.handle_internal(event).await,
                        None => break,
                    }
                }
            }
        }

        if !self.cancel_test_inner(false).await {
            tracing::warn!("strategy test did not stop before daemon shutdown");
        }
        if let Err(e) = self.telegram_proxy.stop_runtime().await {
            tracing::warn!(error = %e, "telegram proxy did not stop before daemon shutdown");
        }
        self.stop_winws().await;
        let _ = self.restore_dns_guard().await;
        // Последняя попытка завершить очистку будущих меток до остановки:
        // иначе они могли бы «дозреть» к следующему запуску.
        self.retry_pending_state_saves(true).await;
        tracing::info!("daemon dispatcher stopped");
        Ok(())
    }

    /// Рассылает GUI фактическое состояние Telegram-прокси без секрета и ссылки.
    fn send_telegram_proxy_state(&self) {
        let state = self.telegram_proxy.state_snapshot();
        let _ = self.events.send(DaemonEvent::TelegramProxyStateChanged {
            enabled: state.enabled,
            running: state.running,
            port: state.port,
            error: state.error,
        });
    }

    /// Любая ручная команда управления отменяет стартовый автоподбор: он не
    /// должен перезапустить обход на «своей» стратегии поверх выбора человека.
    fn note_user_interaction(&mut self) {
        self.user_interacted = true;
        self.auto_pick_pending = false;
        self.auto_pick_started = true;
        self.auto_pick_retry_after_test = false;
        self.auto_pick_retry_not_before = None;
        self.winws_restarts = 0;
        self.last_winws_restart = None;
    }

    fn config_in_manifest(&self, config: &BypassConfig) -> bool {
        config.ids().iter().all(|id| self.strategy_in_manifest(id))
    }

    fn known_config_for_id(&self, id: &str) -> Option<BypassConfig> {
        [
            self.live_config.clone(),
            self.desired_config.clone(),
            self.test_resume.as_ref().and_then(|plan| plan.config()),
        ]
        .into_iter()
        .flatten()
        .find(|config| config.active_id() == id)
    }

    fn config_from_snapshot(&self, snapshot: &crate::state::DaemonState) -> Option<BypassConfig> {
        if let Some(config) = BypassConfig::from_state(
            snapshot.active_strategy.as_deref(),
            snapshot.strategy_mode,
            snapshot.mix_selection.as_ref(),
        ) {
            return Some(config);
        }
        let known = snapshot
            .active_strategy
            .as_deref()
            .and_then(|id| self.known_config_for_id(id));
        match known {
            Some(config)
                if snapshot.strategy_mode != StrategyMode::AdaptiveMix
                    || matches!(config, BypassConfig::AdaptiveMix { .. }) =>
            {
                Some(config)
            }
            _ => None,
        }
    }

    fn set_desired_config(&mut self, config: Option<BypassConfig>) {
        self.last_strategy = config.as_ref().map(|config| config.active_id().to_owned());
        self.desired_config = config;
    }

    fn clear_desired_config(&mut self) {
        self.desired_config = None;
        self.last_strategy = None;
    }

    fn has_mix_config(&self) -> bool {
        [
            self.live_config.clone(),
            self.desired_config.clone(),
            self.test_resume.as_ref().and_then(|plan| plan.config()),
        ]
        .into_iter()
        .flatten()
        .any(|config| matches!(config, BypassConfig::AdaptiveMix { .. }))
    }

    async fn start_prepared_with_rollback(
        &mut self,
        prepared: PreparedBypass,
        variant: Option<AnticheatPauseMode>,
        rollback: Option<PreparedBypass>,
    ) -> Result<()> {
        let new_config = prepared.config.clone();
        match self.start_prepared_bypass(prepared, variant).await {
            Ok(()) => Ok(()),
            Err(e) => {
                if is_winws_live_blocker(&e) || is_winws_still_running(&e) || self.winws.is_some() {
                    return Err(e);
                }
                let Some(rollback) = rollback else {
                    return Err(e);
                };
                if rollback.config == new_config {
                    return Err(e);
                }
                if Self::ensure_no_winws_running().await.is_err() {
                    // Чужой winws2 появился после остановки прежнего:
                    // откатываться поверх него нельзя, новое намерение уже
                    // сохранено как Stopped с полным выбором микса.
                    self.set_desired_config(Some(new_config));
                    self.persist_session(true).await;
                    return Err(e);
                }
                match self.start_prepared_bypass(rollback, variant).await {
                    Ok(()) => Err(e),
                    Err(rollback_error) => {
                        tracing::warn!(
                            error = %rollback_error,
                            "failed to roll back to previous bypass configuration"
                        );
                        if self.winws.is_none() {
                            self.mark_stopped_preserving_config(&new_config).await;
                            if is_winws_live_blocker(&rollback_error) {
                                self.set_desired_config(Some(new_config));
                                self.persist_session(true).await;
                                return Err(rollback_error);
                            }
                        }
                        Err(e)
                    }
                }
            }
        }
    }

    async fn prepare_rollback(
        &self,
        snapshot: &crate::state::DaemonState,
        new_config: &BypassConfig,
    ) -> Option<PreparedBypass> {
        let rollback_config = if self.winws.is_some() {
            self.live_config
                .clone()
                .or_else(|| self.config_from_snapshot(snapshot))
        } else if snapshot.status == StrategyStatus::Testing {
            self.test_resume
                .as_ref()
                .filter(|plan| plan.status == StrategyStatus::Running)
                .and_then(|plan| plan.config())
        } else {
            None
        };
        let rollback_config = rollback_config.filter(|config| config != new_config)?;
        match self.prepare_bypass(rollback_config).await {
            Ok(prepared) => Some(prepared),
            Err(e) => {
                tracing::warn!(error = %e, "previous bypass configuration cannot be prepared for rollback");
                None
            }
        }
    }

    async fn handle_manual_start(&mut self, config: BypassConfig) -> PipeResponse {
        let prepared = match self.prepare_bypass(config.clone()).await {
            Ok(prepared) => prepared,
            Err(e) => return err(e),
        };
        let snapshot = self.state.snapshot().await;
        let rollback = self.prepare_rollback(&snapshot, &config).await;
        self.note_user_interaction();
        self.test_restore_after_cancel = false;
        if !self.cancel_test().await {
            return PipeResponse::Err {
                message: "Тест ещё останавливается; запуск поверх тестового winws2 запрещён. Повторите через несколько секунд."
                    .into(),
            };
        }
        self.pending_domains.clear();
        self.reset_anticheat_pause();
        match self
            .start_prepared_with_rollback(prepared, None, rollback)
            .await
        {
            Ok(()) => ack(),
            Err(e) => {
                if is_winws_live_blocker(&e) {
                    self.set_desired_config(Some(config));
                    self.persist_session(true).await;
                } else if self.winws.is_some() {
                    self.persist_session(true).await;
                } else {
                    self.persist_session(false).await;
                }
                err(e)
            }
        }
    }

    async fn handle_manual_resume(&mut self) -> PipeResponse {
        let snapshot = self.state.snapshot().await;
        let config = if snapshot.status == StrategyStatus::Testing
            || self.testing
            || self.test_winws_unconfirmed
        {
            self.test_resume
                .as_ref()
                .and_then(|plan| plan.config())
                .or_else(|| self.config_from_snapshot(&snapshot))
        } else {
            self.config_from_snapshot(&snapshot)
                .or_else(|| self.live_config.clone())
                .or_else(|| match self.desired_config.clone() {
                    Some(config)
                        if snapshot.strategy_mode != StrategyMode::AdaptiveMix
                            || matches!(config, BypassConfig::AdaptiveMix { .. }) =>
                    {
                        Some(config)
                    }
                    _ => None,
                })
        };
        let Some(config) = config else {
            return PipeResponse::Err {
                message: "Нет активной стратегии для возобновления. Сначала запустите обход."
                    .into(),
            };
        };
        let prepared = match self.prepare_bypass(config.clone()).await {
            Ok(prepared) => prepared,
            Err(e) => return err(e),
        };
        let rollback = self.prepare_rollback(&snapshot, &config).await;
        self.note_user_interaction();
        self.test_restore_after_cancel = false;
        if !self.cancel_test().await {
            return PipeResponse::Err {
                message: "Тест ещё останавливается; возобновление поверх тестового winws2 запрещено. Повторите через несколько секунд."
                    .into(),
            };
        }
        self.reset_anticheat_pause();
        match self
            .start_prepared_with_rollback(prepared, None, rollback)
            .await
        {
            Ok(()) => ack(),
            Err(e) => {
                if is_winws_live_blocker(&e) {
                    self.set_desired_config(Some(config));
                    self.persist_session(true).await;
                } else if self.winws.is_some() {
                    self.persist_session(true).await;
                } else {
                    self.persist_session(false).await;
                }
                err(e)
            }
        }
    }

    /// Сохраняет намерение «обход работает/остановлен» для следующего старта.
    ///
    /// Неактивное подавление другой версии правил записывается обратно, а
    /// успешная запись заодно завершает незавершённую очистку будущей метки.
    ///
    /// Запись блокирующая, поэтому уходит в `spawn_blocking`, но результат
    /// обязательно дожидаемся здесь: все вызывающие места и так async и
    /// держат `&mut self` главного цикла, так что порядок снимков, повторов
    /// `pending_run_state_save` и финальной попытки при остановке остаётся
    /// строгим, а Tokio worker на время записи не блокируется.
    async fn persist_session(&mut self, running: bool) {
        self.session_running = running;
        let state = session_run_state(
            running,
            self.desired_config.as_ref(),
            self.auto_pick_suppression.as_ref(),
        );
        match save_run_state_blocking(state, crate::run_state::save).await {
            Ok(Ok(())) => {
                self.pending_run_state_save = false;
                self.run_state_save_last_attempt = None;
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "run state save failed");
                self.pending_run_state_save = true;
                self.run_state_save_last_attempt = Some(Instant::now());
            }
            Err(e) => {
                tracing::warn!(error = %e, "run state save task failed");
                self.pending_run_state_save = true;
                self.run_state_save_last_attempt = Some(Instant::now());
            }
        }
    }

    /// Повторяет неудавшиеся записи состояния с актуальными данными ядра.
    ///
    /// Вызывается только из главного цикла, поэтому не гоняется с
    /// `persist_session` и командами GUI. Снимок `run_state.json` собирается
    /// в момент повтора и не затирает более новые `running`, стратегию или
    /// подавление другой версии правил.
    async fn retry_pending_state_saves(&mut self, force: bool) {
        let now = Instant::now();
        if self.pending_run_state_save
            && state_save_retry_due(self.run_state_save_last_attempt, now, force)
        {
            let state = session_run_state(
                self.session_running,
                self.desired_config.as_ref(),
                self.auto_pick_suppression.as_ref(),
            );
            match save_run_state_blocking(state, crate::run_state::save).await {
                Ok(Ok(())) => {
                    self.pending_run_state_save = false;
                    self.run_state_save_last_attempt = None;
                }
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "run state save retry failed");
                    self.run_state_save_last_attempt = Some(Instant::now());
                }
                Err(e) => {
                    tracing::warn!(error = %e, "run state save retry task failed");
                    self.run_state_save_last_attempt = Some(Instant::now());
                }
            }
        }

        if self.pending_auto_pick_state_save.is_some()
            && state_save_retry_due(self.auto_pick_state_save_last_attempt, now, force)
            && let Some(state) = self.pending_auto_pick_state_save.clone()
        {
            // Копия нужна задаче `spawn_blocking`; оригинал остаётся в ядре,
            // пока запись не подтвердится.
            match tokio::task::spawn_blocking(move || crate::auto_pick_state::save(&state)).await {
                Ok(Ok(())) => {
                    self.pending_auto_pick_state_save = None;
                    self.auto_pick_state_save_last_attempt = None;
                }
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "auto-pick state save retry failed");
                    self.auto_pick_state_save_last_attempt = Some(Instant::now());
                }
                Err(e) => {
                    tracing::warn!(error = %e, "auto-pick state save retry task failed");
                    self.auto_pick_state_save_last_attempt = Some(Instant::now());
                }
            }
        }
    }

    /// Поднимает сохранённую стратегию после старта службы.
    async fn restore_saved_session(&mut self) {
        // `saved_run` — только намерение прошлого запуска: второй раз не читаем.
        let intent = std::mem::take(&mut self.saved_run);
        if !intent.running {
            return;
        }
        let Some(config) = BypassConfig::from_saved_run(&intent) else {
            // Намерение работать без полной конфигурации восстановить нельзя:
            // микс без выбора не превращается молча в одиночный general, а
            // DNS Guard от прошлого запуска не должен держать адаптер на
            // мёртвом 127.0.0.1.
            self.clear_desired_config();
            self.live_config = None;
            let _ = self.restore_dns_guard().await;
            self.persist_session(false).await;
            return;
        };
        if !self.config_in_manifest(&config) {
            // Правила обновились и одной из стратегий больше нет — не
            // зацикливаемся и не откатываемся к одиночному general.
            tracing::warn!(
                strategy = config.active_id(),
                mode = ?config.mode(),
                "saved bypass configuration is gone, not restoring"
            );
            self.clear_desired_config();
            self.live_config = None;
            let _ = self.restore_dns_guard().await;
            self.persist_session(false).await;
            return;
        }
        self.set_desired_config(Some(config.clone()));
        match self.start_config(config.clone()).await {
            Ok(()) => tracing::info!(
                strategy = config.active_id(),
                mode = ?config.mode(),
                "bypass restored after restart"
            ),
            Err(e) if is_winws_live_blocker(&e) => {
                // Живой winws2 заблокировал восстановление: намерение
                // «обход должен работать» и полный выбор микса не гасим.
                tracing::warn!(error = %e, strategy = config.active_id(), "bypass restore blocked by live winws2");
                self.set_desired_config(Some(config));
                self.persist_session(true).await;
            }
            Err(e) => {
                tracing::warn!(error = %e, strategy = config.active_id(), "bypass restore failed");
                if self.winws.is_some() {
                    self.persist_session(true).await;
                } else {
                    self.mark_stopped_preserving_config(&config).await;
                    self.persist_session(false).await;
                }
            }
        }
    }

    /// Обрабатывает команду gui.
    async fn handle_command(&mut self, cmd: GuiCommand, respond: mpsc::Sender<PipeResponse>) {
        // Опросы статуса/списков не логируем: иначе журнал забивается. Зато
        // каждая управляющая команда видна — по ней ищется причина рестартов.
        if let Some(name) = command_name(&cmd) {
            tracing::info!(command = name, "gui command");
        }
        let resp = match cmd {
            GuiCommand::GetStatus => PipeResponse::Ok {
                data: ResponseData::Status(Box::new(self.status_snapshot().await)),
            },
            GuiCommand::GetManifest => PipeResponse::Ok {
                data: ResponseData::Manifest(Box::new(self.config.manifest.clone())),
            },
            GuiCommand::Subscribe { .. } => PipeResponse::Err {
                message: "subscribe is handled by the pipe server".into(),
            },
            GuiCommand::Start { strategy_id } => {
                self.handle_manual_start(BypassConfig::single(strategy_id))
                    .await
            }
            GuiCommand::StartMix { selection } => {
                self.handle_manual_start(BypassConfig::adaptive_mix(selection))
                    .await
            }
            GuiCommand::Stop => {
                self.note_user_interaction();
                self.test_restore_after_cancel = false;
                if !self.cancel_test().await {
                    PipeResponse::Err {
                        message: "Тест ещё останавливается; статус не изменён, пока смерть тестового winws2 не подтверждена. Повторите остановку через несколько секунд."
                            .into(),
                    }
                } else if !self.stop_winws().await {
                    PipeResponse::Err {
                        message: "winws2 не остановился; статус не изменён. Повторите остановку через несколько секунд."
                            .into(),
                    }
                } else if let Err(e) = Self::ensure_no_winws_running().await {
                    PipeResponse::Err {
                        message: format!(
                            "{e} Статус не изменён, пока запущенный winws2 не остановлен."
                        ),
                    }
                } else {
                    self.pending_domains.clear();
                    self.reset_anticheat_pause();
                    let dns_restored = self.restore_dns_guard().await;
                    self.state
                        .update(|s| {
                            s.status = StrategyStatus::Stopped;
                            s.clear_config();
                            s.pause_reason = None;
                            s.pause_mode = None;
                        })
                        .await;
                    self.broadcast_status(StrategyStatus::Stopped);
                    self.clear_desired_config();
                    self.live_config = None;
                    self.persist_session(false).await;
                    if dns_restored {
                        ack()
                    } else {
                        PipeResponse::Err {
                            message: "Обход остановлен, но DNS Guard не выключился и остался включён. Повторите остановку через несколько секунд."
                                .into(),
                        }
                    }
                }
            }
            GuiCommand::Pause => {
                // Пауза допустима только со стратегией из текущего манифеста.
                // Проверяем до отметки взаимодействия, отмены теста и остановки
                // winws2: диспетчер сериален, поэтому гонки между проверкой и
                // остановкой нет, а отклонённая пауза не должна ничего
                // выключать или сбрасывать стартовый автоподбор.
                let snapshot = self.state.snapshot().await;
                let candidate_config = if snapshot.status == StrategyStatus::Testing
                    || self.testing
                    || self.test_winws_unconfirmed
                {
                    self.test_resume
                        .as_ref()
                        .and_then(|plan| plan.config())
                        .or_else(|| self.config_from_snapshot(&snapshot))
                } else {
                    self.config_from_snapshot(&snapshot)
                        .or_else(|| self.live_config.clone())
                };
                if candidate_config
                    .as_ref()
                    .is_none_or(|config| !self.config_in_manifest(config))
                {
                    PipeResponse::Err {
                        message: "Нельзя поставить обход на паузу: нет активной стратегии из текущего манифеста. Сначала запустите обход."
                            .into(),
                    }
                } else {
                    // Проверка пройдена: даже если остановить тест или winws2
                    // не удастся, это явное ручное вмешательство.
                    self.note_user_interaction();
                    self.test_restore_after_cancel = false;
                    if !self.cancel_test().await {
                        PipeResponse::Err {
                            message: "Тест ещё останавливается; пауза не включена, пока смерть тестового winws2 не подтверждена. Повторите через несколько секунд."
                                .into(),
                        }
                    } else if !self.stop_winws().await {
                        PipeResponse::Err {
                            message: "winws2 не остановился; пауза не включена и статус не изменён. Повторите через несколько секунд."
                                .into(),
                        }
                    } else if let Err(e) = Self::ensure_no_winws_running().await {
                        PipeResponse::Err {
                            message: format!(
                                "{e} Пауза не включена, пока запущенный winws2 не остановлен."
                            ),
                        }
                    } else {
                        self.pending_domains.clear();
                        self.reset_anticheat_pause();
                        // Конфигурация зафиксирована до отмены теста и
                        // остановки winws2; Paused без полного выбора микса
                        // или стратегии из манифеста не ставим.
                        match candidate_config.filter(|config| self.config_in_manifest(config)) {
                            Some(config) => {
                                let dns_restored = self.restore_dns_guard().await;
                                self.set_desired_config(Some(config.clone()));
                                self.live_config = None;
                                self.state
                                    .update(|s| {
                                        s.status = StrategyStatus::Paused;
                                        s.set_config(
                                            Some(config.active_id().to_owned()),
                                            config.mode(),
                                            config.selection().cloned(),
                                        );
                                        s.pause_reason = Some(PauseReason::Manual);
                                        s.pause_mode = None;
                                    })
                                    .await;
                                self.broadcast_status(StrategyStatus::Paused);
                                self.persist_session(false).await;
                                if dns_restored {
                                    ack()
                                } else {
                                    PipeResponse::Err {
                                        message: "Обход поставлен на паузу, но DNS Guard не выключился и остался включён. Повторите паузу через несколько секунд."
                                            .into(),
                                    }
                                }
                            }
                            None => {
                                let dns_restored = self.restore_dns_guard().await;
                                self.mark_stopped_without_pause().await;
                                PipeResponse::Err {
                                    message: if dns_restored {
                                        "Нельзя поставить обход на паузу: нет активной стратегии из текущего манифеста. Сначала запустите обход."
                                            .into()
                                    } else {
                                        "Нельзя поставить обход на паузу: нет активной стратегии из текущего манифеста, а DNS Guard не выключился и остался включён. Повторите остановку через несколько секунд."
                                            .into()
                                    },
                                }
                            }
                        }
                    }
                }
            }
            GuiCommand::Resume => self.handle_manual_resume().await,
            GuiCommand::CancelTest { test_run_id } => {
                if !test_run_matches(
                    self.active_test_run_id,
                    self.testing,
                    self.test_winws_unconfirmed,
                    test_run_id,
                ) {
                    // Чужой или уже завершённый прогон: ничего не трогаем,
                    // включая флаги автоподбора и текущую операцию.
                    PipeResponse::Ok {
                        data: ResponseData::TestCancelResult {
                            test_run_id,
                            cancelled: false,
                        },
                    }
                } else {
                    // GUI отменяет несовпавший/поздний прогон по явному
                    // намерению человека: стартовый автоподбор не должен тут
                    // же запускать полный тест поверх этой отмены.
                    self.note_user_interaction();
                    self.test_restore_after_cancel = true;
                    self.suppress_auto_pick_after_cancel = true;
                    if self.cancel_test().await {
                        PipeResponse::Ok {
                            data: ResponseData::TestCancelResult {
                                test_run_id,
                                cancelled: true,
                            },
                        }
                    } else {
                        PipeResponse::Err {
                            message: "Тест ещё останавливается; отмена не подтверждена, пока смерть тестового winws2 не подтверждена. Повторите через несколько секунд."
                                .into(),
                        }
                    }
                }
            }
            GuiCommand::TestStrategies {
                strategy_ids,
                detailed_response,
                full_check,
                quick_check,
            } => {
                self.start_test(
                    false,
                    strategy_ids,
                    detailed_response.unwrap_or(false),
                    full_check.unwrap_or(false),
                    quick_check.unwrap_or(false),
                )
                .await
            }
            GuiCommand::SniffDomains => {
                self.pending_domains.clear();
                self.start_sniff().await
            }
            GuiCommand::PreviewDomainChange { domains } => {
                let planned = tokio::task::spawn_blocking(move || user_lists::plan(domains)).await;
                match planned {
                    Ok(Ok(mut plan)) => {
                        self.warn_if_strategy_ignores_user_list(&mut plan).await;
                        self.remember_plan(plan.clone());
                        PipeResponse::Ok {
                            data: ResponseData::DomainPlan(Box::new(plan)),
                        }
                    }
                    Ok(Err(e)) => err(e),
                    Err(e) => err(DaemonError::Sync(format!("domain plan task: {e}"))),
                }
            }
            GuiCommand::ApplyDomainChange { token } => self.apply_domain_change(token).await,
            GuiCommand::RollbackDomainChange { backup_id } => {
                self.rollback_domain_change(backup_id).await
            }
            GuiCommand::GetDomainBackups => {
                let mut backups: Vec<&TrackedBackup> = self.domain_backups.values().collect();
                backups.sort_by_key(|tracked| tracked.created_ms);
                backups.reverse(); // сначала самый свежий
                PipeResponse::Ok {
                    data: ResponseData::DomainBackups {
                        backups: backups
                            .into_iter()
                            .map(|tracked| AppliedDomainChange {
                                backup_id: tracked.backup.id.clone(),
                                added: tracked.added.clone(),
                                restarted: false,
                            })
                            .collect(),
                    },
                }
            }
            GuiCommand::GetUserDomains => {
                let domains = tokio::task::spawn_blocking(user_lists::user_domains).await;
                match domains {
                    Ok(Ok(domains)) => PipeResponse::Ok {
                        data: ResponseData::UserDomains { domains },
                    },
                    Ok(Err(e)) => err(e),
                    Err(e) => err(DaemonError::Sync(format!("user domains task: {e}"))),
                }
            }
            GuiCommand::GetUserList { list } => {
                let content =
                    tokio::task::spawn_blocking(move || user_lists::read_list(list)).await;
                match content {
                    Ok(Ok(content)) => PipeResponse::Ok {
                        data: ResponseData::UserListContent { list, content },
                    },
                    Ok(Err(e)) => err(e),
                    Err(e) => err(DaemonError::Sync(format!("user list read task: {e}"))),
                }
            }
            GuiCommand::SetUserList { list, content } => {
                self.pending_domains.clear();
                let changed =
                    tokio::task::spawn_blocking(move || user_lists::set_list(list, &content)).await;
                self.finish_user_change(changed).await
            }
            GuiCommand::ClearUserList { list } => {
                self.pending_domains.clear();
                let changed =
                    tokio::task::spawn_blocking(move || user_lists::clear_list(list)).await;
                self.finish_user_change(changed).await
            }
            GuiCommand::RemoveUserDomains { domains } => {
                self.pending_domains.clear();
                let changed =
                    tokio::task::spawn_blocking(move || user_lists::remove_user_domains(&domains))
                        .await;
                self.finish_user_change(changed).await
            }
            GuiCommand::GetFailedDomains => {
                let domains = tokio::task::spawn_blocking(failed_domains::load).await;
                match domains {
                    Ok(domains) => PipeResponse::Ok {
                        data: ResponseData::FailedDomains { domains },
                    },
                    Err(e) => err(DaemonError::Sync(format!("failed domains task: {e}"))),
                }
            }
            GuiCommand::RecordFailedDomain { host, reason } => {
                let domains =
                    tokio::task::spawn_blocking(move || failed_domains::record(&host, &reason))
                        .await;
                match domains {
                    Ok(Ok(domains)) => PipeResponse::Ok {
                        data: ResponseData::FailedDomains { domains },
                    },
                    Ok(Err(e)) => err(e),
                    Err(e) => err(DaemonError::Sync(format!("failed domain record task: {e}"))),
                }
            }
            GuiCommand::RemoveFailedDomain { host } => {
                let domains =
                    tokio::task::spawn_blocking(move || failed_domains::remove(&host)).await;
                match domains {
                    Ok(Ok(domains)) => PipeResponse::Ok {
                        data: ResponseData::FailedDomains { domains },
                    },
                    Ok(Err(e)) => err(e),
                    Err(e) => err(DaemonError::Sync(format!("failed domain remove task: {e}"))),
                }
            }
            GuiCommand::ClearFailedDomains => {
                let domains = tokio::task::spawn_blocking(failed_domains::clear).await;
                match domains {
                    Ok(Ok(domains)) => PipeResponse::Ok {
                        data: ResponseData::FailedDomains { domains },
                    },
                    Ok(Err(e)) => err(e),
                    Err(e) => err(DaemonError::Sync(format!("failed domain clear task: {e}"))),
                }
            }
            GuiCommand::SetServiceEnabled { domains, enabled } => {
                self.pending_domains.clear();
                let toggled = tokio::task::spawn_blocking(move || {
                    user_lists::set_service_enabled(&domains, enabled)
                })
                .await;
                match toggled {
                    // Ничего не изменилось — не дёргаем winws зря.
                    Ok(Ok(result))
                        if result.added == 0 && result.excluded == 0 && result.unexcluded == 0 =>
                    {
                        PipeResponse::Ok {
                            data: ResponseData::ServiceEnabled {
                                enabled,
                                added: 0,
                                excluded: 0,
                                restarted: false,
                            },
                        }
                    }
                    Ok(Ok(result)) => match self.restart_for_user_lists().await {
                        Ok(restarted) => PipeResponse::Ok {
                            data: ResponseData::ServiceEnabled {
                                enabled,
                                added: result.added,
                                excluded: result.excluded,
                                restarted,
                            },
                        },
                        Err(e) => err(format!(
                            "{e}. Списки сохранены; проверьте статус обхода и при необходимости включите его вручную."
                        )),
                    },
                    Ok(Err(e)) => err(e),
                    Err(e) => err(DaemonError::Sync(format!("service toggle task: {e}"))),
                }
            }
            GuiCommand::ListZapretLists => {
                let lists = tokio::task::spawn_blocking(user_lists::zapret_lists).await;
                match lists {
                    Ok(Ok(lists)) => PipeResponse::Ok {
                        data: ResponseData::ZapretLists { lists },
                    },
                    Ok(Err(e)) => err(e),
                    Err(e) => err(DaemonError::Sync(format!("zapret lists task: {e}"))),
                }
            }
            GuiCommand::ProbeHost { host } => {
                self.start_probe(host, respond).await;
                return;
            }
            GuiCommand::ListReleases => {
                if self.checking_update.swap(true, Ordering::AcqRel) {
                    err("проверка обновлений уже идёт")
                } else {
                    let flag = Arc::clone(&self.checking_update);
                    tokio::spawn(async move {
                        let _guard = UpdateGuard(flag);
                        let response = match update_client() {
                            Ok(client) => match updater::list_releases(&client).await {
                                Ok(releases) => PipeResponse::Ok {
                                    data: ResponseData::ReleaseList {
                                        current_version: env!("CARGO_PKG_VERSION").to_string(),
                                        releases,
                                    },
                                },
                                Err(e) => err(e),
                            },
                            Err(e) => err(e),
                        };
                        let _ = respond.send(response).await;
                    });
                    return;
                }
            }
            GuiCommand::CheckUpdate => {
                if self.checking_update.swap(true, Ordering::AcqRel) {
                    err("проверка обновлений уже идёт")
                } else {
                    let flag = Arc::clone(&self.checking_update);
                    tokio::spawn(async move {
                        let _guard = UpdateGuard(flag);
                        let response = match update_client() {
                            Ok(client) => match updater::check_release(&client).await {
                                Ok(release) => PipeResponse::Ok {
                                    data: ResponseData::UpdateInfo {
                                        current_version: env!("CARGO_PKG_VERSION").to_string(),
                                        release,
                                    },
                                },
                                Err(e) => err(e),
                            },
                            Err(e) => err(e),
                        };
                        let _ = respond.send(response).await;
                    });
                    return;
                }
            }
            GuiCommand::CheckRulesUpdate => {
                if self.checking_update.swap(true, Ordering::AcqRel) {
                    err("проверка обновлений уже идёт")
                } else {
                    let flag = Arc::clone(&self.checking_update);
                    let current_rules_version = self.manifest_tx.borrow().rules_version.clone();
                    tokio::spawn(async move {
                        let _guard = UpdateGuard(flag);
                        let response = match update_client() {
                            Ok(client) => {
                                match updater::check_rules_bundle(&client, &current_rules_version)
                                    .await
                                {
                                    Ok(update) => PipeResponse::Ok {
                                        data: ResponseData::RulesUpdateInfo {
                                            current_rules_version,
                                            update,
                                        },
                                    },
                                    Err(e) => err(e),
                                }
                            }
                            Err(e) => err(e),
                        };
                        let _ = respond.send(response).await;
                    });
                    return;
                }
            }
            GuiCommand::StageUpdate { version } => {
                if self.updating.swap(true, Ordering::AcqRel) {
                    err("обновление уже выполняется")
                } else {
                    let flag = Arc::clone(&self.updating);
                    tokio::spawn(async move {
                        let _guard = UpdateGuard(flag);
                        let response = match update_client() {
                            Ok(client) => {
                                match updater::stage_release(&client, version.as_deref()).await {
                                    Ok(staged) => PipeResponse::Ok {
                                        data: ResponseData::UpdateStaged {
                                            version: staged.release.version,
                                            path: staged.path.to_string_lossy().into_owned(),
                                            downgrade: staged.downgrade,
                                        },
                                    },
                                    Err(e) => err(e),
                                }
                            }
                            Err(e) => err(e),
                        };
                        let _ = respond.send(response).await;
                    });
                    return;
                }
            }
            GuiCommand::UpdateRules => {
                if self.updating.swap(true, Ordering::AcqRel) {
                    err("update already in progress")
                } else {
                    self.start_update(respond).await;
                    return;
                }
            }
            GuiCommand::PrepareUninstall => {
                self.note_user_interaction();
                self.uninstall_preparation_deadline = None;
                self.test_restore_after_cancel = false;
                if !self.cancel_test().await {
                    // Подготовка отменена; если Telegram уже был остановлен
                    // предыдущей попыткой, включённый прокси возвращаем.
                    self.telegram_proxy.restart_if_enabled().await;
                    self.send_telegram_proxy_state();
                    err(
                        "Тест ещё останавливается; деинсталляция не запущена. Повторите через несколько секунд.",
                    )
                } else if !self.stop_winws().await {
                    self.telegram_proxy.restart_if_enabled().await;
                    self.send_telegram_proxy_state();
                    err(
                        "winws2 не остановился; деинсталляция не запущена. Повторите через несколько секунд.",
                    )
                } else if let Err(e) = Self::ensure_no_winws_running().await {
                    self.telegram_proxy.restart_if_enabled().await;
                    self.send_telegram_proxy_state();
                    err(e)
                } else if let Err(e) = self.telegram_proxy.stop_runtime().await {
                    // Деинсталляция отменена: включённый в настройках прокси
                    // снова поднимается, а не остаётся мёртвым.
                    self.telegram_proxy.restart_if_enabled().await;
                    self.send_telegram_proxy_state();
                    err(e)
                } else {
                    self.send_telegram_proxy_state();
                    self.pending_domains.clear();
                    self.reset_anticheat_pause();
                    if self.restore_dns_guard().await {
                        self.state
                            .update(|s| {
                                s.status = StrategyStatus::Stopped;
                                s.clear_config();
                                s.pause_reason = None;
                                s.pause_mode = None;
                            })
                            .await;
                        self.broadcast_status(StrategyStatus::Stopped);
                        self.clear_desired_config();
                        self.live_config = None;
                        self.test_resume = None;
                        self.persist_session(false).await;
                        // Listener уже остановлен и порт свободен до ответа.
                        // Дедлайн — только страховка на случай, если GUI или
                        // лаунчер не доведут удаление до остановки службы.
                        self.uninstall_preparation_deadline =
                            Some(Instant::now() + UNINSTALL_PREPARATION_FALLBACK);
                        let source = updater::launcher_source();
                        PipeResponse::Ok {
                            data: ResponseData::UninstallPrepared {
                                launcher_path: source.as_ref().map(|s| s.path.clone()),
                                launcher_size: source.as_ref().and_then(|s| s.size),
                                launcher_sha256: source.and_then(|s| s.sha256),
                            },
                        }
                    } else {
                        // Telegram уже остановлен, но подготовка не удалась и
                        // деинсталляция отменена: возвращаем включённый прокси.
                        self.telegram_proxy.restart_if_enabled().await;
                        self.send_telegram_proxy_state();
                        err(
                            "DNS Guard не выключился; деинсталляция не запущена, чтобы не оставить адаптер на нашем DoH.",
                        )
                    }
                }
            }
            GuiCommand::CancelUninstallPreparation => {
                // Идемпотентно: без успешной подготовки ничего не воскрешаем.
                // С подготовкой — сразу возвращаем включённый Telegram-прокси,
                // не дожидаясь fallback-дедлайна. Обход и DNS Guard здесь
                // автоматически не перезапускаются.
                if self.uninstall_preparation_deadline.take().is_some() {
                    self.telegram_proxy.restart_if_enabled().await;
                    self.send_telegram_proxy_state();
                }
                ack()
            }
            GuiCommand::GetUiSettings => {
                match tokio::task::spawn_blocking(crate::ui_settings::load).await {
                    Ok(Ok(config)) => PipeResponse::Ok {
                        data: ResponseData::UiSettings(Box::new(config)),
                    },
                    Ok(Err(e)) => err(e),
                    Err(e) => err(DaemonError::Sync(format!("ui settings load task: {e}"))),
                }
            }
            GuiCommand::SetUiSettings { config } => {
                let config = config.clamped();
                let to_save = config.clone();
                let saved =
                    tokio::task::spawn_blocking(move || crate::ui_settings::save(&to_save)).await;
                match saved {
                    Ok(Ok(())) => {
                        // Трей может менять настройку, пока окно закрыто: событие
                        // синхронизирует галочку и подсказки во всех клиентах.
                        let _ = self.events.send(DaemonEvent::UiSettingsChanged {
                            config: Box::new(config.clone()),
                        });
                        PipeResponse::Ok {
                            data: ResponseData::UiSettings(Box::new(config)),
                        }
                    }
                    Ok(Err(e)) => err(e),
                    Err(e) => err(DaemonError::Sync(format!("ui settings save task: {e}"))),
                }
            }
            GuiCommand::GetDnsGuard => {
                if self.dns_guard.refresh_state_for_query().await {
                    self.send_dns_guard_state();
                }
                let settings_load = self.dns_guard.load_settings_state();
                // Ответ обязан описывать именно эту загрузку файла: внешняя
                // правка между reconciliation и чтением не должна оставить
                // прежние settings_unknown/settings_diverged рядом с новыми
                // mode/provider/consent.
                self.dns_guard.update_settings_divergence(&settings_load);
                let mut value = match &settings_load {
                    crate::dns_guard::DnsGuardSettingsLoad::Missing => {
                        serde_json::to_value(crate::dns_guard::DnsGuardSettings::default())
                            .unwrap_or(serde_json::Value::Null)
                    }
                    crate::dns_guard::DnsGuardSettingsLoad::Loaded(settings) => {
                        serde_json::to_value(settings).unwrap_or(serde_json::Value::Null)
                    }
                    crate::dns_guard::DnsGuardSettingsLoad::Corrupt(error) => {
                        serde_json::json!({
                            "settings_unknown": true,
                            "settings_error": error,
                        })
                    }
                };
                if let Some(object) = value.as_object_mut() {
                    object.insert(
                        "settings_unknown".to_string(),
                        serde_json::Value::Bool(matches!(
                            settings_load,
                            crate::dns_guard::DnsGuardSettingsLoad::Corrupt(_)
                        )),
                    );
                    object.insert(
                        "applied".to_string(),
                        serde_json::Value::Bool(self.dns_guard.is_applied()),
                    );
                    object.insert(
                        "state_unknown".to_string(),
                        serde_json::Value::Bool(self.dns_guard.is_state_unknown()),
                    );
                    object.insert(
                        "loopback_origin_unknown".to_string(),
                        serde_json::Value::Bool(self.dns_guard.loopback_origin_unknown()),
                    );
                    object.insert(
                        "backup_unknown".to_string(),
                        serde_json::Value::Bool(self.dns_guard.backup_unknown()),
                    );
                    object.insert(
                        "settings_diverged".to_string(),
                        serde_json::Value::Bool(self.dns_guard.settings_diverged()),
                    );
                    object.insert(
                        "settings_revision".to_string(),
                        serde_json::Value::String(crate::dns_guard::settings_revision(
                            &settings_load,
                        )),
                    );
                    object.insert(
                        "proxy_health".to_string(),
                        serde_json::Value::String(
                            self.dns_guard.proxy_health().as_str().to_string(),
                        ),
                    );
                    object.insert(
                        "spoofed".to_string(),
                        serde_json::to_value(self.dns_guard.last_spoofed())
                            .unwrap_or(serde_json::Value::Null),
                    );
                    object.insert(
                        "recommend_doh".to_string(),
                        serde_json::to_value(self.dns_guard.last_recommend_doh())
                            .unwrap_or(serde_json::Value::Null),
                    );
                }
                PipeResponse::Ok {
                    data: ResponseData::DnsGuard(value),
                }
            }
            GuiCommand::SetDnsGuard {
                config,
                expected_settings_revision,
            } => {
                match serde_json::from_value::<crate::dns_guard::DnsGuardSettings>(config) {
                    Ok(settings) if settings.validate().is_err() => err(DaemonError::Windows(
                        settings
                            .validate()
                            .err()
                            .unwrap_or_else(|| "invalid DNS Guard settings".to_string()),
                    )),
                    Ok(settings) => {
                        // Ветвление транзакции опирается на фактическое, а не
                        // кэшированное состояние: ручной loopback или исчезнувший
                        // адаптер должны попасть в apply/restore, а не в no-op.
                        self.dns_guard.refresh_state_for_query().await;
                        let bypass_running =
                            self.state.snapshot().await.status == StrategyStatus::Running;
                        // CAS-снимок читаем после последнего await перед записью:
                        // ручная правка файла во время ожидания не должна быть
                        // перезаписана устаревшей формой.
                        let previous_state = self.dns_guard.load_settings_state();
                        let mode = settings.mode;
                        let provider = settings.provider.clone();
                        // Настройка применяется сразу, а не при следующем запуске
                        // обхода: Off снимает защиту, Always при работающем
                        // обходе включает её, Auto сразу диагностирует, смена
                        // провайдера переводит живой прокси на новый DoH.
                        // Транзакция одна для всех режимов: сначала запись файла
                        // с перечитыванием, затем живое применение, при ошибке —
                        // откат файла. Успешное живое применение поэтому не может
                        // остаться со старым файлом из-за поздней ошибки записи, а
                        // повреждённый файл не перезаписывается из API: его чинит
                        // пользователь, откат DNS при этом доступен отдельно.
                        let applied = if !crate::dns_guard::settings_revision_matches(
                            expected_settings_revision.as_deref(),
                            &previous_state,
                        ) {
                            // Ручная правка dns_guard.json не создаёт события:
                            // CAS по ревизии, которую форма прочитала, не даёт
                            // устаревшей форме перезаписать новое намерение.
                            self.dns_guard.update_settings_divergence(&previous_state);
                            Err(DaemonError::Windows(
                                "настройки DNS Guard изменились после открытия формы; значения не сохранены, перечитайте состояние".into(),
                            ))
                        } else if let crate::dns_guard::DnsGuardSettingsLoad::Corrupt(error) =
                            &previous_state
                        {
                            Err(DaemonError::Windows(format!(
                                "dns_guard.json повреждён или недоступен, настройки не перезаписаны: {error}"
                            )))
                        } else if let Err(error) = self.dns_guard.save_settings(&settings) {
                            Err(error)
                        } else if mode == crate::dns_guard::DnsGuardMode::Off {
                            self.dns_guard.restore().await
                        } else if self.dns_guard.is_applied()
                            || (mode == crate::dns_guard::DnsGuardMode::Always && bypass_running)
                        {
                            match reqwest::Client::builder().https_only(true).build() {
                                Ok(client)
                                    if mode == crate::dns_guard::DnsGuardMode::Always
                                        && bypass_running =>
                                {
                                    self.dns_guard.apply_doh(&client, &provider).await
                                }
                                Ok(client) => {
                                    self.dns_guard.apply_existing_doh(&client, &provider).await
                                }
                                Err(e) => Err(DaemonError::Windows(format!("http client: {e}"))),
                            }
                        } else if mode == crate::dns_guard::DnsGuardMode::Auto && bypass_running {
                            // diagnose_and_maybe_apply читает настройки с диска,
                            // поэтому здесь сохраняем до диагностики, а при
                            // ошибке ниже откатываем файл к previous.
                            match self.dns_guard.save_settings(&settings) {
                                Ok(()) => match reqwest::Client::builder().https_only(true).build()
                                {
                                    Ok(client) => {
                                        match self.dns_guard.diagnose_and_maybe_apply(&client).await
                                        {
                                            Ok((diagnosis, _applied)) => {
                                                let _ = self.events.send(
                                                    DaemonEvent::DnsGuardSpoofed {
                                                        spoofed: diagnosis.spoofed,
                                                        recommend_doh: diagnosis.recommend_doh,
                                                    },
                                                );
                                                Ok(())
                                            }
                                            Err(e) => Err(e),
                                        }
                                    }
                                    Err(e) => {
                                        Err(DaemonError::Windows(format!("http client: {e}")))
                                    }
                                },
                                Err(e) => Err(e),
                            }
                        } else {
                            Ok(())
                        };
                        let response = match applied {
                            Ok(()) => match self.dns_guard.load_settings() {
                                Ok(actual) if actual == settings => {
                                    let final_load = self.dns_guard.load_settings_state();
                                    self.dns_guard
                                        .note_settings_transaction_succeeded(&final_load);
                                    PipeResponse::Ok {
                                        data: ResponseData::DnsGuard(
                                            serde_json::to_value(actual)
                                                .unwrap_or(serde_json::Value::Null),
                                        ),
                                    }
                                }
                                Ok(_) => {
                                    self.dns_guard.mark_settings_rollback_failed();
                                    err(DaemonError::Windows(
                                        "dns_guard.json после применения не совпадает с запрошенными настройками; файл и живое состояние разошлись".into(),
                                    ))
                                }
                                Err(e) => {
                                    self.dns_guard.mark_settings_rollback_failed();
                                    err(e)
                                }
                            },
                            Err(e) => {
                                if let Err(rollback_error) =
                                    self.dns_guard.restore_settings_state(&previous_state)
                                {
                                    // Расхождение становится наблюдаемым состоянием,
                                    // а не только строкой в журнале.
                                    self.dns_guard.mark_settings_rollback_failed();
                                    tracing::error!(error = %rollback_error, "Smart DNS Guard: settings rollback failed");
                                    err(DaemonError::Windows(format!(
                                        "{e}; откат dns_guard.json не удался: {rollback_error}; файл и живое состояние разошлись"
                                    )))
                                } else {
                                    self.dns_guard.update_settings_divergence(&previous_state);
                                    err(e)
                                }
                            }
                        };
                        self.send_dns_guard_state();
                        response
                    }
                    Err(e) => err(DaemonError::Serde(e)),
                }
            }
            GuiCommand::DnsGuardApply => {
                // Прямая команда не обходит файл настроек и не опирается на
                // кэшированное состояние: сначала reconciliation, затем
                // только провайдер из подтверждённого режима Auto/Always.
                self.dns_guard.refresh_state_for_query().await;
                let client = reqwest::Client::builder().https_only(true).build().ok();
                match client {
                    Some(client) => {
                        let result = match self.dns_guard.load_settings() {
                            Ok(settings)
                                if settings.mode == crate::dns_guard::DnsGuardMode::Off =>
                            {
                                Err(DaemonError::Windows(
                                    "DNS Guard выключен в настройках; сначала выберите режим Auto или Always".into(),
                                ))
                            }
                            Ok(settings) => {
                                self.dns_guard.apply_doh(&client, &settings.provider).await
                            }
                            Err(e) => Err(e),
                        };
                        self.send_dns_guard_state();
                        match result {
                            Ok(()) => PipeResponse::Ok {
                                data: ResponseData::Ack,
                            },
                            Err(e) => err(e),
                        }
                    }
                    None => {
                        self.send_dns_guard_state();
                        err(DaemonError::Windows("http client".into()))
                    }
                }
            }
            GuiCommand::DnsGuardDiagnose => {
                let client = reqwest::Client::builder().https_only(true).build();
                // Диагностика по устаревшему applied=false могла измерить
                // собственный или ручной loopback и записать ложный clean.
                self.dns_guard.refresh_state_for_query().await;
                let diagnosis_result = match self.dns_guard.load_settings() {
                    Err(e) => Err(e),
                    Ok(settings) => match client {
                        Err(e) => Err(DaemonError::Windows(format!("http client: {e}"))),
                        Ok(client) => {
                            if self.dns_guard.is_applied() {
                                // Системный resolver уже идёт через guard или
                                // состояние неизвестно: это не измерение
                                // провайдера и не clean verdict.
                                Ok(crate::dns_guard::DnsDiagnosis {
                                    domains: Vec::new(),
                                    spoofed: None,
                                    recommend_doh: None,
                                })
                            } else {
                                let diagnosis =
                                    crate::dns_guard::diagnose(&client, &settings.provider).await;
                                self.dns_guard.record_diagnosis(&diagnosis);
                                let _ = self.events.send(DaemonEvent::DnsGuardSpoofed {
                                    spoofed: diagnosis.spoofed,
                                    recommend_doh: diagnosis.recommend_doh,
                                });
                                Ok(diagnosis)
                            }
                        }
                    },
                };
                self.send_dns_guard_state();
                match diagnosis_result {
                    Ok(diagnosis) => match serde_json::to_value(diagnosis) {
                        Ok(v) => PipeResponse::Ok {
                            data: ResponseData::DnsGuard(v),
                        },
                        Err(e) => err(DaemonError::Serde(e)),
                    },
                    Err(e) => err(e),
                }
            }
            GuiCommand::DnsGuardRestore => {
                let result = self.dns_guard.restore().await;
                self.send_dns_guard_state();
                match result {
                    Ok(()) => PipeResponse::Ok {
                        data: ResponseData::Ack,
                    },
                    Err(e) => err(e),
                }
            }
            GuiCommand::DnsGuardRepairBackup => {
                let result = self.dns_guard.repair_corrupt_backup().await;
                self.send_dns_guard_state();
                match result {
                    Ok(()) => PipeResponse::Ok {
                        data: ResponseData::Ack,
                    },
                    Err(e) => err(e),
                }
            }
            GuiCommand::GetTelegramProxy => {
                let state = self.telegram_proxy.state().await;
                PipeResponse::Ok {
                    data: ResponseData::TelegramProxy(Box::new(state)),
                }
            }
            GuiCommand::SetTelegramProxy { enabled, port } => {
                match self.telegram_proxy.set(enabled, port).await {
                    Ok(state) => {
                        self.send_telegram_proxy_state();
                        PipeResponse::Ok {
                            data: ResponseData::TelegramProxy(Box::new(state)),
                        }
                    }
                    Err(e) => {
                        self.send_telegram_proxy_state();
                        err(e)
                    }
                }
            }
            GuiCommand::RegenerateTelegramProxySecret => {
                match self.telegram_proxy.regenerate_secret().await {
                    Ok(state) => {
                        self.send_telegram_proxy_state();
                        PipeResponse::Ok {
                            data: ResponseData::TelegramProxy(Box::new(state)),
                        }
                    }
                    Err(e) => {
                        self.send_telegram_proxy_state();
                        err(e)
                    }
                }
            }
            GuiCommand::GetWatchdog => PipeResponse::Ok {
                data: ResponseData::Watchdog(Box::new(*self.watchdog_tx.borrow())),
            },
            GuiCommand::SetWatchdog { config } => {
                let config = config.clamped();
                let to_save = config;
                let saved =
                    tokio::task::spawn_blocking(move || crate::watchdog::save_config(&to_save))
                        .await;
                match saved {
                    Ok(Ok(())) => {
                        let _ = self.watchdog_tx.send(config);
                        ack()
                    }
                    Ok(Err(e)) => err(e),
                    Err(e) => err(DaemonError::Sync(format!("watchdog save task: {e}"))),
                }
            }
            GuiCommand::GetAnticheat => PipeResponse::Ok {
                data: ResponseData::Anticheat(Box::new(self.anticheat_config.clone())),
            },
            GuiCommand::SetAnticheat { config } => {
                if config.rules.len() > ANTICHEAT_MAX_RULES {
                    let _ = respond
                        .send(err(format!(
                            "слишком много правил античита (максимум {ANTICHEAT_MAX_RULES})"
                        )))
                        .await;
                    return;
                }
                let config = config.clamped();
                let to_save = config.clone();
                let saved =
                    tokio::task::spawn_blocking(move || crate::anticheat_config::save(&to_save))
                        .await;
                match saved {
                    Ok(Ok(())) => {
                        self.anticheat_config = config.clone();
                        let _ = self.anticheat_tx.send(config);
                        // Смена режима/задержки должна дойти до уже активной паузы.
                        let generation = self.anticheat_rescan_tx.borrow().wrapping_add(1);
                        let _ = self.anticheat_rescan_tx.send(generation);
                        ack()
                    }
                    Ok(Err(e)) => err(e),
                    Err(e) => err(DaemonError::Sync(format!("anticheat save task: {e}"))),
                }
            }
            GuiCommand::GetExperimentalBypass => PipeResponse::Ok {
                data: ResponseData::ExperimentalBypass(Box::new(self.experimental_bypass)),
            },
            GuiCommand::SetExperimentalBypass { config } => {
                // Только desired: работающий winws2 не перезапускается, флаги
                // применятся со следующего prepare/start/restart. При ошибке
                // сохранения прежнее desired-состояние не меняется.
                let to_save = config;
                let saved = tokio::task::spawn_blocking(move || {
                    crate::experimental_bypass::save(&to_save)
                })
                .await;
                match saved {
                    Ok(Ok(())) => {
                        self.experimental_bypass = config;
                        ack()
                    }
                    Ok(Err(e)) => err(e),
                    Err(e) => err(DaemonError::Sync(format!(
                        "experimental bypass save task: {e}"
                    ))),
                }
            }
        };

        let _ = respond.send(resp).await;
    }

    /// Обрабатывает внутреннее событие фоновой задачи.
    async fn handle_internal(&mut self, event: InternalEvent) {
        match event {
            InternalEvent::AutoPickStart => {
                let _ = self.maybe_start_auto_pick().await;
            }
            InternalEvent::TestProgress {
                generation,
                progress,
            } => {
                // Поздний прогресс отменённого или уже завершённого прогона
                // не должен воскрешать процент поверх нового теста.
                if self.testing && self.active_test_run_id == Some(generation) {
                    let percent = progress.percent.clamp(1, 99).max(
                        self.active_test_progress
                            .as_ref()
                            .map_or(1, |previous| previous.percent),
                    );
                    let progress = TestProgress {
                        percent,
                        ..progress
                    };
                    self.active_test_progress = Some(progress.clone());
                    let _ = self.events.send(DaemonEvent::TestProgress {
                        test_run_id: generation,
                        progress,
                    });
                }
            }
            InternalEvent::TestFinished {
                generation,
                results,
                resume,
            } => {
                if generation != self.test_generation {
                    // Отмена могла упереться в таймаут: тогда задача ещё жива,
                    // testing=true и test_done на месте. Её позднее завершение
                    // обязано закрыть жизненный цикл, иначе тест залипнет.
                    // Успешно отменённый тест сюда не попадает: у него уже
                    // testing=false и test_done=None, а новый тест имеет другое
                    // поколение, поэтому чужое состояние не сбросится.
                    if self.testing
                        && self.test_done.is_some()
                        && generation == self.test_generation.wrapping_sub(1)
                    {
                        tracing::warn!("cancelled strategy test finished after cancel timeout");
                        self.testing = false;
                        self.active_test_progress = None;
                        self.test_cancel = None;
                        self.test_done = None;
                        if self.test_resume.is_none() {
                            self.test_resume = Some(resume.clone());
                        }
                        match Self::ensure_no_winws_running().await {
                            Ok(()) => {
                                self.test_winws_unconfirmed = false;
                                self.finish_cancelled_test().await;
                            }
                            Err(e) => {
                                // Живой winws2 нельзя прятать за Stopped/Paused:
                                // статус остаётся Testing, сессию работавшего
                                // обхода сохраняем, повторная отмена пересканирует.
                                self.test_winws_unconfirmed = true;
                                tracing::warn!(error = %e, "winws2 still running after cancelled test");
                                if resume.status == StrategyStatus::Running {
                                    match resume.config() {
                                        Some(config) => {
                                            self.set_desired_config(Some(config));
                                        }
                                        None => self.clear_desired_config(),
                                    }
                                    self.persist_session(true).await;
                                }
                                let _ = self.events.send(shared::DaemonEvent::Notification {
                                    title: "winws2 остался запущен".into(),
                                    body: format!(
                                        "{e} Обход не будет запущен поверх него; остановите другой экземпляр и повторите."
                                    ),
                                    code: None,
                                });
                            }
                        }
                    } else {
                        tracing::debug!("stale test results ignored");
                    }
                    return;
                }
                self.testing = false;
                self.active_test_progress = None;
                self.test_cancel = None;
                self.test_done = None;
                self.test_restore_after_cancel = false;
                self.auto_pick_retry_after_test = false;
                let test_run_id = resume.test_run_id;
                // Идентичность прогона не стираем до восстановления: если
                // скан в restore_after_test найдёт живой winws2, статус
                // обязан показывать этот же завершённый прогон и его состав.
                let selected_strategy_ids = resume.selected_strategy_ids.clone();
                let quick_check = resume.quick_check;
                let previous_results = self.results_tx.borrow().clone();
                let results = if quick_check {
                    merge_quick_check_results(&self.config.manifest, &previous_results, results)
                } else {
                    merge_test_results(
                        &self.config.manifest,
                        &previous_results,
                        results,
                        selected_strategy_ids.as_deref(),
                    )
                };
                // Watchdog читает именно этот набор: после восстановления
                // прежней стратегии он продолжит слежение за ней, а при её
                // отказе возьмёт сначала подтверждённые резервы, затем
                // лучших кандидатов быстрой проверки.
                let _ = self.results_tx.send(results.clone());
                // Хранимый план мог быть изменён явным selective-запросом во
                // время идущего автоподбора; снимок resume из задачи теста об
                // этом не знает. Явное взаимодействие пользователя всегда
                // отменяет применение автоподбора к этому прогону.
                let effective_auto_pick = self
                    .test_resume
                    .as_ref()
                    .map(|plan| plan.auto_pick)
                    .unwrap_or(resume.auto_pick);
                let picked = if !quick_check
                    && selected_strategy_ids.is_none()
                    && !self.user_interacted
                    && (effective_auto_pick || self.auto_pick_pending)
                {
                    // Ручной полный тест на старте тоже даёт данные для
                    // автоподбора — второй тест после него запускать не нужно.
                    // Выборочный прогон автоподбор не запускает: по частичному
                    // набору нельзя честно выбрать лучшую стратегию. Быстрая
                    // проверка тоже не переключает стратегию сама: её
                    // кандидаты неподтверждены и нужны человеку для ручного
                    // включения, а watchdog — только как аварийный резерв.
                    self.apply_auto_pick(&results).await
                } else {
                    None
                };
                let _ = self.events.send(DaemonEvent::TestResultsReady {
                    results,
                    selected_strategy_ids,
                    test_run_id,
                    quick_check: quick_check.then_some(true),
                });
                self.blocked_test_finished = true;
                self.restore_after_test(resume, picked).await;
            }
            InternalEvent::SnifferFinished(domains) => {
                self.sniffing = false;
                if self.auto_pick_retry_not_before.is_some() {
                    // Блокировка сниффером исчезла: повтор не ждёт полный
                    // интервал, а запускается на ближайшем tick.
                    self.auto_pick_retry_not_before = Some(Instant::now());
                }
                let _ = self.events.send(DaemonEvent::SnifferDone { domains });
            }
            InternalEvent::AnticheatDetected { process, mode, ack } => {
                let applied = self.on_anticheat_detected(process, mode).await;
                let _ = ack.send(applied);
            }
            InternalEvent::AnticheatClosed => {
                self.on_anticheat_closed().await;
            }
            InternalEvent::WatchdogSwitch { from, to } => {
                self.on_watchdog_switch(from, to).await;
            }
            InternalEvent::ManifestUpdated { manifest, applied } => {
                self.on_manifest_updated(*manifest).await;
                let _ = applied.send(());
            }
        }
    }

    fn clear_active_test_identity(&mut self) {
        self.active_test_run_id = None;
        self.active_testing_strategy_ids = None;
        self.active_test_progress = None;
        self.blocked_test_finished = false;
        self.test_cancelled_notice_sent = false;
    }

    /// Шлёт `TestCancelled` ровно один раз и только для отменённого прогона:
    /// нормально завершённый тест с неподтверждённой смертью winws2 уже
    /// получил `TestResultsReady`, отменять его задним числом нельзя.
    fn send_test_cancelled_notice_once(&mut self) {
        if self.blocked_test_finished || self.test_cancelled_notice_sent {
            return;
        }
        if let Some(test_run_id) = self.active_test_run_id {
            self.test_cancelled_notice_sent = true;
            let _ = self.events.send(DaemonEvent::TestCancelled { test_run_id });
        }
    }

    /// Закрывает активный тест как отменённый ровно один раз.
    fn finish_active_test_cancelled(&mut self) {
        self.send_test_cancelled_notice_once();
        self.clear_active_test_identity();
    }

    /// Снимок статуса для gui.
    async fn status_snapshot(&self) -> StatusSnapshot {
        let s = self.state.snapshot().await;
        let uptime_secs = s.uptime_secs();
        let test_identity_visible = self.testing || self.test_winws_unconfirmed;
        StatusSnapshot {
            protocol_version: PROTOCOL_VERSION,
            daemon_boot_id: Some(daemon_boot_id().to_string()),
            status: s.status,
            active_strategy: s.active_strategy,
            strategy_mode: s.strategy_mode,
            mix_selection: s.mix_selection,
            general_rotation_applied: s.general_rotation_applied,
            googlevideo_shadow_applied: s.googlevideo_shadow_applied,
            provider: s.provider,
            region: s.region,
            rules_version: s.rules_version,
            uptime_secs,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            pause_reason: s.pause_reason,
            pause_mode: s.pause_mode,
            test_run_id: if test_identity_visible {
                self.active_test_run_id
            } else {
                None
            },
            testing_strategy_ids: if test_identity_visible {
                self.active_testing_strategy_ids.clone()
            } else {
                None
            },
            test_progress: if test_identity_visible {
                self.active_test_progress.clone()
            } else {
                None
            },
            test_winws_unconfirmed: self.test_winws_unconfirmed,
        }
    }

    /// Ручное управление обходом снимает паузу античита. Сканер получит сигнал
    /// и на следующем тике заново заметит античит, если он всё ещё работает.
    fn reset_anticheat_pause(&mut self) {
        self.anticheat_pause = None;
        let generation = self.anticheat_reset_tx.borrow().wrapping_add(1);
        let _ = self.anticheat_reset_tx.send(generation);
    }

    /// Проверяет и собирает конфигурацию до остановки работающего обхода,
    /// отмены теста и сброса античит-паузы.
    async fn prepare_bypass(&self, config: BypassConfig) -> Result<PreparedBypass> {
        for id in config.ids() {
            if !self.strategy_in_manifest(id) {
                return Err(DaemonError::Manifest(format!("strategy '{id}' not found")));
            }
        }

        let prepared = match config.clone() {
            BypassConfig::Single { id } => {
                let strategy = self.provider().parse_strategy(&id)?;
                let without_udp = without_udp_blocks(&strategy.args).map(|args| {
                    let mut strategy = strategy.clone();
                    strategy.args = args;
                    PreparedVariant {
                        strategy,
                        generated_files: Vec::new(),
                    }
                });
                PreparedBypass {
                    config,
                    full: PreparedVariant {
                        strategy,
                        generated_files: Vec::new(),
                    },
                    without_udp,
                    mix_key: None,
                    warnings: Vec::new(),
                    general_rotation_applied: false,
                    googlevideo_shadow_applied: false,
                    feature_warnings: Vec::new(),
                }
            }
            BypassConfig::AdaptiveMix { selection } => {
                let discord_service_domains = self
                    .config
                    .manifest
                    .services
                    .iter()
                    .find(|service| service.id == "discord")
                    .map(|service| service.domains.clone())
                    .unwrap_or_default();
                let excluded_domains =
                    match tokio::task::spawn_blocking(crate::user_lists::excluded_domains_for_mix)
                        .await
                    {
                        Ok(Ok(domains)) => domains,
                        Ok(Err(e)) => return Err(e),
                        Err(e) => {
                            return Err(DaemonError::Sync(format!(
                                "mix excluded domains task: {e}"
                            )));
                        }
                    };
                let discord_domains: Vec<String> = discord_service_domains
                    .into_iter()
                    .filter(|domain| {
                        let domain = domain.to_ascii_lowercase();
                        !excluded_domains.iter().any(|excluded| {
                            domain == *excluded
                                || domain
                                    .strip_suffix(excluded.as_str())
                                    .is_some_and(|prefix| prefix.ends_with('.'))
                        })
                    })
                    .collect();
                if selection.discord != selection.general && discord_domains.is_empty() {
                    return Err(DaemonError::Manifest(
                        "adaptive mix: Discord domains are missing or the Discord service is disabled"
                            .into(),
                    ));
                }
                let domains = MixDomains {
                    discord: discord_domains,
                    ipset_exclude: excluded_domains,
                };
                let builder_selection = MixSelection {
                    youtube_google: selection.youtube_google.clone(),
                    discord: selection.discord.clone(),
                    general: selection.general.clone(),
                };
                let built = build_mix(
                    &self.config.manifest.strategies,
                    &builder_selection,
                    &domains,
                    &MixOptions::default(),
                )
                .map_err(|e| DaemonError::Manifest(format!("adaptive mix: {e}")))?;
                for warning in &built.warnings {
                    tracing::warn!(warning = %warning, "adaptive mix warning");
                }
                let mut warnings = built.warnings.clone();
                let general = build_strategy(&self.config.manifest, &selection.general)?;
                let title = format!("Адаптивный микс: {}", general.title);
                let full = PreparedVariant {
                    strategy: Strategy {
                        id: selection.general.clone(),
                        title: title.clone(),
                        args: built.args.clone(),
                        port: general.port,
                    },
                    generated_files: built.generated_files.clone(),
                };
                let without_udp = match built.without_udp() {
                    Ok(without_udp) => {
                        for warning in without_udp.warnings {
                            if !warnings.contains(&warning) {
                                warnings.push(warning);
                            }
                        }
                        Some(PreparedVariant {
                            strategy: Strategy {
                                id: selection.general.clone(),
                                title,
                                args: without_udp.args,
                                port: general.port,
                            },
                            generated_files: without_udp.generated_files,
                        })
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "adaptive mix without UDP is unavailable");
                        None
                    }
                };
                PreparedBypass {
                    config,
                    full,
                    without_udp,
                    mix_key: Some(built.mix_key.clone()),
                    warnings,
                    general_rotation_applied: false,
                    googlevideo_shadow_applied: false,
                    feature_warnings: Vec::new(),
                }
            }
        };

        let mut generated_files = prepared.full.generated_files.clone();
        if let Some(without_udp) = &prepared.without_udp {
            for file in &without_udp.generated_files {
                if !generated_files
                    .iter()
                    .any(|existing| existing.file_name == file.file_name)
                {
                    generated_files.push(file.clone());
                }
            }
        }
        match tokio::task::spawn_blocking(move || preflight_generated_files(&generated_files)).await
        {
            Ok(Ok(())) => Ok(prepared),
            Ok(Err(e)) => Err(e),
            Err(e) => Err(DaemonError::Sync(format!(
                "generated mix file preflight task: {e}"
            ))),
        }
    }

    /// Перезапускает конфигурацию, сохраняя режим паузы античита.
    /// Подготовка завершается до остановки текущего процесса.
    async fn restart_active_config(&mut self, config: BypassConfig) -> Result<()> {
        let prepared = self.prepare_bypass(config).await?;
        self.start_prepared_bypass(prepared, self.anticheat_pause)
            .await
    }

    /// Запускает конфигурацию (останавливая предыдущую).
    async fn start_config(&mut self, config: BypassConfig) -> Result<()> {
        let prepared = self.prepare_bypass(config).await?;
        self.start_prepared_bypass(prepared, None).await
    }

    /// Запускает конфигурацию в варианте для паузы.
    /// Для микса UDP-вариант берётся из provenance builder, а не из
    /// текстовой фильтрации аргументов.
    async fn start_config_variant(
        &mut self,
        config: BypassConfig,
        mode: AnticheatPauseMode,
    ) -> Result<()> {
        let prepared = self.prepare_bypass(config).await?;
        self.start_prepared_bypass(prepared, Some(mode)).await
    }

    /// Запускает уже подготовленную конфигурацию (останавливая предыдущую).
    async fn start_prepared_bypass(
        &mut self,
        prepared: PreparedBypass,
        variant: Option<AnticheatPauseMode>,
    ) -> Result<()> {
        let Some(prepared_variant) = prepared.variant(variant).cloned() else {
            return Err(DaemonError::Manifest(format!(
                "strategy '{}' has no TCP profiles; UDP-only pause impossible",
                prepared.config.active_id()
            )));
        };
        let strategy = prepared_variant.strategy.clone();
        let generated_files = prepared_variant.generated_files.clone();
        // Повторный preflight непосредственно перед остановкой: target
        // generated-файла мог быть подменён после подготовки.
        let preflight_files = generated_files.clone();
        match tokio::task::spawn_blocking(move || preflight_generated_files(&preflight_files)).await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(e) => {
                return Err(DaemonError::Sync(format!(
                    "generated mix file preflight task: {e}"
                )));
            }
        }
        if let Some(mix_key) = &prepared.mix_key {
            tracing::debug!(
                mix_key = %mix_key,
                strategy = strategy.id.as_str(),
                "starting adaptive mix"
            );
        }
        if !self.stop_winws().await {
            // Статус и handle прежнего процесса сохраняем: он ещё может жить,
            // и показывать Stopped было бы ложью.
            return Err(DaemonError::WinwsStillRunning(
                "winws2 не остановился; запуск поверх него запрещён".into(),
            ));
        }
        self.live_config = None;
        if let Err(e) = Self::ensure_no_winws_running().await {
            // Собственный процесс уже остановлен, запуск заблокировал чужой
            // или оставшийся winws2: Stopped честен, конфигурацию сохраняем.
            self.mark_stopped_preserving_config(&prepared.config).await;
            return Err(e);
        }

        // Smart DNS Guard: чистим кэш и (по режиму) включаем DoH ДО запуска winws2,
        // иначе анти-DPI работает к серверу-заглушке провайдера.
        crate::dns_guard::flush_cache();
        // Старт стратегии использует тот же reconcile, что GetDnsGuard и
        // диагностика, до любого UI-события: ручной loopback, corrupt
        // settings/backup и расхождение Off/Auto/consent/provider не должны
        // прятаться за кэшем daemon.
        self.dns_guard.refresh_state_for_query().await;
        let dns_mode = match self.dns_guard.load_settings() {
            Ok(settings) => settings.mode,
            Err(e) => {
                // Повреждённые настройки — неизвестное намерение, а не Auto.
                // Запуск поверх недоказанного DNS-состояния запрещён.
                self.send_dns_guard_state();
                let _ = self.events.send(DaemonEvent::Notification {
                    title: "DNS Guard не включился".into(),
                    body: format!("Настройки DNS Guard повреждены или недоступны: {e}"),
                    code: None,
                });
                self.mark_stopped_preserving_config(&prepared.config).await;
                return Err(e);
            }
        };
        let dns_client = reqwest::Client::builder()
            .https_only(true)
            .timeout(std::time::Duration::from_secs(8))
            .build()
            .ok();
        match dns_client {
            Some(client) => match self.dns_guard.diagnose_and_maybe_apply(&client).await {
                Ok((diagnosis, applied)) => {
                    if diagnosis.spoofed == Some(true) {
                        tracing::warn!(
                            applied,
                            spoofed = true,
                            "Smart DNS Guard: обнаружена подмена DNS"
                        );
                    }
                    let _ = self.events.send(shared::DaemonEvent::DnsGuardSpoofed {
                        spoofed: diagnosis.spoofed,
                        recommend_doh: diagnosis.recommend_doh,
                    });
                    self.send_dns_guard_state();
                }
                Err(e)
                    if dns_mode == crate::dns_guard::DnsGuardMode::Always
                        || dns_mode == crate::dns_guard::DnsGuardMode::Off =>
                {
                    // Always обещает защиту вместе с обходом, а Off обещает
                    // её отсутствие. Неудачный apply в Always и неудачный
                    // restore в Off одинаково запрещают обычный Running:
                    // иначе UI показал бы успешный старт поверх включённого
                    // или unknown guard вопреки явному намерению.
                    tracing::error!(error = %e, mode = ?dns_mode, "Smart DNS Guard: start blocked by DNS state");
                    self.send_dns_guard_state();
                    let _ = self.events.send(DaemonEvent::Notification {
                        title: "DNS Guard не соответствует настройкам".into(),
                        body: format!(
                            "Запуск обхода остановлен: состояние DNS Guard не удалось привести к режиму {:?}: {e}",
                            dns_mode
                        ),
                        code: None,
                    });
                    self.mark_stopped_preserving_config(&prepared.config).await;
                    return Err(e);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "Smart DNS Guard: диагностика не удалась");
                    self.send_dns_guard_state();
                    let _ = self.events.send(DaemonEvent::Notification {
                        title: "DNS Guard не включился".into(),
                        body: format!("Не удалось применить настройки DNS Guard: {e}"),
                        code: None,
                    });
                }
            },
            None if dns_mode == crate::dns_guard::DnsGuardMode::Always => {
                self.send_dns_guard_state();
                self.mark_stopped_preserving_config(&prepared.config).await;
                return Err(DaemonError::Windows("Smart DNS Guard: http client".into()));
            }
            None if dns_mode == crate::dns_guard::DnsGuardMode::Off => {
                // Для Off HTTP-клиент не нужен: restore обязан выполниться, а
                // его неудача блокирует старт так же, как в diagnose-пути.
                match self.dns_guard.restore().await {
                    Ok(()) => self.send_dns_guard_state(),
                    Err(e) => {
                        tracing::error!(error = %e, "Smart DNS Guard: Off restore failed");
                        self.send_dns_guard_state();
                        let _ = self.events.send(DaemonEvent::Notification {
                            title: "DNS Guard не выключился".into(),
                            body: format!(
                                "Запуск обхода остановлен: режим Off, но DNS Guard не удалось выключить: {e}"
                            ),
                            code: None,
                        });
                        self.mark_stopped_preserving_config(&prepared.config).await;
                        return Err(e);
                    }
                }
            }
            None => {
                tracing::warn!("Smart DNS Guard: http client build failed");
                self.send_dns_guard_state();
                let _ = self.events.send(DaemonEvent::Notification {
                    title: "DNS Guard не включился".into(),
                    body:
                        "Не удалось применить настройки DNS Guard: не удалось создать HTTP-клиент."
                            .into(),
                    code: None,
                });
            }
        }

        // Диагностика DNS могла занять секунды: повторяем скан непосредственно
        // перед spawn, чтобы чужой winws2 из этого окна не остался незамеченным.
        if let Err(e) = Self::ensure_no_winws_running().await {
            // Собственный процесс уже остановлен, запуск заблокировал чужой
            // или оставшийся winws2: Stopped честен, стратегию сохраняем.
            self.mark_stopped_preserving_config(&prepared.config).await;
            return Err(e);
        }

        // Generated-файлы коммитим только после остановки старого процесса,
        // исключения чужого winws2 и DNS-подготовки, непосредственно перед spawn.
        let commit_files = generated_files.clone();
        let generated_snapshot = match tokio::task::spawn_blocking(move || {
            commit_generated_files(&commit_files)
        })
        .await
        {
            Ok(Ok(snapshot)) => snapshot,
            Ok(Err(e)) => {
                self.mark_stopped_preserving_config(&prepared.config).await;
                return Err(e);
            }
            Err(e) => {
                self.mark_stopped_preserving_config(&prepared.config).await;
                return Err(DaemonError::Sync(format!(
                    "generated mix file commit task: {e}"
                )));
            }
        };

        // Spawn синхронный (Job Object, ToolHelp, resume): не блокируем им
        // Tokio worker диспетчера.
        let spawn_strategy = strategy.clone();
        let mut process =
            match tokio::task::spawn_blocking(move || WinwsProcess::spawn(&spawn_strategy)).await {
                Ok(Ok(process)) => process,
                Ok(Err(e)) => {
                    self.rollback_generated_snapshot(generated_snapshot).await;
                    self.mark_stopped_preserving_config(&prepared.config).await;
                    return Err(e);
                }
                Err(e) => {
                    self.rollback_generated_snapshot(generated_snapshot).await;
                    self.mark_stopped_preserving_config(&prepared.config).await;
                    return Err(DaemonError::Winws(format!("winws spawn task failed: {e}")));
                }
            };

        // winws может упасть сразу: битый аргумент, занятый WinDivert, нет прав.
        // Ждём сигнал готовности захвата, но не дольше паузы: stdout pipe может
        // буферизоваться, и тогда честный fallback — живость процесса.
        let ready_deadline = tokio::time::Instant::now() + crate::runner::WINWS_READY_DELAY;
        loop {
            match process.try_wait() {
                Ok(Some(status)) => {
                    let _ = tokio::task::spawn_blocking(move || {
                        let mut process = process;
                        process.kill()
                    })
                    .await;
                    self.rollback_generated_snapshot(generated_snapshot).await;
                    self.mark_stopped_preserving_config(&prepared.config).await;
                    return Err(DaemonError::Winws(format!(
                        "winws exited immediately: {status}"
                    )));
                }
                Ok(None) if process.is_ready() => break,
                Ok(None) if tokio::time::Instant::now() >= ready_deadline => {
                    tracing::warn!(
                        strategy = strategy.id.as_str(),
                        "winws2 ready signal not seen; proceeding on liveness after delay"
                    );
                    break;
                }
                Ok(None) => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(e) => {
                    // Состояние процесса неизвестно: останавливаем через общий
                    // путь с дедлайнами вне Tokio worker. Если смерть не
                    // подтвердилась — процесс остаётся под наблюдением и
                    // статус честно Running, а не Stopped.
                    self.winws_variant = self
                        .anticheat_pause
                        .filter(|mode| *mode == AnticheatPauseMode::Udp);
                    self.winws = Some(process);
                    if !self.stop_winws().await {
                        // Процесс не подтверждённо остановлен и остаётся
                        // живым именно с подготовленными аргументами.
                        self.live_general_rotation_applied = prepared.general_rotation_applied;
                        self.live_googlevideo_shadow_applied =
                            prepared.googlevideo_shadow_applied;
                        self.mark_running_config(&prepared.config).await;
                        return Err(DaemonError::WinwsStillRunning(format!(
                            "winws2 не остановился после ошибки проверки состояния: {e}"
                        )));
                    }
                    self.live_config = None;
                    self.rollback_generated_snapshot(generated_snapshot).await;
                    self.mark_stopped_preserving_config(&prepared.config).await;
                    return Err(e);
                }
            }
        }

        tracing::info!(
            pid = process.pid(),
            strategy = strategy.id.as_str(),
            "winws started"
        );
        self.winws_variant = self
            .anticheat_pause
            .filter(|mode| *mode == AnticheatPauseMode::Udp);
        self.winws = Some(process);
        self.live_general_rotation_applied = prepared.general_rotation_applied;
        self.live_googlevideo_shadow_applied = prepared.googlevideo_shadow_applied;
        self.mark_running_config(&prepared.config).await;
        if !prepared.feature_warnings.is_empty() {
            let body = prepared
                .feature_warnings
                .iter()
                .map(|warning| warning.message())
                .collect::<Vec<_>>()
                .join("; ");
            let _ = self.events.send(DaemonEvent::Notification {
                title: "Экспериментальные функции обхода".into(),
                body,
                code: None,
            });
        }
        if !prepared.warnings.is_empty() {
            let _ = self.events.send(DaemonEvent::Notification {
                title: "Адаптивный микс".into(),
                body: prepared.warnings.join("; "),
                code: None,
            });
        }
        Ok(())
    }

    fn send_dns_guard_state(&mut self) {
        let _ = self.events.send(DaemonEvent::DnsGuardStateChanged {
            applied: self.dns_guard.is_applied(),
            state_unknown: self.dns_guard.is_state_unknown(),
            loopback_origin_unknown: self.dns_guard.loopback_origin_unknown(),
            backup_unknown: self.dns_guard.backup_unknown(),
            settings_unknown: Some(self.dns_guard.settings_unknown()),
            settings_diverged: Some(self.dns_guard.settings_diverged()),
            proxy_health: self.dns_guard.proxy_health().as_str().to_string(),
            spoofed: self.dns_guard.last_spoofed(),
            recommend_doh: self.dns_guard.last_recommend_doh(),
        });
        self.dns_guard.note_proxy_health_reported();
    }

    /// Возвращает DNS-настройки и честно сообщает, если guard остался включён.
    async fn restore_dns_guard(&mut self) -> bool {
        match self.dns_guard.restore().await {
            Ok(()) => {
                self.send_dns_guard_state();
                true
            }
            Err(e) => {
                tracing::error!(error = %e, "Smart DNS Guard: restore failed");
                let (title, body) = if self.dns_guard.is_applied() {
                    (
                        "DNS Guard не выключился",
                        format!(
                            "Не удалось вернуть DNS-настройки: {e}. Защита осталась включённой или её состояние неизвестно, повторите остановку."
                        ),
                    )
                } else if self.dns_guard.backup_unknown() {
                    (
                        "DNS Guard: повреждён backup",
                        format!(
                            "DNS не изменён и автоматический DHCP не выполнялся: {e}. Исходные статические серверы неизвестны; используйте явный сброс повреждённого backup."
                        ),
                    )
                } else {
                    (
                        "DNS Guard: состояние не подтверждено",
                        format!("Не удалось подтвердить состояние DNS Guard: {e}."),
                    )
                };
                let _ = self.events.send(DaemonEvent::Notification {
                    title: title.into(),
                    body,
                    code: None,
                });
                self.send_dns_guard_state();
                false
            }
        }
    }

    /// Показывает фактически живую конфигурацию процесса.
    async fn mark_running_config(&mut self, intended: &BypassConfig) {
        let (live_config, variant) = match &self.winws {
            Some(process) if process.strategy() == intended.active_id() => {
                (Some(intended.clone()), self.winws_variant)
            }
            Some(process) => {
                let actual_id = process.strategy().to_owned();
                let config = self
                    .live_config
                    .clone()
                    .filter(|config| config.active_id() == actual_id)
                    .or_else(|| {
                        self.desired_config
                            .clone()
                            .filter(|config| config.active_id() == actual_id)
                    })
                    .unwrap_or_else(|| BypassConfig::single(actual_id));
                (Some(config), self.winws_variant)
            }
            None => (None, None),
        };
        self.live_config = live_config.clone();
        let general_rotation_applied =
            live_config.is_some() && self.live_general_rotation_applied;
        let googlevideo_shadow_applied =
            live_config.is_some() && self.live_googlevideo_shadow_applied;
        if let Some(config) = &live_config {
            self.desired_config = Some(config.clone());
            self.last_strategy = Some(config.active_id().to_owned());
        } else {
            self.desired_config = Some(intended.clone());
            self.last_strategy = Some(intended.active_id().to_owned());
        }
        self.state
            .update(|s| {
                s.status = StrategyStatus::Running;
                match &live_config {
                    Some(config) => s.set_config(
                        Some(config.active_id().to_owned()),
                        config.mode(),
                        config.selection().cloned(),
                    ),
                    None => s.clear_config(),
                }
                s.pause_reason = variant.map(|_| PauseReason::Anticheat);
                s.pause_mode = variant;
                s.general_rotation_applied = general_rotation_applied;
                s.googlevideo_shadow_applied = googlevideo_shadow_applied;
            })
            .await;
        self.broadcast_status(StrategyStatus::Running);
        self.persist_session(true).await;
    }

    /// Честный Stopped с сохранением полной конфигурации для Resume.
    async fn mark_stopped_preserving_config(&mut self, config: &BypassConfig) {
        let valid = config.ids().iter().all(|id| self.strategy_in_manifest(id));
        let anticheat_pause = self.anticheat_pause;
        self.live_config = None;
        self.live_general_rotation_applied = false;
        self.live_googlevideo_shadow_applied = false;
        if valid {
            self.desired_config = Some(config.clone());
            self.last_strategy = Some(config.active_id().to_owned());
        } else {
            self.desired_config = None;
            self.last_strategy = None;
        }
        self.state
            .update(|s| {
                s.status = StrategyStatus::Stopped;
                if valid {
                    s.set_config(
                        Some(config.active_id().to_owned()),
                        config.mode(),
                        config.selection().cloned(),
                    );
                } else {
                    s.clear_config();
                }
                s.pause_reason = anticheat_pause.map(|_| PauseReason::Anticheat);
                s.pause_mode = anticheat_pause;
                s.general_rotation_applied = false;
                s.googlevideo_shadow_applied = false;
            })
            .await;
        self.broadcast_status(StrategyStatus::Stopped);
        self.persist_session(false).await;
        let _ = self.restore_dns_guard().await;
    }

    async fn rollback_generated_snapshot(&self, snapshot: GeneratedFileSnapshot) {
        match tokio::task::spawn_blocking(move || rollback_generated_files(&snapshot)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "generated mix file rollback failed");
            }
            Err(e) => {
                tracing::warn!(error = %e, "generated mix file rollback task failed");
            }
        }
    }

    /// Переводит состояние в «остановлено», сохраняя активную стратегию:
    /// после удаления зомби/чужого winws2 пользователь сможет повторить Resume.
    async fn mark_stopped(&mut self) {
        self.mark_stopped_preserving(None).await;
    }

    /// Как `mark_stopped`, но сохраняется полная конфигурация указанной
    /// стратегии; для микса это весь выбор, а не только general.
    async fn mark_stopped_preserving(&mut self, strategy_id: Option<&str>) {
        let config = match strategy_id {
            Some(id) => Some(
                self.known_config_for_id(id)
                    .unwrap_or_else(|| BypassConfig::single(id.to_owned())),
            ),
            None => {
                let snapshot = self.state.snapshot().await;
                self.config_from_snapshot(&snapshot)
                    .or_else(|| self.desired_config.clone())
            }
        };
        match config {
            Some(config) => self.mark_stopped_preserving_config(&config).await,
            None => {
                let anticheat_pause = self.anticheat_pause;
                self.clear_desired_config();
                self.live_config = None;
                self.live_general_rotation_applied = false;
                self.live_googlevideo_shadow_applied = false;
                self.state
                    .update(|s| {
                        s.status = StrategyStatus::Stopped;
                        s.clear_config();
                        s.pause_reason = anticheat_pause.map(|_| PauseReason::Anticheat);
                        s.pause_mode = anticheat_pause;
                        s.general_rotation_applied = false;
                        s.googlevideo_shadow_applied = false;
                    })
                    .await;
                self.broadcast_status(StrategyStatus::Stopped);
                self.persist_session(false).await;
                let _ = self.restore_dns_guard().await;
            }
        }
    }

    /// Реагирует на неожиданный выход winws: снимает статус и пробует
    /// ограниченное число раз заново поднять ту же стратегию.
    async fn check_winws_alive(&mut self) {
        let Some(process) = self.winws.as_mut() else {
            return;
        };
        let (status, strategy) = match process.try_wait() {
            Ok(Some(status)) => (status.to_string(), process.strategy().to_string()),
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(error = %e, "winws try_wait failed");
                return;
            }
        };
        if let Some(process) = self.winws.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let mut process = process;
                process.kill()
            })
            .await;
        }
        let config = self
            .live_config
            .clone()
            .filter(|config| config.active_id() == strategy)
            .or_else(|| self.known_config_for_id(&strategy))
            .unwrap_or_else(|| BypassConfig::single(strategy.clone()));
        self.winws_variant = None;
        self.winws_unconfirmed = false;
        self.live_config = None;
        self.set_desired_config(Some(config.clone()));
        self.mark_stopped().await;
        tracing::error!(status = %status, strategy = %strategy, mode = ?config.mode(), "winws exited unexpectedly");

        let stable = match self.last_winws_restart {
            Some(at) => at.elapsed() >= Duration::from_secs(300),
            None => true,
        };
        if stable {
            self.winws_restarts = 0;
        }
        if self.winws_restarts >= 2 {
            let _ = self.events.send(DaemonEvent::Notification {
                title: "Обход остановлен".into(),
                body: format!("winws завершился ({status}); автоматический перезапуск исчерпан."),
                code: None,
            });
            return;
        }
        self.winws_restarts += 1;
        self.last_winws_restart = Some(Instant::now());
        match self.restart_active_config(config.clone()).await {
            Ok(()) => {
                let _ = self.events.send(DaemonEvent::Notification {
                    title: "Обход перезапущен".into(),
                    body: format!(
                        "winws завершился ({status}); стратегия «{strategy}» поднята снова."
                    ),
                    code: None,
                });
            }
            Err(e) => {
                if is_winws_live_blocker(&e) {
                    // Перезапуск заблокировал живой winws2: намерение
                    // «обход должен работать» и полный выбор микса сохраняем.
                    self.set_desired_config(Some(config.clone()));
                    self.persist_session(true).await;
                }
                let _ = self.events.send(DaemonEvent::Notification {
                    title: "Обход остановлен".into(),
                    body: format!("winws завершился ({status}); перезапуск не удался: {e}"),
                    code: None,
                });
            }
        }
    }

    /// Проверка отсутствия любого winws2 вне Tokio worker.
    ///
    /// Прод-запуск поверх тестового, зомби или чужого экземпляра запрещён:
    /// два широких WinDivert-фильтра дают непредсказуемый захват трафика.
    async fn ensure_no_winws_running() -> Result<()> {
        let pids = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(crate::winws::running_winws_pids),
        )
        .await
        .map_err(|_| DaemonError::WinwsAlreadyRunning("winws2 scan timed out".into()))?
        .map_err(|e| DaemonError::WinwsAlreadyRunning(format!("winws2 scan task failed: {e}")))?
        .map_err(|e| DaemonError::WinwsAlreadyRunning(e.to_string()))?;
        if pids.is_empty() {
            return Ok(());
        }
        Err(DaemonError::WinwsAlreadyRunning(format!(
            "Найден запущенный winws2 (PID {}). Остановите другой обход перед запуском.",
            pids.iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )))
    }

    /// Останавливает winws, если он запущен. `false` — смерть не подтверждена:
    /// вызывающий не должен запускать тест поверх возможно живого экземпляра.
    /// При ошибке kill handle возвращается на место, чтобы процесс оставался
    /// под наблюдением и остановку можно было повторить.
    async fn stop_winws(&mut self) -> bool {
        let Some(mut process) = self.winws.take() else {
            if !self.winws_unconfirmed {
                return true;
            }
            // Handle потерян при прошлой панике задачи: отсутствие процесса
            // подтверждаем сканом, иначе повторная остановка дала бы ложный true.
            return match Self::ensure_no_winws_running().await {
                Ok(()) => {
                    self.winws_unconfirmed = false;
                    self.winws_variant = None;
                    true
                }
                Err(e) => {
                    tracing::warn!(error = %e, "winws2 still running, stop unconfirmed");
                    false
                }
            };
        };
        let killed = tokio::task::spawn_blocking(move || {
            let result = process.kill();
            (process, result)
        })
        .await;
        match killed {
            Ok((_, Ok(()))) => {
                self.winws_unconfirmed = false;
                self.winws_variant = None;
                true
            }
            Ok((process, Err(e))) => {
                tracing::warn!(error = %e, "winws kill failed");
                self.winws = Some(process);
                self.winws_unconfirmed = true;
                false
            }
            Err(e) => {
                tracing::warn!(error = %e, "winws kill task failed");
                // Handle потерян вместе с задачей, но Drop процесса в ней
                // пытался его остановить. Подтверждаем сканом, а не верим на слово.
                match Self::ensure_no_winws_running().await {
                    Ok(()) => {
                        self.winws_unconfirmed = false;
                        self.winws_variant = None;
                        true
                    }
                    Err(scan_error) => {
                        tracing::warn!(error = %scan_error, "winws2 still running after kill task failure");
                        self.winws_unconfirmed = true;
                        false
                    }
                }
            }
        }
    }

    /// Запускает тест стратегий группами с изоляцией диапазонами портов.
    ///
    /// `selected_strategy_ids: None` — все стратегии манифеста, `Some(ids)` —
    /// только выбранные. Список проверяется и приводится к порядку манифеста
    /// до остановки обхода: пустой выбор, дубли и неизвестные id не должны
    /// выключать работающий bypass ради заведомо невалидного теста.
    /// `full_check` отключает скрининг: каждая стратегия по очереди проходит
    /// полный план, а не только лидеры быстрого отбора. `quick_check`,
    /// наоборот, оставляет только скрининг всех стратегий: без полного
    /// подтверждения лидеров, без автоподбора и без автопереключения.
    /// После неё восстанавливается прежняя стратегия, watchdog продолжает
    /// следить за ней, а кандидатов быстрой проверки использует как резерв
    /// после подтверждённых и degraded-стратегий.
    async fn start_test(
        &mut self,
        auto_pick: bool,
        selected_strategy_ids: Option<Vec<String>>,
        detailed_response: bool,
        full_check: bool,
        quick_check: bool,
    ) -> PipeResponse {
        if quick_check && (auto_pick || full_check || selected_strategy_ids.is_some()) {
            return PipeResponse::Err {
                message: "Быстрая проверка запускается только для всех стратегий и не сочетается с выборочной или полной проверкой."
                    .into(),
            };
        }
        if selected_strategy_ids.is_some() && !auto_pick {
            // Явный выборочный запрос фиксируем до валидации и любых отказов:
            // даже устаревший список, античит, идущий тест или неподтверждённая
            // остановка winws2 не должны потом позволить стартовому автоподбору
            // запустить полный тест и переключить стратегию поверх намерения
            // человека.
            self.user_interacted = true;
            self.auto_pick_pending = false;
            self.auto_pick_started = true;
            self.auto_pick_retry_after_test = false;
            self.auto_pick_retry_not_before = None;
            // Подавление переживает перезапуск daemon; намерение
            // «обход работает» при этом не гасим ради записи флага.
            // Новое selective-подавление явно заменяет сохранённую запись,
            // включая неактивную запись другой версии правил.
            self.auto_pick_suppression = Some(StoredAutoPickSuppression {
                at_ms: crate::auto_pick_state::now_ms(),
                rules_version: self.config.manifest.rules_version.clone(),
            });
            let running = self.session_running;
            self.persist_session(running).await;
            if let Some(plan) = self.test_resume.as_mut() {
                plan.auto_pick = false;
            }
        }
        let selected_strategy_ids = match selected_strategy_ids {
            Some(ids) => match validate_selected_strategy_ids(&self.config.manifest, &ids) {
                Ok(ids) => Some(ids),
                Err(message) => return PipeResponse::Err { message },
            },
            None => None,
        };
        if self.testing {
            return PipeResponse::Err {
                message: "strategy test is already running".into(),
            };
        }
        let snapshot = self.state.snapshot().await;
        if self.test_winws_unconfirmed || snapshot.status == StrategyStatus::Testing {
            return PipeResponse::Err {
                message: "Предыдущий тест ещё не завершён: смерть тестового winws2 не подтверждена. Остановите оставшийся winws2 и повторите."
                    .into(),
            };
        }
        if self.anticheat_present.is_some() || self.anticheat_pause.is_some() {
            return PipeResponse::Err {
                message: "Обнаружен античит; тест стратегий запрещён, пока он запущен. Закройте игру и повторите."
                    .into(),
            };
        }
        if self.config.manifest.strategies.is_empty() {
            return PipeResponse::Err {
                message: "В манифесте нет стратегий для проверки.".into(),
            };
        }
        self.test_restore_after_cancel = false;
        self.auto_pick_retry_after_test = false;
        self.blocked_test_finished = false;
        self.test_cancelled_notice_sent = false;

        if !self.stop_winws().await {
            return PipeResponse::Err {
                message: "winws2 не остановился; тест отменён, чтобы не дать ложный результат"
                    .into(),
            };
        }
        // Чужой winws2 проверяем до очистки плана доменов: внутри тестера
        // эта ошибка уже означала бы остановленный обход без измерения и
        // потерянный план.
        if let Err(e) = Self::ensure_no_winws_running().await {
            let message = format!("{e} Тест не запущен.");
            // Собственный winws2 уже остановлен: прежний Running был бы ложью.
            // Стратегию и намерение работать сохраняем для Resume после
            // остановки чужого экземпляра, а GUI получает честный Stopped.
            let blocked_config = self.config_from_snapshot(&snapshot);
            match snapshot.status {
                StrategyStatus::Paused
                    if blocked_config
                        .as_ref()
                        .is_some_and(|config| self.config_in_manifest(config)) =>
                {
                    if let Some(config) = blocked_config.clone() {
                        self.set_desired_config(Some(config.clone()));
                        self.live_config = None;
                        let pause_mode = if self.anticheat_pause == Some(AnticheatPauseMode::Udp) {
                            self.anticheat_pause = Some(AnticheatPauseMode::Full);
                            Some(AnticheatPauseMode::Full)
                        } else {
                            snapshot.pause_mode
                        };
                        let state_config = config.clone();
                        self.state
                            .update(|s| {
                                s.status = StrategyStatus::Paused;
                                s.set_config(
                                    Some(state_config.active_id().to_owned()),
                                    state_config.mode(),
                                    state_config.selection().cloned(),
                                );
                                s.pause_reason = snapshot.pause_reason;
                                s.pause_mode = pause_mode;
                            })
                            .await;
                        self.broadcast_status(StrategyStatus::Paused);
                    }
                    self.persist_session(false).await;
                    let _ = self.restore_dns_guard().await;
                }
                StrategyStatus::Paused => {
                    // Устаревшая пауза без полной конфигурации из манифеста
                    // не должна переживать даже отклонённый запуск теста.
                    self.mark_stopped_without_pause().await;
                    let _ = self.restore_dns_guard().await;
                }
                _ => {
                    let was_running = snapshot.status == StrategyStatus::Running;
                    match blocked_config {
                        Some(config) => {
                            self.mark_stopped_preserving_config(&config).await;
                            if was_running {
                                self.set_desired_config(Some(config));
                                self.persist_session(true).await;
                            }
                        }
                        None => {
                            self.mark_stopped_preserving(None).await;
                        }
                    }
                }
            }
            if auto_pick && snapshot.status == StrategyStatus::Running {
                let _ = self.events.send(DaemonEvent::Notification {
                    title: "Тест стратегий не запущен".into(),
                    body: message.clone(),
                    code: None,
                });
            }
            return PipeResponse::Err { message };
        }
        // План доменов теряем только когда тест действительно стартует, а не
        // при отклонённом запросе.
        self.pending_domains.clear();
        self.test_generation = self.test_generation.wrapping_add(1);
        let generation = self.test_generation;
        let resume_config = self.config_from_snapshot(&snapshot);
        match &resume_config {
            Some(config) => self.set_desired_config(Some(config.clone())),
            None if snapshot.active_strategy.is_some()
                || snapshot.strategy_mode == StrategyMode::AdaptiveMix =>
            {
                // Неполный микс не превращается в одиночный general через
                // fallback плана восстановления.
                self.clear_desired_config();
            }
            None => {}
        }
        self.live_config = None;
        let resume = ResumePlan {
            status: snapshot.status,
            strategy_id: resume_config
                .as_ref()
                .map(|config| config.active_id().to_owned()),
            config: resume_config,
            pause_reason: snapshot.pause_reason,
            pause_mode: snapshot.pause_mode,
            auto_pick,
            selected_strategy_ids: selected_strategy_ids.clone(),
            quick_check,
            test_run_id: Some(generation),
        };
        self.test_resume = Some(resume.clone());
        if quick_check {
            // Ручная быстрая проверка — явное вмешательство человека:
            // стартовый автоподбор не должен после неё сам запускать обычный
            // тест и переключать стратегию. Watchdog при этом не отключается:
            // он просто ждёт восстановления прежней стратегии.
            self.user_interacted = true;
            self.auto_pick_pending = false;
            self.auto_pick_started = true;
            self.auto_pick_retry_after_test = false;
            self.auto_pick_retry_not_before = None;
        }
        // Тест выключает обход, но после рестарта службы он должен подняться.
        self.persist_session(resume.status == StrategyStatus::Running && resume.config.is_some())
            .await;
        self.testing = true;
        self.active_test_run_id = Some(generation);
        let active_testing_strategy_ids = selected_strategy_ids.clone().unwrap_or_else(|| {
            self.config
                .manifest
                .strategies
                .iter()
                .map(|preset| preset.id.clone())
                .collect()
        });
        let initial_progress = TestProgress {
            percent: 1,
            stage: "preparing".to_string(),
            completed: 0,
            total: u32::try_from(active_testing_strategy_ids.len()).unwrap_or(u32::MAX),
        };
        self.active_testing_strategy_ids = Some(active_testing_strategy_ids);
        self.active_test_progress = Some(initial_progress.clone());
        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.test_cancel = Some(cancel_tx);
        let (test_done_tx, test_done_rx) = oneshot::channel();
        self.test_done = Some(test_done_rx);

        self.state
            .update(|s| {
                s.status = StrategyStatus::Testing;
                s.pause_reason = None;
                s.pause_mode = None;
            })
            .await;
        self.broadcast_status(StrategyStatus::Testing);
        let _ = self.events.send(DaemonEvent::TestProgress {
            test_run_id: generation,
            progress: initial_progress,
        });

        let manifest = self.config.manifest.clone();
        let provider_asn = snapshot
            .provider
            .as_ref()
            .map(|provider| provider.asn.clone());
        let root = crate::paths::data_dir()
            .map(|d| d.join("zapret"))
            .unwrap_or_default();
        let events_tx = self.events.clone();
        let internal_tx = self.internal_tx.clone();
        let selected_strategy_ids_for_test = selected_strategy_ids.clone();
        let (progress_tx, mut progress_rx) = mpsc::unbounded_channel();
        let progress_internal_tx = internal_tx.clone();
        tokio::spawn(async move {
            while let Some(progress) = progress_rx.recv().await {
                if progress_internal_tx
                    .send(InternalEvent::TestProgress {
                        generation,
                        progress,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        // Между сбросом устаревшей отмены и spawn нет await: отмена уже
        // нового теста после spawn не потеряется.
        crate::strategy_test::clear_cancel();
        tokio::spawn(async move {
            // Мост отмены: watch-канал -> TEST_CANCELLED нового тестера.
            // Цикл, чтобы не сработать на промежуточное значение.
            let cancel_bridge = tokio::spawn(async move {
                let mut cancel_rx = cancel_rx;
                loop {
                    if cancel_rx.changed().await.is_err() {
                        break;
                    }
                    if *cancel_rx.borrow() {
                        crate::strategy_test::cancel();
                        break;
                    }
                }
            });
            // При ошибке подготовки невалидными помечаются только реально
            // проверявшиеся стратегии; итоги остальных daemon сохранит при
            // слиянии результатов.
            let strategy_ids: Vec<String> =
                selected_strategy_ids_for_test.clone().unwrap_or_else(|| {
                    manifest
                        .strategies
                        .iter()
                        .map(|preset| preset.id.clone())
                        .collect()
                });
            let provider = crate::core_provider::FlowsealProvider::new(manifest);
            let outcomes = match crate::strategy_test::run(
                &provider,
                "combined",
                &root,
                Some(events_tx),
                provider_asn.as_deref(),
                crate::strategy_test::TestRunOptions {
                    selected_strategy_ids: selected_strategy_ids_for_test.as_deref(),
                    full_check,
                    quick_check,
                    progress_tx: Some(progress_tx),
                },
            )
            .await
            {
                Ok(results) => results
                    .iter()
                    .map(|r| {
                        // `ok` означает измеренный проход, а не подтверждённость:
                        // `degraded_reason` отдельно понижает вердикт до
                        // осторожного кандидата. `Some(false)` по baseline —
                        // измеренный провал; `None` — неполное измерение, которое
                        // не превращает проход в провал, но и не даёт confirmed.
                        let total = r.http_ok + r.http_error;
                        // Невалидный тест не несёт измеренного счёта: его 0/1
                        // нельзя сравнивать с честными результатами.
                        let (http_ok, http_total, test_score) =
                            if r.invalid_reason.is_some() || total <= 0 {
                                (0, 0, 0)
                            } else {
                                (r.http_ok.max(0) as u32, total.max(0) as u32, r.score)
                            };
                        let note = if let Some(reason) = r.invalid_reason.as_deref() {
                            format!("{}: {reason}", r.status)
                        } else {
                            format!(
                                "{}: HTTP-ok {}/{} score {}{}",
                                r.status,
                                r.http_ok,
                                total,
                                r.score,
                                if matches!(r.better_than_baseline, Some(false)) {
                                    " (заметного прироста к сети без обхода нет)"
                                } else {
                                    ""
                                }
                            )
                        };
                        // Граница конверсии сама сохраняет инвариант: проход без
                        // baseline не может стать confirmed только потому, что
                        // тестер не заполнил degraded_reason.
                        let degraded_reason = if r.invalid_reason.is_none()
                            && r.degraded_reason.is_none()
                            && r.better_than_baseline.is_none()
                            && (r.status == "success" || r.status == "partial")
                        {
                            Some("baseline without bypass was not measured".to_string())
                        } else {
                            r.degraded_reason.clone()
                        };
                        let note = match degraded_reason.as_deref() {
                            Some(reason) if r.invalid_reason.is_none() => {
                                format!("{note}; degraded: {reason}")
                            }
                            _ => note,
                        };
                        // Группы переносятся как измерены, но граница конверсии
                        // повторно применяет достоверность всего результата:
                        // invalid/degraded суммарного измерения не может оставить
                        // подтверждённую группу, включая синтетический degraded
                        // из-за отсутствующего baseline выше.
                        let groups = r
                            .groups
                            .iter()
                            .cloned()
                            .map(|mut group| {
                                if let Some(reason) = r.invalid_reason.as_ref() {
                                    group.ok = false;
                                    // Суммарный http_ok/http_total выше обнулён для
                                    // invalid: групповые счётчики следуют тому же
                                    // правилу, чтобы сумма групп равнялась итогу.
                                    group.http_ok = 0;
                                    group.http_total = 0;
                                    group.score = 0;
                                    group.better_than_baseline = Some(false);
                                    group.invalid_reason = Some(reason.clone());
                                    group.degraded_reason = None;
                                } else {
                                    if group.better_than_baseline == Some(false) {
                                        group.ok = false;
                                    }
                                    if group.invalid_reason.is_none()
                                        && let Some(reason) = degraded_reason.as_ref()
                                    {
                                        match group.degraded_reason.as_mut() {
                                            Some(existing)
                                                if !existing.contains(reason.as_str()) =>
                                            {
                                                existing.push_str("; ");
                                                existing.push_str(reason);
                                            }
                                            Some(_) => {}
                                            None => {
                                                group.degraded_reason = Some(reason.clone());
                                            }
                                        }
                                    }
                                    // Проход группы без сравнения с групповым
                                    // baseline не подтверждён, даже если суммарный
                                    // статус failed не дал общего degraded_reason.
                                    if group.ok
                                        && group.better_than_baseline.is_none()
                                        && group.invalid_reason.is_none()
                                        && !group
                                            .degraded_reason
                                            .as_deref()
                                            .is_some_and(|reason| reason.contains("baseline"))
                                    {
                                        match group.degraded_reason.as_mut() {
                                            Some(existing) => existing.push_str(
                                                "; baseline without bypass was not measured for this group",
                                            ),
                                            None => {
                                                group.degraded_reason = Some(
                                                    "baseline without bypass was not measured for this group"
                                                        .to_string(),
                                                );
                                            }
                                        }
                                    }
                                }
                                group
                            })
                            .collect();
                        TestOutcome {
                            strategy_id: r.config.clone(),
                            ok: r.invalid_reason.is_none()
                                && (r.status == "success" || r.status == "partial")
                                && !matches!(r.better_than_baseline, Some(false)),
                            latency_ms: if r.invalid_reason.is_some() {
                                0
                            } else {
                                r.avg_ping_ms.max(0) as u64
                            },
                            bytes_received: 0,
                            http_ok,
                            http_total,
                            score: test_score,
                            quic_ok: None,
                            note: Some(note),
                            invalid_reason: r.invalid_reason.clone(),
                            degraded_reason,
                            groups,
                        }
                    })
                    .collect(),
                Err(e) => {
                    tracing::warn!(error = %e, "strategy_test run failed");
                    // Ошибка подготовки относится ко всему прогону: помечаем
                    // каждую стратегию невалидной с причиной, а не создаём
                    // одну синтетическую запись с пустым id.
                    strategy_ids
                        .into_iter()
                        .map(|strategy_id| TestOutcome {
                            strategy_id,
                            ok: false,
                            latency_ms: 0,
                            bytes_received: 0,
                            http_ok: 0,
                            http_total: 0,
                            score: 0,
                            quic_ok: None,
                            note: Some(format!("test failed: {e}")),
                            invalid_reason: Some(format!("test failed: {e}")),
                            degraded_reason: None,
groups: Vec::new(),
                        })
                        .collect()
                }
            };
            // Дожидаемся фактической смерти моста: abort без await оставлял
            // узкую гонку, где старый мост мог выставить TEST_CANCELLED уже
            // следующему тесту после clear_cancel().
            cancel_bridge.abort();
            let _ = cancel_bridge.await;
            // Тестер вернулся. Сигнал идёт до InternalEvent: отмена ждёт
            // именно этого момента и не может упереться в заполненный канал
            // диспетчера, а смерть winws2 подтверждает отдельным сканом.
            let _ = test_done_tx.send(());
            let _ = internal_tx
                .send(InternalEvent::TestFinished {
                    generation,
                    results: outcomes,
                    resume,
                })
                .await;
        });

        if detailed_response || selected_strategy_ids.is_some() || full_check || quick_check {
            PipeResponse::Ok {
                data: ResponseData::TestStarted {
                    test_run_id: generation,
                    selected_strategy_ids,
                    full_check: Some(full_check),
                    quick_check: Some(quick_check),
                },
            }
        } else {
            // Полный тест старого GUI: новый вариант ответа он не разберёт,
            // хотя тест уже запущен.
            ack()
        }
    }

    /// Разовый стартовый тест: ищет стратегии, которые реально работают у этого
    /// провайдера, вместо выбора «по умолчанию».
    /// `true` — повтор больше не нужен: тест запущен, автоподбор уже был,
    /// подавлен пользователем или не требуется по сохранённому состоянию.
    /// `false` — попытка заблокирована и должна повториться позже.
    fn schedule_auto_pick_retry(&mut self) {
        self.auto_pick_retry_not_before = Some(Instant::now() + Duration::from_secs(30));
    }

    async fn maybe_start_auto_pick(&mut self) -> bool {
        if self.auto_pick_started || !self.auto_pick_pending || self.user_interacted {
            self.auto_pick_retry_not_before = None;
            self.auto_pick_retry_after_test = false;
            return true;
        }
        if self.has_mix_config()
            || self.state.snapshot().await.strategy_mode == StrategyMode::AdaptiveMix
        {
            // Автоподбор выбирает одну стратегию и не имеет права заменять
            // ею восстановленный, работающий или поставленный на паузу микс.
            self.auto_pick_pending = false;
            self.auto_pick_started = true;
            self.auto_pick_retry_not_before = None;
            self.auto_pick_retry_after_test = false;
            return true;
        }
        if self
            .auto_pick_retry_not_before
            .is_some_and(|at| at > Instant::now())
        {
            return false;
        }
        if self.testing
            || self.sniffing
            || self.test_winws_unconfirmed
            || self.anticheat_present.is_some()
            || self.anticheat_pause.is_some()
        {
            // Не помечаем попытку использованной: периодический tick повторит
            // её после закрытия античита, завершения теста или очистки зомби,
            // но не чаще раза в 30 секунд.
            self.schedule_auto_pick_retry();
            return false;
        }
        if self.state.snapshot().await.status == StrategyStatus::Testing {
            self.schedule_auto_pick_retry();
            return false;
        }
        if self.pending_auto_pick_state_save.is_some() {
            self.retry_pending_state_saves(false).await;
        }
        // Незаписанная очистка будущей метки не должна позволить файлу
        // отложить автоподбор, если её дата уже наступила.
        let due = if self.pending_auto_pick_state_save.is_some() {
            true
        } else {
            let rules_version = self.config.manifest.rules_version.clone();
            match tokio::task::spawn_blocking(move || {
                crate::auto_pick_state::check_due(&rules_version)
            })
            .await
            {
                Ok(check) => {
                    if let Some(pending_cleanup) = check.pending_cleanup {
                        self.pending_auto_pick_state_save = Some(pending_cleanup);
                        self.auto_pick_state_save_last_attempt = Some(Instant::now());
                    }
                    check.due
                }
                Err(e) => {
                    tracing::warn!(error = %e, "auto-pick due check task failed");
                    true
                }
            }
        };
        if !due {
            self.auto_pick_started = true;
            self.auto_pick_retry_not_before = None;
            self.auto_pick_retry_after_test = false;
            tracing::info!("startup auto pick skipped: recent run with same rules");
            return true;
        }
        self.auto_pick_started = true;
        if let PipeResponse::Err { message } = self.start_test(true, None, true, false, false).await
        {
            self.auto_pick_started = false;
            self.schedule_auto_pick_retry();
            tracing::warn!(%message, "startup auto pick could not start test");
            return false;
        }
        self.auto_pick_retry_not_before = None;
        self.auto_pick_retry_after_test = false;
        true
    }

    /// Выбирает лучшую стратегию с учётом ASN, региона и результатов теста.
    /// Возвращает Id, если надо переключиться с ранее активной стратегии.
    async fn apply_auto_pick(&mut self, results: &[TestOutcome]) -> Option<String> {
        self.auto_pick_pending = false;
        self.auto_pick_started = true;
        let snapshot = self.state.snapshot().await;
        if self.has_mix_config() || snapshot.strategy_mode == StrategyMode::AdaptiveMix {
            // Вторая линия защиты: даже если тест автоподбора каким-то путём
            // завершился поверх микса, его одиночный выбор не применяется.
            return None;
        }
        let chosen = crate::auto_pick::choose(
            &self.config.manifest,
            snapshot.provider.as_ref(),
            snapshot.region.as_deref(),
            results,
        );
        let state = crate::auto_pick_state::AutoPickState {
            last_run_ms: crate::auto_pick_state::now_ms(),
            rules_version: self.config.manifest.rules_version.clone(),
            chosen: chosen.clone().unwrap_or_default(),
        };
        // Копия уходит в `spawn_blocking`, оригинал остаётся для повтора и
        // заменяет незавершённую очистку более новым состоянием.
        let state_to_save = state.clone();
        let saved =
            tokio::task::spawn_blocking(move || crate::auto_pick_state::save(&state_to_save)).await;
        match saved {
            Ok(Ok(())) => {
                self.pending_auto_pick_state_save = None;
                self.auto_pick_state_save_last_attempt = None;
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "auto pick state save failed");
                self.pending_auto_pick_state_save = Some(state);
                self.auto_pick_state_save_last_attempt = Some(Instant::now());
            }
            Err(e) => {
                tracing::warn!(error = %e, "auto pick state task failed");
                self.pending_auto_pick_state_save = Some(state);
                self.auto_pick_state_save_last_attempt = Some(Instant::now());
            }
        }
        let id = chosen?;
        if snapshot.active_strategy.as_deref() == Some(id.as_str()) {
            return None;
        }
        let title = self
            .config
            .manifest
            .strategies
            .iter()
            .find(|preset| preset.id == id)
            .map(|preset| preset.title.as_str())
            .unwrap_or(id.as_str());
        let provider = snapshot
            .provider
            .as_ref()
            .map(|p| p.asn.as_str())
            .unwrap_or("без ASN");
        let _ = self.events.send(DaemonEvent::Notification {
            title: "Автоподбор стратегии".into(),
            body: format!("Для {provider} выбрана стратегия «{title}» по результатам теста."),
            code: None,
        });
        Some(id)
    }

    fn strategy_in_manifest(&self, id: &str) -> bool {
        self.config
            .manifest
            .strategies
            .iter()
            .any(|preset| preset.id == id)
    }

    /// План восстановления мог пережить обновление манифеста: удалённая
    /// стратегия не должна возвращаться в статус, а Running/Paused без
    /// стратегии — оставаться состоянием, которое нечем возобновить.
    fn sanitize_resume_plan(&mut self, resume: &mut ResumePlan) {
        let removed = sanitize_resume_plan_fields(resume, |id| self.strategy_in_manifest(id));
        if let Some(id) = removed {
            tracing::warn!(
                strategy = id.as_str(),
                "resume strategy is gone from manifest, dropping it"
            );
            if self
                .desired_config
                .as_ref()
                .is_some_and(|config| config.contains(&id))
            {
                self.clear_desired_config();
            }
            if self.last_strategy.as_deref() == Some(id.as_str()) {
                self.last_strategy = None;
            }
        }
    }

    /// Восстанавливает обход после теста, при автоподборе — на выбранной стратегии.
    async fn restore_after_test(&mut self, resume: ResumePlan, picked: Option<String>) {
        // Хранимый план мог обновиться при закрытии античита во время теста.
        let stored = self.test_resume.take().unwrap_or(resume);
        let mut resume = stored;
        if let Some(picked) = picked {
            // Автоподбор выбирает одну стратегию и не имеет права заменять
            // ею восстановленный или текущий адаптивный микс.
            if !matches!(resume.config(), Some(BypassConfig::AdaptiveMix { .. })) {
                resume.set_config(Some(BypassConfig::single(picked)));
            }
        }
        self.sanitize_resume_plan(&mut resume);
        // После теста winws2 быть не должно при любом исходном статусе.
        // Оставшийся зомби или чужой экземпляр нельзя молча прятать за
        // Paused/Stopped: предупреждаем, а общий путь старта всё равно
        // заблокирует Resume/Start, пока процесс жив.
        let winws_scan_error = Self::ensure_no_winws_running()
            .await
            .err()
            .map(|e| e.to_string());
        if let Some(reason) = &winws_scan_error {
            tracing::warn!(
                reason = reason.as_str(),
                "winws2 still running after test; bypass restore blocked"
            );
            let _ = self.events.send(shared::DaemonEvent::Notification {
                title: "winws2 остался запущен".into(),
                body: format!(
                    "{reason} Обход не будет запущен поверх него; остановите другой экземпляр и повторите."
                ),
                code: None,
            });
        }

        if winws_scan_error.is_some() {
            // Восстановление заблокировал живой winws2: план и идентичность
            // прогона сохраняем, чтобы периодическая проверка завершила его
            // после очистки зомби, а статус показывал, какой тест заблокирован.
            self.test_winws_unconfirmed = true;
            self.test_resume = Some(resume.clone());
            self.test_restore_after_cancel = true;
        } else {
            self.test_winws_unconfirmed = false;
            self.clear_active_test_identity();
        }

        // Античит во время теста: возобновляем только если до теста обход
        // работал или уже стоял на античит-паузе. Выключенный/ручная пауза
        // не должны сами включаться после закрытия античита.
        if self.anticheat_present.is_some() || self.anticheat_pause.is_some() {
            let obligation = resume.status == StrategyStatus::Running
                || resume.pause_reason == Some(PauseReason::Anticheat);
            if obligation {
                match resume.config() {
                    Some(config) if winws_scan_error.is_some() => {
                        self.anticheat_pause = Some(AnticheatPauseMode::Full);
                        self.set_desired_config(Some(config.clone()));
                        self.live_config = None;
                        let state_config = config.clone();
                        self.state
                            .update(|s| {
                                s.status = StrategyStatus::Stopped;
                                s.set_config(
                                    Some(state_config.active_id().to_owned()),
                                    state_config.mode(),
                                    state_config.selection().cloned(),
                                );
                                s.pause_reason = Some(PauseReason::Anticheat);
                                s.pause_mode = Some(AnticheatPauseMode::Full);
                            })
                            .await;
                        self.broadcast_status(StrategyStatus::Stopped);
                        self.persist_session(true).await;
                        let _ = self.restore_dns_guard().await;
                    }
                    Some(config) => {
                        self.anticheat_pause = Some(AnticheatPauseMode::Full);
                        let _ = self.mark_paused_config(config).await;
                        let _ = self.restore_dns_guard().await;
                    }
                    None => {
                        // Возобновлять нечего: не оставляем anticheat_pause
                        // и обязательство, которое нельзя выполнить.
                        self.mark_stopped_without_pause().await;
                        let _ = self.restore_dns_guard().await;
                    }
                }
                return;
            } else if resume.config().is_none() {
                // Конфигурации для возобновления нет: устаревшее
                // обязательство античит-паузы не должно переживать тест.
                self.anticheat_pause = None;
            }
        }

        let anticheat_pause = self.anticheat_pause;
        let resume_config = resume.config();
        // Живой winws2 заблокировал восстановление работавшего обхода:
        // полную конфигурацию и намерение работать сохраняем для Resume
        // после остановки другого экземпляра, а не стираем.
        let blocked_running = winws_scan_error.is_some()
            && matches!(resume.status, StrategyStatus::Running)
            && resume_config.is_some();
        if winws_scan_error.is_some() && matches!(resume.status, StrategyStatus::Running) {
            resume.status = StrategyStatus::Stopped;
        }
        match resume.status {
            StrategyStatus::Running => match resume_config {
                Some(config) => {
                    if let Err(e) = self.restart_active_config(config.clone()).await {
                        tracing::warn!(error = %e, "failed to restore bypass after test");
                        if is_winws_still_running(&e) || self.winws.is_some() {
                            // Собственный процесс ещё может жить: показываем
                            // его фактическую конфигурацию и вариант.
                            self.mark_running_config(&config).await;
                        } else {
                            // Процесс гарантированно отсутствует или запуск
                            // заблокировал чужой winws2: Stopped честен,
                            // полный выбор сохраняем для повторного Resume.
                            let blocked = is_winws_live_blocker(&e);
                            self.mark_stopped_preserving_config(&config).await;
                            if blocked {
                                self.set_desired_config(Some(config));
                                self.persist_session(true).await;
                            }
                        }
                    }
                }
                None => {
                    self.clear_desired_config();
                    self.live_config = None;
                    self.state
                        .update(|s| {
                            s.status = StrategyStatus::Stopped;
                            s.clear_config();
                            s.pause_reason = None;
                            s.pause_mode = None;
                        })
                        .await;
                    self.broadcast_status(StrategyStatus::Stopped);
                    self.persist_session(false).await;
                    let _ = self.restore_dns_guard().await;
                }
            },
            StrategyStatus::Paused => {
                let pause_reason = resume.pause_reason.unwrap_or(PauseReason::Manual);
                let pause_mode = if pause_reason == PauseReason::Anticheat {
                    resume.pause_mode.or(anticheat_pause)
                } else {
                    None
                };
                let broadcast_status = if resume_config.is_some() {
                    StrategyStatus::Paused
                } else {
                    StrategyStatus::Stopped
                };
                match resume_config {
                    Some(config) => {
                        self.set_desired_config(Some(config.clone()));
                        self.live_config = None;
                        let state_config = config.clone();
                        self.state
                            .update(|s| {
                                s.status = StrategyStatus::Paused;
                                s.set_config(
                                    Some(state_config.active_id().to_owned()),
                                    state_config.mode(),
                                    state_config.selection().cloned(),
                                );
                                s.pause_reason = Some(pause_reason);
                                s.pause_mode = pause_mode;
                            })
                            .await;
                    }
                    None => {
                        self.clear_desired_config();
                        self.live_config = None;
                        self.state
                            .update(|s| {
                                s.status = StrategyStatus::Stopped;
                                s.clear_config();
                                s.pause_reason = None;
                                s.pause_mode = None;
                            })
                            .await;
                    }
                }
                self.broadcast_status(broadcast_status);
                self.persist_session(false).await;
                let _ = self.restore_dns_guard().await;
            }
            _ => {
                let pause_reason = resume.pause_reason;
                let pause_mode = resume.pause_mode;
                match resume_config {
                    Some(config) => {
                        self.set_desired_config(Some(config.clone()));
                        self.live_config = None;
                        let state_config = config.clone();
                        self.state
                            .update(|s| {
                                s.status = StrategyStatus::Stopped;
                                s.set_config(
                                    Some(state_config.active_id().to_owned()),
                                    state_config.mode(),
                                    state_config.selection().cloned(),
                                );
                                s.pause_reason = pause_reason;
                                s.pause_mode = pause_mode;
                            })
                            .await;
                    }
                    None => {
                        self.clear_desired_config();
                        self.live_config = None;
                        self.state
                            .update(|s| {
                                s.status = StrategyStatus::Stopped;
                                s.clear_config();
                                s.pause_reason = pause_reason;
                                s.pause_mode = pause_mode;
                            })
                            .await;
                    }
                }
                self.broadcast_status(StrategyStatus::Stopped);
                self.persist_session(blocked_running).await;
                let _ = self.restore_dns_guard().await;
            }
        }
    }

    /// Закрывает статус Testing после подтверждённой отмены теста.
    ///
    /// Без этого вызывающие, которые не ставят финальный статус сами
    /// (обновление манифеста, правка user-списков, ошибка парсинга стратегии),
    /// оставляли daemon навсегда в Testing. active_strategy сохраняем, чтобы
    /// Resume оставался возможен.
    async fn close_testing_status(&mut self) {
        let resume = self.test_resume.take();
        self.clear_active_test_identity();
        let snapshot = self.state.snapshot().await;
        if snapshot.status != StrategyStatus::Testing {
            return;
        }
        let mut config = resume
            .as_ref()
            .and_then(|plan| plan.config())
            .or_else(|| self.config_from_snapshot(&snapshot));
        if let Some(invalid) = config.clone()
            && !self.config_in_manifest(&invalid)
        {
            // Манифест обновился, пока тест останавливался: конфигурация с
            // удалённой стратегией не возвращается в статус и не становится
            // одиночным general.
            tracing::warn!(
                strategy = invalid.active_id(),
                mode = ?invalid.mode(),
                "cancelled test configuration is gone from manifest, dropping it"
            );
            if self.desired_config.as_ref() == Some(&invalid)
                || self.last_strategy.as_deref() == Some(invalid.active_id())
            {
                self.clear_desired_config();
            }
            config = None;
        }
        if self.anticheat_present.is_none() {
            // Античит уже закрылся: устаревшая пометка паузы не должна
            // навсегда оставить обход в Paused без события закрытия.
            self.anticheat_pause = None;
        }
        if self.anticheat_pause.is_some() && config.is_none() {
            // Возобновлять нечего: пауза без конфигурации не должна
            // переживать закрытие теста.
            self.anticheat_pause = None;
        }
        match &config {
            Some(config) => self.set_desired_config(Some(config.clone())),
            None if snapshot.active_strategy.is_some()
                || snapshot.strategy_mode == StrategyMode::AdaptiveMix
                || resume
                    .as_ref()
                    .is_some_and(|plan| plan.strategy_id.is_some()) =>
            {
                self.clear_desired_config();
            }
            None => {}
        }
        self.live_config = if self.winws.is_some() {
            config.clone()
        } else {
            None
        };
        if let Some(mode) = self.anticheat_pause {
            // UDP-вариант после остановки тестовых процессов не жив: честная
            // пауза полная, пока сканер не применит режим заново.
            let mode = if mode == AnticheatPauseMode::Udp && self.winws.is_none() {
                AnticheatPauseMode::Full
            } else {
                mode
            };
            let state_config = config.clone();
            self.state
                .update(|s| {
                    s.status = StrategyStatus::Paused;
                    match &state_config {
                        Some(config) => s.set_config(
                            Some(config.active_id().to_owned()),
                            config.mode(),
                            config.selection().cloned(),
                        ),
                        None => s.clear_config(),
                    }
                    s.pause_reason = Some(PauseReason::Anticheat);
                    s.pause_mode = Some(mode);
                })
                .await;
            self.broadcast_status(StrategyStatus::Paused);
        } else if config.is_some()
            && resume.as_ref().is_some_and(|plan| {
                plan.status == StrategyStatus::Paused
                    && plan.pause_reason == Some(PauseReason::Manual)
            })
        {
            let state_config = config.clone();
            self.state
                .update(|s| {
                    s.status = StrategyStatus::Paused;
                    match &state_config {
                        Some(config) => s.set_config(
                            Some(config.active_id().to_owned()),
                            config.mode(),
                            config.selection().cloned(),
                        ),
                        None => s.clear_config(),
                    }
                    s.pause_reason = Some(PauseReason::Manual);
                    s.pause_mode = None;
                })
                .await;
            self.broadcast_status(StrategyStatus::Paused);
        } else {
            let state_config = config.clone();
            self.state
                .update(|s| {
                    s.status = StrategyStatus::Stopped;
                    match &state_config {
                        Some(config) => s.set_config(
                            Some(config.active_id().to_owned()),
                            config.mode(),
                            config.selection().cloned(),
                        ),
                        None => s.clear_config(),
                    }
                    s.pause_reason = None;
                    s.pause_mode = None;
                })
                .await;
            self.broadcast_status(StrategyStatus::Stopped);
        }
        // Прод-winws2 после отменённого теста не запущен: адаптер нельзя
        // оставлять на локальном DoH при статусе Stopped/Paused. Вызывающие,
        // которые сразу стартуют стратегию, применят DNS Guard заново.
        let _ = self.restore_dns_guard().await;
        self.persist_session(false).await;
    }

    /// Завершает отменённый тест после подтверждённого отсутствия winws2.
    async fn finish_cancelled_test(&mut self) {
        // Идентичность не стираем до восстановления: если скан в
        // restore_after_test снова найдёт живой winws2, статус обязан
        // показывать тот же прогон, а повторный TestCancelled не уйдёт.
        // Нормально завершённый заблокированный прогон сюда попадает только
        // ради восстановления и уведомления об отмене не получает.
        self.send_test_cancelled_notice_once();
        if self.test_restore_after_cancel && self.anticheat_present.is_none() {
            self.test_restore_after_cancel = false;
            let resume = self.test_resume.clone().unwrap_or(ResumePlan {
                status: StrategyStatus::Stopped,
                strategy_id: None,
                config: None,
                pause_reason: None,
                pause_mode: None,
                auto_pick: false,
                selected_strategy_ids: None,
                quick_check: false,
                test_run_id: None,
            });
            self.restore_after_test(resume, None).await;
        } else {
            self.test_restore_after_cancel = false;
            self.close_testing_status().await;
        }
        self.send_pending_test_cancel_notice();
        let suppress_auto_pick = self.suppress_auto_pick_after_cancel;
        self.suppress_auto_pick_after_cancel = false;
        if suppress_auto_pick {
            // Обновление правил и правка списков отменяют тест ради своей
            // операции, а не ради нового полного автоподбора.
            self.auto_pick_retry_after_test = false;
        } else if self.auto_pick_retry_after_test && !self.test_winws_unconfirmed {
            // Повтор расходуем только когда попытка действительно разрешилась;
            // блокировка античитом или сниффером сохраняет его на потом.
            if self.maybe_start_auto_pick().await {
                self.auto_pick_retry_after_test = false;
            }
        }
    }

    /// Периодически завершает тест, чья остановка ранее не подтвердилась.
    async fn recover_unconfirmed_test(&mut self) {
        let snapshot = self.state.snapshot().await;
        let stuck = self.test_winws_unconfirmed
            || (snapshot.status == StrategyStatus::Testing
                && !self.testing
                && self.test_done.is_none());
        if !stuck {
            return;
        }
        match Self::ensure_no_winws_running().await {
            Ok(()) => {
                self.test_winws_unconfirmed = false;
                self.finish_cancelled_test().await;
            }
            Err(e) => {
                tracing::debug!(error = %e, "test winws2 still running, recovery deferred");
            }
        }
    }

    fn send_pending_test_cancel_notice(&mut self) {
        if let Some(body) = self.test_cancel_notice.take() {
            let _ = self.events.send(DaemonEvent::Notification {
                title: "Тест отменён".into(),
                body,
                code: None,
            });
        }
    }

    /// Отменяет текущий тест и дожидается его задачи.
    ///
    /// `true` — тестовой задачи нет или её завершение подтверждено, можно
    /// менять статус и запускать прод-winws2. `false` — отмена упёрлась в
    /// таймаут: вызывающий обязан не спавнить прод и не показывать ложный
    /// финальный статус. Позднее завершение такой задачи закроет
    /// `handle_internal` по поколению отменённого теста.
    async fn cancel_test(&mut self) -> bool {
        self.cancel_test_inner(true).await
    }

    /// `close_status=false` только при shutdown daemon: сессию не гасим, чтобы
    /// обход, работавший до теста, поднялся после перезапуска службы.
    async fn cancel_test_inner(&mut self, close_status: bool) -> bool {
        let Some(done) = self.test_done.take() else {
            self.test_cancel = None;
            if self.testing {
                return false;
            }
            if self.test_winws_unconfirmed {
                match Self::ensure_no_winws_running().await {
                    Ok(()) => self.test_winws_unconfirmed = false,
                    Err(e) => {
                        tracing::warn!(error = %e, "test winws2 still running, cancel unconfirmed");
                        return false;
                    }
                }
            }
            if close_status {
                self.finish_cancelled_test().await;
            } else {
                self.finish_active_test_cancelled();
            }
            return true;
        };
        // Поколение меняем только при первой отмене: повторная отмена после
        // таймаута должна дождаться ту же задачу, а не увести поколение от
        // её позднего TestFinished.
        if self.test_cancel.is_some() {
            self.test_generation = self.test_generation.wrapping_add(1);
        }
        if let Some(cancel) = self.test_cancel.take() {
            let _ = cancel.send(true);
        }
        crate::strategy_test::cancel();
        // Отмена кооперативная и ограничена дедлайнами остановки winws2, но
        // диспетчер нельзя вешать навсегда на неучтённом зависании. При
        // таймауте приёмник возвращаем на место: тест честно остаётся
        // testing, а повторная отмена дождётся ту же задачу.
        let mut done = done;
        match tokio::time::timeout(std::time::Duration::from_secs(30), &mut done).await {
            Ok(_) => {
                // Возврат тестера не доказывает смерть winws2: подтверждаем
                // отсутствие любого экземпляра сканом до закрытия статуса/ack.
                self.testing = false;
                self.active_test_progress = None;
                match Self::ensure_no_winws_running().await {
                    Ok(()) => {
                        self.test_winws_unconfirmed = false;
                        if close_status {
                            self.finish_cancelled_test().await;
                        } else {
                            self.finish_active_test_cancelled();
                        }
                        true
                    }
                    Err(e) => {
                        let first = !self.test_winws_unconfirmed;
                        self.test_winws_unconfirmed = true;
                        tracing::warn!(error = %e, "test winws2 still running after tester return");
                        if first {
                            let _ = self.events.send(DaemonEvent::Notification {
                                title: "winws2 остался запущен".into(),
                                body: format!(
                                    "{e} Статус не изменён, пока запущенный winws2 не остановлен."
                                ),
                                code: None,
                            });
                        }
                        false
                    }
                }
            }
            Err(_) => {
                tracing::error!("strategy test cancellation timed out after 30s");
                self.test_done = Some(done);
                self.testing = true;
                false
            }
        }
    }

    /// Запускает пассивный сниффер на 10 секунд.
    async fn start_sniff(&mut self) -> PipeResponse {
        if self.sniffing {
            return PipeResponse::Err {
                message: "domain sniffing is already running".into(),
            };
        }
        self.sniffing = true;

        let started = tokio::task::spawn_blocking(|| {
            let (tx, rx) = mpsc::channel(64);
            let handle = Sniffer::new().start(tx)?;
            Ok::<_, DaemonError>((handle, rx))
        })
        .await;

        match started {
            Ok(Ok((handle, mut rx))) => {
                let internal_tx = self.internal_tx.clone();
                tokio::spawn(async move {
                    let mut domains: Vec<String> = Vec::new();
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                    loop {
                        match tokio::time::timeout_at(deadline, rx.recv()).await {
                            Ok(Some(SnifferEvent::BlockedDomain(domain))) => {
                                if !domains.contains(&domain) {
                                    domains.push(domain);
                                }
                            }
                            Ok(Some(SnifferEvent::Error(e))) => {
                                tracing::warn!(error = %e, "sniffer error");
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                    handle.stop();
                    drop(handle);
                    let _ = internal_tx
                        .send(InternalEvent::SnifferFinished(domains))
                        .await;
                });
                ack()
            }
            Ok(Err(e)) => {
                self.sniffing = false;
                err(e)
            }
            Err(e) => {
                self.sniffing = false;
                err(DaemonError::Sniffer(format!("sniff task: {e}")))
            }
        }
    }

    /// Предупреждает, если активная конфигурация не читает пользовательский список.
    async fn warn_if_strategy_ignores_user_list(&self, plan: &mut DomainChangePlan) {
        let snapshot = self.state.snapshot().await;
        let Some(config) = self.config_from_snapshot(&snapshot) else {
            return;
        };
        let presets: Vec<_> = config
            .ids()
            .into_iter()
            .filter_map(|id| {
                self.config
                    .manifest
                    .strategies
                    .iter()
                    .find(|preset| preset.id == id)
            })
            .collect();
        if presets.is_empty() {
            return;
        }
        let uses_user_list = presets.iter().any(|preset| {
            preset
                .args
                .iter()
                .any(|arg| arg.contains("list-general-user.txt"))
        });
        if !uses_user_list {
            plan.warnings.push(match &config {
                BypassConfig::Single { id } => format!(
                    "Стратегия '{id}' не использует list-general-user.txt — домен может не подействовать, пока не выбрана другая стратегия."
                ),
                BypassConfig::AdaptiveMix { selection } => format!(
                    "Адаптивный микс (general '{}') не использует list-general-user.txt — домен может не подействовать, пока не выбрана другая конфигурация.",
                    selection.general
                ),
            });
            return;
        }
        if let BypassConfig::AdaptiveMix { selection } = &config {
            let general_uses_user_list = presets
                .iter()
                .find(|preset| preset.id == selection.general)
                .is_some_and(|preset| {
                    preset
                        .args
                        .iter()
                        .any(|arg| arg.contains("list-general-user.txt"))
                });
            if !general_uses_user_list {
                plan.warnings.push(format!(
                    "В адаптивном миксе general-стратегия '{}' не использует list-general-user.txt — домен подействует только в группах, чьи стратегии читают этот список.",
                    selection.general
                ));
            }
        }
    }

    /// Храним не больше нескольких планов/бэкапов, чтобы не разрастаться в памяти.
    fn remember_plan(&mut self, plan: DomainChangePlan) {
        if self.pending_domains.len() >= MAX_REMEMBERED_CHANGES
            && let Some(oldest) = self
                .pending_domains
                .iter()
                .min_by_key(|(_, (seen, _))| *seen)
                .map(|(token, _)| token.clone())
        {
            self.pending_domains.remove(&oldest);
        }
        self.pending_domains
            .insert(plan.token.clone(), (Instant::now(), plan));
    }

    /// Сохраняет бэкап и в памяти, и на диске — откат переживет рестарт GUI/daemon.
    async fn remember_backup(&mut self, backup: user_lists::Backup, added: Vec<String>) {
        let to_save = backup.clone();
        let added_to_save = added.clone();
        let saved =
            tokio::task::spawn_blocking(move || user_lists::save_backup(&to_save, &added_to_save))
                .await;
        let persisted = matches!(saved, Ok(Ok(())));
        match saved {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(
                error = %e,
                "failed to persist domain backup; rollback works until restart"
            ),
            Err(e) => tracing::warn!(error = %e, "backup save task failed"),
        }

        let created_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis() as u64)
            .unwrap_or(0);
        let new_id = backup.id.clone();
        self.domain_backups.insert(
            backup.id.clone(),
            TrackedBackup {
                created_ms,
                backup,
                added,
            },
        );

        // Файл старого бэкапа удаляем только после успешной записи нового —
        // иначе при ошибке записи можно потерять последний рабочий откат.
        self.evict_oldest_backup(&new_id, persisted).await;
    }

    /// Один путь вытеснения для бэкапов из любых команд правки списков.
    async fn evict_oldest_backup(&mut self, new_id: &str, persisted: bool) {
        let oldest = if self.domain_backups.len() > MAX_REMEMBERED_CHANGES {
            self.domain_backups
                .iter()
                .min_by_key(|(_, tracked)| tracked.created_ms)
                .map(|(id, _)| id.clone())
        } else {
            None
        };
        if let Some(oldest) = oldest
            && oldest != new_id
        {
            self.domain_backups.remove(&oldest);
            if persisted {
                let removed =
                    tokio::task::spawn_blocking(move || user_lists::delete_backup(&oldest)).await;
                match removed {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "failed to delete evicted domain backup")
                    }
                    Err(e) => tracing::warn!(error = %e, "backup delete task failed"),
                }
            }
        }
    }

    /// Удаляет бэкап после успешного отката (в памяти и на диске).
    async fn forget_backup(&mut self, id: &str) {
        self.domain_backups.remove(id);
        let owned = id.to_string();
        let deleted = tokio::task::spawn_blocking(move || user_lists::delete_backup(&owned)).await;
        match deleted {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(error = %e, "failed to delete backup file"),
            Err(e) => tracing::warn!(error = %e, "backup delete task failed"),
        }
    }

    /// Перезапускает работающий обход, чтобы winws перечитал user-листы.
    ///
    /// `start_strategy` убивает старый процесс до старта нового; при временной
    /// занятости WinDivert делаем одну повторную попытку, иначе обход останется
    /// выключенным и GUI получит понятную ошибку.
    async fn restart_for_user_lists(&mut self) -> Result<bool> {
        // Основной winws не должен подниматься параллельно с тестовыми.
        let was_testing = self.testing || self.test_winws_unconfirmed;
        let interrupted_auto_pick = self.test_resume.as_ref().is_some_and(|plan| plan.auto_pick);
        if interrupted_auto_pick && !self.user_interacted {
            self.auto_pick_started = false;
            self.auto_pick_pending = true;
            self.auto_pick_retry_after_test = false;
            self.schedule_auto_pick_retry();
        }
        self.suppress_auto_pick_after_cancel = true;
        self.test_restore_after_cancel = false;
        if !self.cancel_test().await {
            if was_testing {
                self.test_cancel_notice = Some(
                    "Правка списков отменила тест стратегий; обход не восстановлен и остался выключен — включите его вручную, когда будете готовы."
                        .into(),
                );
            }
            return Err(DaemonError::Tester(
                "тест ещё останавливается; перезапуск обхода поверх тестового winws2 запрещён"
                    .into(),
            ));
        }
        let snapshot = self.state.snapshot().await;
        if snapshot.status != StrategyStatus::Running {
            if was_testing {
                // Правка списков молча отменяла тест и оставляла обход
                // выключенным: предупреждаем явно, как при обновлении правил.
                let body = if snapshot.status == StrategyStatus::Paused
                    && snapshot.pause_reason == Some(PauseReason::Anticheat)
                {
                    "Правка списков отменила тест стратегий; обход остался на паузе из-за античита."
                        .to_string()
                } else {
                    "Правка списков отменила тест стратегий; обход не восстановлен и остался выключен — включите его вручную, когда будете готовы."
                        .to_string()
                };
                let _ = self.events.send(DaemonEvent::Notification {
                    title: "Тест отменён".into(),
                    body,
                    code: None,
                });
            }
            return Ok(false);
        }
        let Some(config) = self.config_from_snapshot(&snapshot) else {
            return Ok(false);
        };
        tracing::info!(
            strategy = config.active_id(),
            mode = ?config.mode(),
            "restarting winws after user list change"
        );
        if let Err(first) = self.restart_active_config(config.clone()).await {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if let Err(e) = self.restart_active_config(config.clone()).await {
                if is_winws_live_blocker(&e) {
                    self.set_desired_config(Some(config));
                    self.persist_session(true).await;
                }
                return Err(DaemonError::Winws(format!(
                    "restart failed: {first}; retry: {e}"
                )));
            }
        }
        Ok(true)
    }

    /// Общий финал для очистки/правки/удаления доменов в user-листах:
    /// подхватываем уже сохранённый бэкап в память и перезапускаем winws.
    async fn finish_user_change(
        &mut self,
        changed: std::result::Result<crate::Result<user_lists::RawChange>, tokio::task::JoinError>,
    ) -> PipeResponse {
        let change = match changed {
            Ok(Ok(change)) => change,
            Ok(Err(e)) => return err(e),
            Err(e) => {
                return err(DaemonError::Sync(format!("user list task: {e}")));
            }
        };
        if !change.changed {
            return PipeResponse::Ok {
                data: ResponseData::UserListChanged(Box::new(UserListChanged {
                    changed: false,
                    count: 0,
                    backup_id: None,
                    restarted: false,
                })),
            };
        }
        if let Some(id) = change.backup_id.as_deref() {
            let id = id.to_string();
            let stored = tokio::task::spawn_blocking(user_lists::load_backups).await;
            if let Ok(backups) = stored
                && let Some((backup, added, created_ms)) =
                    backups.into_iter().find(|(backup, _, _)| backup.id == id)
            {
                self.domain_backups.insert(
                    id.clone(),
                    TrackedBackup {
                        created_ms,
                        backup,
                        added,
                    },
                );
                // user_lists уже записал файл на диск — вытесняем старые записи
                // тем же путём, что и в remember_backup().
                self.evict_oldest_backup(&id, true).await;
            }
        }
        match self.restart_for_user_lists().await {
            Ok(restarted) => PipeResponse::Ok {
                data: ResponseData::UserListChanged(Box::new(UserListChanged {
                    changed: true,
                    count: change.count,
                    backup_id: change.backup_id,
                    restarted,
                })),
            },
            Err(e) => err(format!(
                "{e}. Списки сохранены; проверьте статус обхода и при необходимости включите его вручную."
            )),
        }
    }

    /// Проверяет домен в отдельной задаче: проба идёт секунды и не должна
    /// останавливать диспетчер (античит-пауза, watchdog, статусы GUI).
    async fn start_probe(&self, host: String, respond: mpsc::Sender<PipeResponse>) {
        let host = match user_lists::validate_domain(&host) {
            Ok(host) => host,
            Err(detail) => {
                let _ = respond.send(err(detail)).await;
                return;
            }
        };
        // Семафор держим до конца пробы; при переполнении клиент получает
        // понятную ошибку вместо очереди из сотен исходящих соединений.
        let Ok(permit) = Arc::clone(&self.probe_slots).try_acquire_owned() else {
            let _ = respond
                .send(err("слишком много одновременно проверяемых доменов"))
                .await;
            return;
        };
        let bypass_active = self.state.snapshot().await.status == StrategyStatus::Running;
        let tester = Arc::clone(&self.tester);
        tokio::spawn(async move {
            let _permit = permit;
            // Если gui отвалился, дальше гонять DoH/TLS бессмысленно.
            let mut probe = tokio::select! {
                probe = tester.probe_host(&host) => probe,
                _ = respond.closed() => return,
            };
            probe.bypass_active = bypass_active;
            let _ = respond
                .send(PipeResponse::Ok {
                    data: ResponseData::HostProbe(Box::new(probe)),
                })
                .await;
        });
    }

    /// Применяет план после подтверждения в GUI; при неудачном рестарте откатывает файлы.
    async fn apply_domain_change(&mut self, token: String) -> PipeResponse {
        let Some((created, plan)) = self.pending_domains.remove(&token) else {
            return err("unknown domain change plan; run preview again");
        };
        if created.elapsed() > DOMAIN_PLAN_TTL {
            return err("domain change plan expired; run preview again");
        }

        let applied = match tokio::task::spawn_blocking(move || user_lists::apply(&plan)).await {
            Ok(Ok(applied)) => applied,
            Ok(Err(e)) => return err(e),
            Err(e) => return err(DaemonError::Sync(format!("domain apply task: {e}"))),
        };

        // Сначала фиксируем бэкап на диске: после этого файлы уже изменены,
        // и крэш daemon до рестарта winws не должен оставить изменения без отката.
        self.remember_backup(applied.backup.clone(), applied.added.clone())
            .await;

        match self.restart_for_user_lists().await {
            Ok(restarted) => PipeResponse::Ok {
                data: ResponseData::DomainChangeApplied(Box::new(AppliedDomainChange {
                    backup_id: applied.backup.id,
                    added: applied.added,
                    restarted,
                })),
            },
            Err(e) => {
                let backup = applied.backup;
                let restore = tokio::task::spawn_blocking({
                    let backup = backup.clone();
                    move || user_lists::rollback(&backup)
                })
                .await;
                match restore {
                    Ok(Ok(())) => {
                        // Изменение уже откачено — предлагать тот же откат больше нельзя.
                        self.forget_backup(&backup.id).await;
                        err(format!(
                            "{e}. Списки откачены; проверьте статус обхода и при необходимости включите его вручную."
                        ))
                    }
                    Ok(Err(rollback_error)) => err(format!(
                        "{e}. Не удалось откатить списки: {rollback_error}. backup_id: {}",
                        backup.id
                    )),
                    Err(task_error) => err(format!(
                        "{e}. Не удалось откатить списки: {task_error}. backup_id: {}",
                        backup.id
                    )),
                }
            }
        }
    }

    /// Восстанавливает user-листы и перезапускает обход, если он работал.
    async fn rollback_domain_change(&mut self, backup_id: String) -> PipeResponse {
        let Some(tracked) = self.domain_backups.get(&backup_id).cloned() else {
            return err("unknown backup id; nothing to roll back");
        };

        let restored = tokio::task::spawn_blocking({
            let backup = tracked.backup.clone();
            move || user_lists::rollback(&backup)
        })
        .await;
        match restored {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return err(e),
            Err(e) => return err(DaemonError::Sync(format!("domain rollback task: {e}"))),
        }
        match self.restart_for_user_lists().await {
            Ok(_) => {
                self.forget_backup(&backup_id).await;
                ack()
            }
            Err(e) => err(format!(
                "{e}. Списки восстановлены; проверьте статус обхода и при необходимости включите его вручную."
            )),
        }
    }

    /// Скачивает и проверяет подписанный бандл правил в отдельной задаче.
    async fn start_update(&mut self, respond: mpsc::Sender<PipeResponse>) {
        let flag = Arc::clone(&self.updating);
        let internal_tx = self.internal_tx.clone();
        let current_rules_version = self.manifest_tx.borrow().rules_version.clone();
        tokio::spawn(async move {
            let _guard = UpdateGuard(flag);
            // Тот же клиент, что и для релизов: https_only и проверка редиректов.
            let client = match update_client() {
                Ok(client) => client,
                Err(e) => {
                    let _ = respond.send(err(e)).await;
                    return;
                }
            };

            match updater::update_rules(&client, &current_rules_version).await {
                Ok(updater::RulesUpdateOutcome::AlreadyCurrent {
                    installed,
                    available,
                }) => {
                    tracing::info!(installed, available, "rules bundle already current");
                    let _ = respond.send(ack()).await;
                }
                Ok(updater::RulesUpdateOutcome::Updated(manifest)) => {
                    let (applied_tx, applied_rx) = oneshot::channel::<()>();
                    if internal_tx
                        .send(InternalEvent::ManifestUpdated {
                            manifest: Box::new(manifest),
                            applied: applied_tx,
                        })
                        .await
                        .is_err()
                    {
                        let _ = respond
                            .send(err(DaemonError::Sync("daemon dispatcher stopped".into())))
                            .await;
                        return;
                    }
                    match tokio::time::timeout(Duration::from_secs(30), applied_rx).await {
                        Ok(Ok(())) => {
                            let _ = respond.send(ack()).await;
                        }
                        Ok(Err(_)) => {
                            let _ = respond
                                .send(err(DaemonError::Sync("manifest apply task dropped".into())))
                                .await;
                        }
                        Err(_) => {
                            let _ = respond
                                .send(err(DaemonError::Sync("manifest apply timed out".into())))
                                .await;
                        }
                    }
                }
                Err(e) => {
                    let _ = respond.send(err(e)).await;
                }
            }
        });
    }

    /// Честный Stopped без обязательства возобновления.
    async fn mark_stopped_without_pause(&mut self) {
        self.anticheat_pause = None;
        self.clear_desired_config();
        self.live_config = None;
        self.state
            .update(|s| {
                s.status = StrategyStatus::Stopped;
                s.clear_config();
                s.pause_reason = None;
                s.pause_mode = None;
            })
            .await;
        self.broadcast_status(StrategyStatus::Stopped);
        self.persist_session(false).await;
    }

    async fn mark_paused_config(&mut self, config: BypassConfig) -> bool {
        if !self.config_in_manifest(&config) {
            tracing::warn!(
                strategy = config.active_id(),
                mode = ?config.mode(),
                "anticheat pause configuration is gone from manifest, stopping instead"
            );
            self.mark_stopped_without_pause().await;
            return false;
        }
        self.set_desired_config(Some(config.clone()));
        self.live_config = None;
        self.state
            .update(|s| {
                s.status = StrategyStatus::Paused;
                s.set_config(
                    Some(config.active_id().to_owned()),
                    config.mode(),
                    config.selection().cloned(),
                );
                s.pause_reason = Some(PauseReason::Anticheat);
                s.pause_mode = Some(AnticheatPauseMode::Full);
            })
            .await;
        self.broadcast_status(StrategyStatus::Paused);
        // Пауза из-за античита не должна «оживать» после рестарта службы,
        // но полный выбор микса сохраняется для Resume в этой сессии.
        self.persist_session(false).await;
        true
    }

    /// Античит обнаружен: применяем режим паузы из сработавшего правила.
    ///
    /// `true` — пауза действительно применена (или обход и так не работал),
    /// сканер может считать её активной. `false` — остановка не подтверждена,
    /// сканер обязан повторить событие на следующем проходе.
    async fn on_anticheat_detected(&mut self, process: String, mode: AnticheatPauseMode) -> bool {
        let already_present = matches!(
            &self.anticheat_present,
            Some((known, known_mode)) if known == &process && *known_mode == mode
        );
        self.anticheat_present = Some((process.clone(), mode));
        let snapshot = self.state.snapshot().await;
        // Paused + Anticheat — повторное применение после правки правил
        // (например, переход с полной паузы на UDP).
        let reapplying = snapshot.status == StrategyStatus::Paused
            && snapshot.pause_reason == Some(PauseReason::Anticheat);
        let testing_resume = if snapshot.status == StrategyStatus::Testing {
            self.test_resume.clone()
        } else {
            None
        };
        // Обязательство паузы/resume есть только если обход работал или уже
        // стоял на античит-паузе. Выключенный или ручная пауза до теста не
        // должны сами включаться из-за античита. Уже существующая
        // неподтверждённая пауза тоже обязательство: повторный проход не
        // имеет права получить ack при живом winws2.
        let obligation = snapshot.status == StrategyStatus::Running
            || reapplying
            || snapshot.pause_reason == Some(PauseReason::Anticheat)
            || self.anticheat_pause.is_some()
            || testing_resume.as_ref().is_some_and(|plan| {
                plan.status == StrategyStatus::Running
                    || plan.pause_reason == Some(PauseReason::Anticheat)
            });
        // Даже без обязательства resume тестовый или собственный winws2
        // обязан подтверждённо умереть до ack.
        let stop_obligation = obligation
            || snapshot.status == StrategyStatus::Testing
            || self.testing
            || self.test_winws_unconfirmed
            || self.winws.is_some()
            || self.winws_unconfirmed;
        if !stop_obligation {
            let _ = self.events.send(DaemonEvent::AnticheatDetected {
                process,
                mode: AnticheatPauseMode::Full,
            });
            return true;
        }
        if obligation
            && (snapshot.status == StrategyStatus::Testing
                || self.testing
                || self.test_winws_unconfirmed)
        {
            self.test_restore_after_cancel = true;
        }
        if self.test_resume.as_ref().is_some_and(|plan| plan.auto_pick) && !self.user_interacted {
            // Античит прервал стартовый автоподбор до измерения: попытка не
            // считается использованной и повторится после закрытия античита.
            self.auto_pick_started = false;
            self.auto_pick_pending = true;
        }

        if !self.cancel_test().await {
            // Тестовый winws2 ещё может жить: UDP-вариант поверх него не
            // запускаем и ложную паузу не показываем. Сканер повторит
            // событие, пока смерть процесса не подтвердится сканом.
            if obligation {
                self.anticheat_pause = Some(AnticheatPauseMode::Full);
            }
            if !already_present {
                let _ = self.events.send(DaemonEvent::Notification {
                    title: "Обнаружен античит".into(),
                    body: format!(
                        "Обнаружен античит {process}; тест ещё останавливается, пауза применится после его завершения."
                    ),
                    code: None,
                });
            }
            return false;
        }
        if !obligation {
            // finish_cancelled_test уже вернул исходный Stopped/ручную паузу.
            let _ = self.events.send(DaemonEvent::AnticheatDetected {
                process,
                mode: AnticheatPauseMode::Full,
            });
            return true;
        }
        if !self.stop_winws().await {
            // Процесс ещё может жить: ложную паузу не показываем, сканер
            // повторит остановку на следующем проходе.
            self.anticheat_pause = Some(AnticheatPauseMode::Full);
            if !already_present {
                let _ = self.events.send(DaemonEvent::Notification {
                    title: "Обнаружен античит".into(),
                    body:
                        "winws2 не остановился; пауза пока не применена, остановка будет повторена."
                            .into(),
                    code: None,
                });
            }
            return false;
        }
        if let Err(e) = Self::ensure_no_winws_running().await {
            self.anticheat_pause = Some(AnticheatPauseMode::Full);
            tracing::warn!(error = %e, "winws2 still running, anticheat pause unconfirmed");
            if !already_present {
                let _ = self.events.send(DaemonEvent::Notification {
                    title: "Обнаружен античит".into(),
                    body: format!("{e} Пауза пока не применена, остановка будет повторена."),
                    code: None,
                });
            }
            return false;
        }

        let current = self.state.snapshot().await;
        let active_id = current
            .active_strategy
            .clone()
            .or_else(|| snapshot.active_strategy.clone())
            .or_else(|| {
                testing_resume
                    .as_ref()
                    .and_then(|plan| plan.strategy_id.clone())
            });
        let config = self
            .config_from_snapshot(&current)
            .or_else(|| self.config_from_snapshot(&snapshot))
            .or_else(|| testing_resume.as_ref().and_then(|plan| plan.config()))
            .or_else(|| {
                active_id
                    .as_deref()
                    .and_then(|id| self.known_config_for_id(id))
                    .filter(|config| {
                        (current.strategy_mode != StrategyMode::AdaptiveMix
                            && snapshot.strategy_mode != StrategyMode::AdaptiveMix)
                            || matches!(config, BypassConfig::AdaptiveMix { .. })
                    })
            });
        // Из полной античит-паузы во время теста UDP-вариант не поднимаем:
        // до теста обход уже был полностью остановлен античитом.
        let allow_udp = mode == AnticheatPauseMode::Udp
            && config
                .as_ref()
                .is_some_and(|config| self.config_in_manifest(config))
            && (snapshot.status == StrategyStatus::Running
                || reapplying
                || (snapshot.status == StrategyStatus::Stopped && self.anticheat_pause.is_some())
                || testing_resume
                    .as_ref()
                    .is_some_and(|plan| plan.status == StrategyStatus::Running));
        let mut effective = AnticheatPauseMode::Full;
        if allow_udp && let Some(config) = config.clone() {
            // UDP-режим оставляет TCP-обход, но убирает UDP/QUIC-блоки.
            // Для микса вариант берётся из provenance builder; если TCP-
            // профилей нет, откатываемся к полной паузе, а не к general.
            self.anticheat_pause = Some(AnticheatPauseMode::Udp);
            match self
                .start_config_variant(config.clone(), AnticheatPauseMode::Udp)
                .await
            {
                Ok(()) => effective = AnticheatPauseMode::Udp,
                Err(e) if is_winws_live_blocker(&e) => {
                    tracing::warn!(
                        error = %e,
                        "UDP pause blocked by live winws2, anticheat pause unconfirmed"
                    );
                    self.anticheat_pause = Some(AnticheatPauseMode::Full);
                    if self.winws.is_some() {
                        self.mark_running_config(&config).await;
                    } else {
                        // UDP-процесса нет: статус не должен показывать Udp.
                        self.mark_stopped_preserving_config(&config).await;
                    }
                    if !already_present {
                        let _ = self.events.send(DaemonEvent::Notification {
                            title: "Обнаружен античит".into(),
                            body: "winws2 не остановился; пауза пока не применена, остановка будет повторена."
                                .into(),
                            code: None,
                        });
                    }
                    return false;
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "UDP pause unavailable, falling back to full stop"
                    );
                    self.anticheat_pause = Some(AnticheatPauseMode::Full);
                }
            }
        } else {
            self.anticheat_pause = Some(AnticheatPauseMode::Full);
        }
        if effective == AnticheatPauseMode::Full {
            match config {
                Some(config) if self.config_in_manifest(&config) => {
                    let _ = self.mark_paused_config(config).await;
                }
                _ => {
                    // Паузу без полной конфигурации из манифеста не ставим
                    // и не оставляем обязательство возобновления.
                    self.mark_stopped_without_pause().await;
                }
            }
            let _ = self.restore_dns_guard().await;
        }

        // Событие отправляется после смены статуса: GUI сразу видит актуальную паузу.
        let _ = self.events.send(DaemonEvent::AnticheatDetected {
            process,
            mode: effective,
        });
        true
    }

    /// Античит закрылся: возобновляем полную стратегию, если пауза была из-за него.
    async fn on_anticheat_closed(&mut self) {
        self.anticheat_present = None;
        let snapshot = self.state.snapshot().await;
        if self.testing || self.test_winws_unconfirmed || snapshot.status == StrategyStatus::Testing
        {
            // Закрытие во время теста или неподтверждённой отмены меняет
            // только план восстановления: работавший/античит-пауза обход
            // после подтверждённой остановки поднимется полностью,
            // выключенный или ручная пауза сами не включатся.
            if self.test_resume.is_none() && self.anticheat_pause.is_some() {
                let config = self.config_from_snapshot(&snapshot).or_else(|| {
                    [self.desired_config.clone(), self.live_config.clone()]
                        .into_iter()
                        .flatten()
                        .find(|config| {
                            snapshot.strategy_mode != StrategyMode::AdaptiveMix
                                || matches!(config, BypassConfig::AdaptiveMix { .. })
                        })
                });
                self.test_resume = Some(ResumePlan {
                    status: StrategyStatus::Running,
                    strategy_id: config.as_ref().map(|config| config.active_id().to_owned()),
                    config,
                    pause_reason: None,
                    pause_mode: None,
                    auto_pick: false,
                    selected_strategy_ids: None,
                    quick_check: false,
                    test_run_id: None,
                });
                self.test_restore_after_cancel = true;
            }
            if let Some(plan) = self.test_resume.as_mut()
                && (plan.pause_reason == Some(PauseReason::Anticheat)
                    || self.anticheat_pause.is_some())
            {
                if plan.status == StrategyStatus::Paused
                    && plan.pause_reason == Some(PauseReason::Anticheat)
                {
                    plan.status = StrategyStatus::Running;
                }
                if plan.status == StrategyStatus::Running {
                    plan.pause_reason = None;
                    plan.pause_mode = None;
                }
            }
            self.anticheat_pause = None;
            if self.auto_pick_pending && !self.auto_pick_started && !self.user_interacted {
                self.auto_pick_retry_after_test = true;
            }
            let _ = self.events.send(DaemonEvent::AnticheatClosed);
            if self.test_winws_unconfirmed {
                self.recover_unconfirmed_test().await;
            }
            return;
        }
        let should_resume =
            snapshot.pause_reason == Some(PauseReason::Anticheat) || self.anticheat_pause.is_some();
        if !should_resume
            || (snapshot.status != StrategyStatus::Paused
                && snapshot.status != StrategyStatus::Running
                && snapshot.status != StrategyStatus::Stopped)
        {
            self.anticheat_pause = None;
            let _ = self.events.send(DaemonEvent::AnticheatClosed);
            self.maybe_start_auto_pick().await;
            return;
        }
        if snapshot.status == StrategyStatus::Running
            && self.winws.is_some()
            && self.winws_variant.is_none()
        {
            // Полная конфигурация уже жива, пауза была только
            // неподтверждённой.
            self.anticheat_pause = None;
            if let Some(config) = self.config_from_snapshot(&snapshot).or_else(|| {
                snapshot
                    .active_strategy
                    .as_deref()
                    .and_then(|id| self.known_config_for_id(id))
            }) {
                self.mark_running_config(&config).await;
            }
            let _ = self.events.send(DaemonEvent::AnticheatClosed);
            self.maybe_start_auto_pick().await;
            return;
        }

        self.anticheat_pause = None;
        let config = self.config_from_snapshot(&snapshot).or_else(|| {
            [self.desired_config.clone(), self.live_config.clone()]
                .into_iter()
                .flatten()
                .find(|config| {
                    snapshot.strategy_mode != StrategyMode::AdaptiveMix
                        || matches!(config, BypassConfig::AdaptiveMix { .. })
                })
        });
        match config {
            Some(config) => {
                if let Err(e) = self.start_config(config.clone()).await {
                    tracing::warn!(error = %e, "failed to resume bypass after anticheat");
                    if is_winws_still_running(&e) || self.winws.is_some() {
                        // Ошибка могла случиться до остановки UDP-варианта:
                        // показываем фактический живой процесс и его режим.
                        self.anticheat_pause = self.winws_variant;
                        self.mark_running_config(&config).await;
                    } else if is_winws_live_blocker(&e) {
                        self.mark_stopped_preserving_config(&config).await;
                        self.set_desired_config(Some(config));
                        self.persist_session(true).await;
                    } else {
                        self.mark_stopped_preserving_config(&config).await;
                    }
                }
            }
            None => {
                self.clear_desired_config();
                self.live_config = None;
                self.state
                    .update(|s| {
                        s.status = StrategyStatus::Stopped;
                        s.clear_config();
                        s.pause_reason = None;
                        s.pause_mode = None;
                    })
                    .await;
                self.broadcast_status(StrategyStatus::Stopped);
                self.persist_session(false).await;
                let _ = self.restore_dns_guard().await;
            }
        }
        let _ = self.events.send(DaemonEvent::AnticheatClosed);
        self.maybe_start_auto_pick().await;
    }

    /// Watchdog просит переключиться на резервную стратегию.
    async fn on_watchdog_switch(&mut self, from: String, to: String) {
        // Пользователь мог выключить самолечение, пока шла проверка.
        if !self.watchdog_tx.borrow().enabled {
            return;
        }
        let snapshot = self.state.snapshot().await;
        if snapshot.status != StrategyStatus::Running
            || snapshot.active_strategy.as_deref() != Some(from.as_str())
            // Пауза из-за античита не должна сбрасываться самолечением.
            || snapshot.pause_reason == Some(PauseReason::Anticheat)
        {
            return;
        }

        let Some(current_config) = self
            .live_config
            .clone()
            .filter(|config| config.active_id() == from.as_str())
            .or_else(|| {
                self.config_from_snapshot(&snapshot)
                    .filter(|config| config.active_id() == from.as_str())
            })
        else {
            return;
        };
        if to == from {
            return;
        }
        // В миксе watchdog меняет только general: youtube_google и discord
        // сохраняются, а новый микс собирается до остановки текущего.
        let new_config = current_config.with_general(to.clone());
        let prepared = match self.prepare_bypass(new_config.clone()).await {
            Ok(prepared) => prepared,
            Err(e) => {
                tracing::warn!(error = %e, "watchdog rebuild failed; keeping current bypass");
                let _ = self.events.send(DaemonEvent::Notification {
                    title: "Не удалось переключить стратегию".into(),
                    body: e.to_string(),
                    code: None,
                });
                return;
            }
        };
        let rollback = self.prepare_rollback(&snapshot, &new_config).await;
        if self.winws.is_some() && rollback.is_none() {
            tracing::warn!(
                "watchdog switch skipped: previous bypass configuration cannot be prepared for rollback"
            );
            return;
        }

        tracing::info!(
            from = from.as_str(),
            to = to.as_str(),
            mode = ?new_config.mode(),
            "watchdog switching strategy"
        );
        match self
            .start_prepared_with_rollback(prepared, None, rollback)
            .await
        {
            Ok(()) => {
                let _ = self.events.send(DaemonEvent::StrategySwitched {
                    from,
                    to,
                    reason: "watchdog: active strategy stopped working".into(),
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "watchdog switch failed");
                if self.winws.is_some() {
                    // Жив может быть прежний, откаченный или уже новый
                    // процесс: статус берём из фактического handle и полной
                    // известной конфигурации, а не из from/to.
                    self.mark_running_config(&current_config).await;
                } else if is_winws_live_blocker(&e) {
                    self.mark_stopped_preserving_config(&new_config).await;
                    self.set_desired_config(Some(new_config.clone()));
                    self.persist_session(true).await;
                }
                let _ = self.events.send(DaemonEvent::Notification {
                    title: "Не удалось переключить стратегию".into(),
                    body: e.to_string(),
                    code: None,
                });
            }
        }
    }

    /// Применяет новый манифест и перезапускает активную стратегию.
    async fn on_manifest_updated(&mut self, mut manifest: Manifest) {
        manifest.deduplicate_strategies();
        // Идущий тест работал на старых Args — его результаты больше не пригодны,
        // а его TestFinished не должен поднимать winws поверх нового манифеста.
        // При таймауте отмены манифест всё равно обновляем, но рестарт ниже
        // возможен только из Running, а общий путь старта заблокирует запуск
        // поверх ещё живого тестового winws2.
        let was_testing = self.testing || self.test_winws_unconfirmed;
        let interrupted_auto_pick = self.test_resume.as_ref().is_some_and(|plan| plan.auto_pick);
        if interrupted_auto_pick && !self.user_interacted {
            // Системная отмена не расходует стартовый автоподбор, но и не
            // запускает его немедленно поверх обновления правил.
            self.auto_pick_started = false;
            self.auto_pick_pending = true;
            self.auto_pick_retry_after_test = false;
            self.schedule_auto_pick_retry();
        }
        self.suppress_auto_pick_after_cancel = true;
        self.test_restore_after_cancel = false;
        let test_cancelled = self.cancel_test().await;
        if !test_cancelled {
            tracing::warn!("manifest updated while cancelled strategy test is still stopping");
            if was_testing {
                self.test_cancel_notice = Some(
                    "Обновление правил отменило тест стратегий; обход не восстановлен и остался выключен — включите его вручную, когда будете готовы."
                        .into(),
                );
            }
        }
        let rules_version = manifest.rules_version.clone();
        let suppression_decision = self.auto_pick_suppression.as_ref().map(|suppression| {
            suppression_on_rules_update(
                suppression,
                &self.config.manifest.rules_version,
                &rules_version,
                crate::auto_pick_state::now_ms(),
            )
        });
        self.config.manifest = manifest.clone();
        match suppression_decision {
            Some(SuppressionOnRulesUpdate::Activate) => {
                // Манифест вернулся к версии подавления: автоподбор не
                // должен стартовать поверх selective-выбора человека.
                self.auto_pick_started = true;
                self.auto_pick_pending = false;
                self.user_interacted = true;
                self.auto_pick_retry_after_test = false;
                self.auto_pick_retry_not_before = None;
            }
            Some(SuppressionOnRulesUpdate::Clear) => {
                // Новые правила — новый повод для автоподбора на следующем
                // старте; текущий запуск по-прежнему не трогаем поверх
                // человека, поэтому флаги взаимодействия не сбрасываем.
                self.auto_pick_suppression = None;
                let running = self.session_running;
                self.persist_session(running).await;
            }
            Some(SuppressionOnRulesUpdate::Keep) | None => {}
        }
        // Отмена теста могла упереться в таймаут: хранимый план восстановления
        // переживает обновление манифеста и не должен воскрешать удалённую
        // стратегию при позднем завершении или очистке зомби.
        if let Some(plan) = self.test_resume.as_mut() {
            let _ = sanitize_resume_plan_fields(plan, |id| {
                manifest.strategies.iter().any(|preset| preset.id == id)
            });
        }
        // Итоги по старым правилам нельзя сливать с новым манифестом или
        // отдавать watchdog как актуальные резервные варианты.
        let _ = self.results_tx.send(Vec::new());
        let _ = self.manifest_tx.send(manifest.clone());
        self.state
            .update(|s| s.rules_version = Some(rules_version.clone()))
            .await;

        // Исправление прежнего бага: список античитов из нового манифеста
        // применялся только после перезапуска службы. Пользовательские правила
        // (custom_rules) при этом не перезаписываем.
        if !self.anticheat_config.custom_rules {
            let updated = crate::anticheat_config::defaults_with_preferences(
                &manifest,
                self.anticheat_config.enabled,
                self.anticheat_config.scan_interval_secs,
            );
            // Пишем дефолты на диск: иначе после перезапуска службы вернётся
            // старый список, хотя GUI уже показывал новый.
            let to_save = updated.clone();
            let saved =
                tokio::task::spawn_blocking(move || crate::anticheat_config::save(&to_save)).await;
            match saved {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::warn!(error = %e, "failed to persist anticheat defaults"),
                Err(e) => tracing::warn!(error = %e, "anticheat defaults save task failed"),
            }
            self.anticheat_config = updated.clone();
            let _ = self.anticheat_tx.send(updated.clone());
            // Сканер слушает rescan, а не config_rx: новые правила манифеста
            // должны действовать сразу, без ожидания до 30 с.
            let generation = self.anticheat_rescan_tx.borrow().wrapping_add(1);
            let _ = self.anticheat_rescan_tx.send(generation);
        }

        let _ = self.events.send(DaemonEvent::Notification {
            title: "Правила обновлены".into(),
            body: if was_testing && test_cancelled {
                format!(
                    "Версия правил: {rules_version}. Тест отменён, обход выключен — включите его вручную."
                )
            } else if was_testing {
                format!("Версия правил: {rules_version}. Тест ещё останавливается.")
            } else {
                format!("Версия правил: {rules_version}")
            },
            code: Some("rules_updated".into()),
        });

        let snapshot = self.state.snapshot().await;
        let displayed_config = self.config_from_snapshot(&snapshot);
        let current_config = if self.winws.is_some() {
            self.live_config.clone().or(displayed_config)
        } else {
            displayed_config.or_else(|| self.desired_config.clone())
        };
        // Проверяем все id конфигурации: удаление youtube_google или discord
        // инвалидирует весь микс и не превращается в одиночный general.
        let invalid_current = match &current_config {
            Some(config) => !self.config_in_manifest(config),
            None => {
                snapshot.strategy_mode == StrategyMode::AdaptiveMix
                    || self
                        .desired_config
                        .as_ref()
                        .is_some_and(|config| !self.config_in_manifest(config))
                    || self
                        .live_config
                        .as_ref()
                        .is_some_and(|config| !self.config_in_manifest(config))
            }
        };
        if invalid_current {
            // UDP-пауза тоже держит живой winws2: процесс останавливаем при
            // любом статусе. Статус Running снимаем только после
            // подтверждённой остановки.
            let stopped = self.winws.is_none() || self.stop_winws().await;
            if stopped {
                let was_active_status = matches!(
                    snapshot.status,
                    StrategyStatus::Running | StrategyStatus::Paused
                );
                self.live_config = None;
                self.clear_desired_config();
                self.anticheat_pause = None;
                self.state
                    .update(|s| {
                        if s.status != StrategyStatus::Testing {
                            s.status = StrategyStatus::Stopped;
                        }
                        s.clear_config();
                        s.pause_reason = None;
                        s.pause_mode = None;
                    })
                    .await;
                if was_active_status {
                    self.broadcast_status(StrategyStatus::Stopped);
                }
                self.persist_session(false).await;
                if was_active_status {
                    let _ = self.restore_dns_guard().await;
                }
            } else if let Some(config) = current_config {
                tracing::warn!(
                    strategy = config.active_id(),
                    mode = ?config.mode(),
                    "removed bypass configuration winws2 did not stop after manifest update"
                );
                self.live_config = Some(config.clone());
                self.set_desired_config(Some(config.clone()));
                self.mark_running_config(&config).await;
            } else {
                tracing::warn!(
                    "incomplete bypass configuration winws2 did not stop after manifest update"
                );
            }
        } else if let Some(config) = current_config {
            if self.winws.is_none() {
                self.live_config = None;
            }
            self.set_desired_config(Some(config.clone()));
            if snapshot.status == StrategyStatus::Running
                && let Err(e) = self.restart_active_config(config.clone()).await
            {
                tracing::warn!(error = %e, "failed to restart bypass after manifest update");
                if is_winws_live_blocker(&e) {
                    self.set_desired_config(Some(config));
                    self.persist_session(true).await;
                } else if self.winws.is_some() {
                    // Подготовка нового микса могла упасть до остановки:
                    // текущий процесс и его полная конфигурация остаются.
                    self.mark_running_config(&config).await;
                }
            }
        }
    }

    /// Рассылает событие смены статуса.
    fn broadcast_status(&self, status: StrategyStatus) {
        let _ = self.events.send(DaemonEvent::StatusChanged { status });
    }
}

/// Запускает daemon: init, bootstrap, ASN-детект, pipe-сервер, фоновые задачи.
pub async fn run_main(
    shutdown: Option<oneshot::Receiver<()>>,
    ready: Option<oneshot::Sender<()>>,
) -> Result<()> {
    tracing::info!("OTD-Bypass daemon starting");

    // Идентификатор запуска генерируем сразу, до pipe-сервера и главного
    // цикла команд: первый статус не должен ждать первый вызов CSPRNG.
    // Прогрев ограничен таймаутом, поэтому зависший CSPRNG не задержит
    // bootstrap и обработку shutdown дольше предела прогрева.
    warm_up_daemon_boot_id().await;

    // Bootstrap: разворачиваем zapret и манифест из assets в ProgramData.
    // Копирование файлов блокирующее — уводим в spawn_blocking.
    match tokio::task::spawn_blocking(crate::paths::bootstrap_from_assets).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!(error = %e, "bootstrap from assets failed, continuing"),
        Err(e) => tracing::warn!(error = %e, "bootstrap task failed, continuing"),
    }

    // Закрываем дерево данных от записи интерактивному пользователю: служба
    // SYSTEM запускает winws.exe из zapret\bin, и подмена файла там равна
    // исполнению кода от SYSTEM. Права уже выставлены установщиком; здесь
    // повторное применение на случай, если каталог пересоздали.
    match tokio::task::spawn_blocking(|| {
        let dir = crate::paths::data_dir()?;
        shared::security::harden_private_tree(&dir, false).map_err(DaemonError::Sync)
    })
    .await
    {
        Ok(Ok(report)) => {
            tracing::info!(summary = %report.summary(), "data tree acl applied");
            if let Some((path, error)) = report.failures.first() {
                tracing::error!(path = %path.display(), %error, "failed to protect data tree");
            }
        }
        Ok(Err(e)) => tracing::warn!(error = %e, "failed to apply data tree acl"),
        Err(e) => tracing::warn!(error = %e, "data tree acl task failed"),
    }

    // Единый TLS-провайдер ring для reqwest/hickory/quinn (без паники при старте).
    // ring намеренно: post-quantum из aws-lc-rs нам не нужен, а зависимость уже есть.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let config = DaemonConfig::load()?;
    // Сохранённое состояние читаем и очищаем от будущих меток в
    // `spawn_blocking` и дожидаемся результата до создания ядра и обработки
    // команд GUI: fire-and-forget мог бы гоняться с `persist_session`.
    // Паника задачи загрузки не превращается в пустое состояние: после одного
    // повтора старт завершается ошибкой до создания ядра, чтобы не стереть
    // сохранённое подавление и не запустить автоподбор вслепую.
    let loaded_saved_state =
        load_saved_state_fail_closed(&config.manifest.rules_version, load_saved_state).await?;
    if let Err(e) = updater::record_installed_version() {
        tracing::warn!(error = %e, "failed to record installed version");
    }
    let state = SharedState::new();
    state
        .update(|s| s.rules_version = Some(config.manifest.rules_version.clone()))
        .await;

    let tester = Arc::new(StrategyTester::new()?);
    let initial_targets = tester
        .resolve_targets(&TestTarget::default_targets())
        .await
        .unwrap_or_default();
    tracing::info!(count = initial_targets.len(), "test targets resolved");
    let (targets_tx, targets_rx) = watch::channel(Arc::new(initial_targets));

    let (events, _) = broadcast::channel::<DaemonEvent>(128);
    let (internal_tx, internal_rx) = mpsc::channel::<InternalEvent>(64);
    let (cmd_tx, cmd_rx) = mpsc::channel::<PipeServerEvent>(32);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (manifest_tx, manifest_rx) = watch::channel(config.manifest.clone());
    let (watchdog_tx, watchdog_rx) = watch::channel(config.watchdog);
    let anticheat_config = crate::anticheat_config::load(&config.manifest);
    let (anticheat_tx, anticheat_rx) = watch::channel(anticheat_config.clone());
    let (anticheat_reset_tx, anticheat_reset_rx) = watch::channel(0u64);
    let (anticheat_rescan_tx, anticheat_rescan_rx) = watch::channel(0u64);
    let (results_tx, results_rx) = watch::channel(Vec::<TestOutcome>::new());

    let mut tasks = Vec::new();

    // Pipe-сервер.
    let pipe_name = config.pipe_name.clone();
    let pipe_events = events.clone();
    let pipe_shutdown = cancel_rx.clone();
    tasks.push(tokio::spawn(async move {
        if let Err(e) =
            crate::pipe::run_server(&pipe_name, cmd_tx, pipe_events, pipe_shutdown, ready).await
        {
            tracing::error!(error = %e, "named pipe server failed");
        }
    }));

    // ASN-детект (не критичен для старта).
    tasks.push(spawn_asn(state.clone(), events.clone()));

    // DNS мог быть недоступен при старте: повторяем резолвинг в фоне.
    tasks.push(spawn_target_refresh(
        Arc::clone(&tester),
        targets_tx.clone(),
        cancel_rx.clone(),
    ));

    // Watchdog и античиты.
    tasks.push(spawn_watchdog(
        Arc::clone(&tester),
        state.clone(),
        internal_tx.clone(),
        WatchdogInputs {
            manifest: manifest_rx,
            config: watchdog_rx,
            results: results_rx,
            targets: targets_rx,
        },
        cancel_rx.clone(),
    ));
    tasks.push(spawn_anticheat(
        anticheat_rx,
        anticheat_reset_rx,
        anticheat_rescan_rx,
        internal_tx.clone(),
        cancel_rx.clone(),
    ));

    let mut saved_backups = tokio::task::spawn_blocking(user_lists::load_backups)
        .await
        .unwrap_or_default();
    // Файлы, оставшиеся после сбоев удаления, не должны бесконечно копить бэкапы.
    saved_backups.sort_by_key(|backup| std::cmp::Reverse(backup.2));
    if saved_backups.len() > MAX_REMEMBERED_CHANGES {
        let excess: Vec<String> = saved_backups
            .iter()
            .skip(MAX_REMEMBERED_CHANGES)
            .map(|(backup, _, _)| backup.id.clone())
            .collect();
        let cleaned = tokio::task::spawn_blocking(move || {
            for id in excess {
                if let Err(e) = user_lists::delete_backup(&id) {
                    tracing::warn!(error = %e, "failed to clean stale domain backup");
                }
            }
        })
        .await;
        if let Err(e) = cleaned {
            tracing::warn!(error = %e, "stale backup cleanup task failed");
        }
        saved_backups.truncate(MAX_REMEMBERED_CHANGES);
    }
    let core = AppCore::new(
        config,
        state,
        tester,
        AppChannels {
            events,
            internal_tx,
            manifest_tx,
            watchdog_tx,
            anticheat_tx,
            anticheat_reset_tx,
            anticheat_rescan_tx,
            results_tx,
            targets_tx,
        },
        saved_backups,
        anticheat_config,
        loaded_saved_state,
    )?;
    let result = core.run(cmd_rx, internal_rx, shutdown).await;

    let _ = cancel_tx.send(true);
    for task in tasks {
        task.abort();
    }

    tracing::info!("daemon stopped");
    result
}

/// Убирает из командной строки winws все блоки `--filter-udp` (до `--new`) и
/// глобальный захват UDP (`--wf-udp-out/-in`).
///
/// Нельзя просто вычеркнуть фильтр: блок без фильтра применялся бы ко всему
/// трафику. Поэтому удаляем блок целиком и возвращаем `None`, если не осталось
/// ни одного TCP-фильтра — тогда вызывающий обязан сделать полную паузу.
///
/// Глобальные параметры (`--lua-init`, `--blob`) и шаблоны (`--template`,
/// `--import`) сохраняются как есть: без них TCP-профили zapret2 не запустятся.
fn without_udp_blocks(args: &[String]) -> Option<Vec<String>> {
    let mut blocks: Vec<Vec<String>> = vec![Vec::new()];
    for arg in args {
        if arg == "--new" {
            blocks.push(Vec::new());
        } else {
            blocks.last_mut()?.push(arg.clone());
        }
    }

    let is_udp_wf = |a: &str| {
        a == "--wf-udp"
            || a.starts_with("--wf-udp=")
            || a == "--wf-udp-out"
            || a.starts_with("--wf-udp-out=")
            || a == "--wf-udp-in"
            || a.starts_with("--wf-udp-in=")
    };
    let is_udp_filter = |a: &str| a == "--filter-udp" || a.starts_with("--filter-udp=");
    let is_tcp_filter = |a: &str| a == "--filter-tcp" || a.starts_with("--filter-tcp=");

    let mut kept: Vec<Vec<String>> = Vec::new();
    for mut block in blocks {
        block.retain(|arg| !is_udp_wf(arg));
        if block.is_empty() || block.iter().any(|a| is_udp_filter(a)) {
            continue;
        }
        kept.push(block);
    }

    if !kept.iter().flatten().any(|a| is_tcp_filter(a)) {
        // QUIC/L7-профилей недостаточно: честно уходим в полную паузу.
        return None;
    }

    let mut result = Vec::new();
    for (index, block) in kept.into_iter().enumerate() {
        if index > 0 {
            result.push("--new".to_string());
        }
        result.extend(block);
    }
    Some(result)
}

/// Проверяет выборочный набор и приводит его к порядку манифеста.
fn validate_selected_strategy_ids(
    manifest: &Manifest,
    ids: &[String],
) -> std::result::Result<Vec<String>, String> {
    if ids.is_empty() {
        return Err("Выберите хотя бы одну стратегию для выборочной проверки.".into());
    }
    if ids.len() > manifest.strategies.len() {
        return Err("Выбрано больше стратегий, чем есть в текущем манифесте.".into());
    }
    let mut seen = HashSet::new();
    for id in ids {
        if !seen.insert(id.as_str()) {
            return Err("Одна стратегия выбрана дважды.".into());
        }
        if !manifest.strategies.iter().any(|preset| &preset.id == id) {
            return Err(
                "Одна из выбранных стратегий отсутствует в текущем манифесте. Обновите список стратегий и повторите."
                    .into(),
            );
        }
    }
    let mut returned = HashSet::new();
    Ok(manifest
        .strategies
        .iter()
        .filter(|preset| seen.contains(preset.id.as_str()))
        .map(|preset| preset.id.clone())
        // Подписанный манифест не должен содержать дубли id, но один запрос
        // всё равно не должен превращаться в два одинаковых прогона.
        .filter(|id| returned.insert(id.clone()))
        .collect())
}

/// Сливает итоги быстрой проверки с прежним набором.
///
/// Быстрый скрининг не имеет права стирать уже подтверждённый или degraded
/// результат: такие итоги сохраняются как есть и остаются первыми резервами
/// watchdog. Для остальных стратегий свежий измеренный результат заменяет
/// прежний, поэтому кандидаты быстрой проверки с успешными HTTP-пробами
/// попадают в набор, который читает watchdog. Невалидное свежее измерение
/// не стирает прежнего кандидата с успешными пробами: отсутствие измерения
/// не доказывает, что кандидат перестал работать.
fn merge_quick_check_results(
    manifest: &Manifest,
    previous_results: &[TestOutcome],
    fresh_results: Vec<TestOutcome>,
) -> Vec<TestOutcome> {
    let mut merged = Vec::new();
    let mut seen_presets = HashSet::new();
    for preset in &manifest.strategies {
        if !seen_presets.insert(preset.id.as_str()) {
            continue;
        }
        let previous = previous_results
            .iter()
            .rev()
            .find(|result| result.strategy_id == preset.id);
        let fresh = fresh_results
            .iter()
            .rev()
            .find(|result| result.strategy_id == preset.id);
        let previous_is_quick_candidate = previous.is_some_and(|result| {
            !result.ok
                && result.invalid_reason.is_none()
                && result.degraded_reason.is_some()
                && result.http_ok > 0
        });
        let chosen = match (previous, fresh) {
            (Some(previous), _) if previous.is_confirmed() || previous.is_degraded() => {
                previous.clone()
            }
            (_, Some(fresh)) if fresh.invalid_reason.is_none() => fresh.clone(),
            (Some(previous), _) if previous_is_quick_candidate => previous.clone(),
            (_, Some(fresh)) => fresh.clone(),
            (Some(previous), None) => previous.clone(),
            (None, None) => TestOutcome {
                strategy_id: preset.id.clone(),
                ok: false,
                latency_ms: 0,
                bytes_received: 0,
                http_ok: 0,
                http_total: 0,
                score: 0,
                quic_ok: None,
                note: Some("strategy test result was missing".into()),
                invalid_reason: Some("strategy test result was missing".into()),
                degraded_reason: None,
                groups: Vec::new(),
            },
        };
        merged.push(chosen);
    }
    merged
}

/// Сливает итоги выборочной проверки с прежним набором.
///
/// Полный тест заменяет набор целиком. Выборочный обновляет только свои
/// стратегии, а итоги остальных сохраняет в порядке манифеста; результаты
/// стратегий, которых больше нет в манифесте, в набор не возвращаются.
/// Отсутствующий свежий итог выбранной стратегии не заменяется старым:
/// он честно помечается не измеренным.
fn merge_test_results(
    manifest: &Manifest,
    previous_results: &[TestOutcome],
    fresh_results: Vec<TestOutcome>,
    selected_strategy_ids: Option<&[String]>,
) -> Vec<TestOutcome> {
    let selected: Option<HashSet<&str>> =
        selected_strategy_ids.map(|ids| ids.iter().map(String::as_str).collect());
    let mut merged = Vec::new();
    let mut seen_presets = HashSet::new();
    for preset in &manifest.strategies {
        // Дубли id в манифесте не должны давать два итога одной стратегии.
        if !seen_presets.insert(preset.id.as_str()) {
            continue;
        }
        let is_selected = selected
            .as_ref()
            .is_none_or(|ids| ids.contains(preset.id.as_str()));
        if is_selected {
            if let Some(result) = fresh_results
                .iter()
                .rev()
                .find(|result| result.strategy_id == preset.id)
            {
                merged.push(result.clone());
            } else {
                // Отсутствующий итог полного теста тоже честно помечаем не
                // измеренным, а не прячем стратегию из итогового набора.
                merged.push(TestOutcome {
                    strategy_id: preset.id.clone(),
                    ok: false,
                    latency_ms: 0,
                    bytes_received: 0,
                    http_ok: 0,
                    http_total: 0,
                    score: 0,
                    quic_ok: None,
                    note: Some("strategy test result was missing".into()),
                    invalid_reason: Some("strategy test result was missing".into()),
                    degraded_reason: None,
                    groups: Vec::new(),
                });
            }
        } else if let Some(result) = previous_results
            .iter()
            .rev()
            .find(|result| result.strategy_id == preset.id)
        {
            merged.push(result.clone());
        }
    }
    merged
}

/// Совпадает ли точечная отмена с активным или ещё не подтверждённо
/// остановленным прогоном, чья идентичность сохранена в статусе.
fn test_run_matches(
    active_test_run_id: Option<u64>,
    testing: bool,
    test_winws_unconfirmed: bool,
    requested_test_run_id: u64,
) -> bool {
    (testing || test_winws_unconfirmed) && active_test_run_id == Some(requested_test_run_id)
}

/// Приводит план восстановления к инварианту паузы и возвращает удалённый
/// id, если стратегия исчезла из манифеста.
fn sanitize_resume_plan_fields(
    resume: &mut ResumePlan,
    strategy_in_manifest: impl Fn(&str) -> bool,
) -> Option<String> {
    let removed = match resume.config() {
        Some(config) => {
            let removed = config
                .ids()
                .into_iter()
                .find(|id| !strategy_in_manifest(id))
                .map(str::to_owned);
            if removed.is_some() {
                // Одна удалённая стратегия инвалидирует весь микс:
                // план не превращается в одиночный general.
                resume.set_config(None);
            } else {
                resume.set_config(Some(config));
            }
            removed
        }
        None => {
            resume.set_config(None);
            None
        }
    };
    if resume.config().is_none() {
        if matches!(
            resume.status,
            StrategyStatus::Running | StrategyStatus::Paused
        ) {
            resume.status = StrategyStatus::Stopped;
        }
        // Без стратегии обязательство возобновления выполнить нечем при
        // любом исходном статусе, включая Stopped после блокировки winws2.
        resume.pause_reason = None;
        resume.pause_mode = None;
    }
    removed
}

/// Истёк ли fallback-дедлайн подготовки деинсталляции.
fn uninstall_preparation_expired(deadline: Option<Instant>, now: Instant) -> bool {
    deadline.is_some_and(|deadline| deadline <= now)
}

/// Короткое имя управляющей команды для журнала; `None` — обычный опрос.
fn command_name(cmd: &GuiCommand) -> Option<&'static str> {
    match cmd {
        GuiCommand::GetStatus
        | GuiCommand::GetManifest
        | GuiCommand::GetUserDomains
        | GuiCommand::GetDomainBackups
        | GuiCommand::GetWatchdog
        | GuiCommand::GetAnticheat
        | GuiCommand::GetExperimentalBypass
        | GuiCommand::GetUiSettings
        | GuiCommand::ListZapretLists
        | GuiCommand::GetUserList { .. }
        | GuiCommand::GetFailedDomains
        | GuiCommand::Subscribe { .. } => None,
        GuiCommand::Start { .. } => Some("start"),
        GuiCommand::StartMix { .. } => Some("start_mix"),
        GuiCommand::Stop => Some("stop"),
        GuiCommand::Pause => Some("pause"),
        GuiCommand::Resume => Some("resume"),
        GuiCommand::TestStrategies { .. } => Some("test_strategies"),
        GuiCommand::CancelTest { .. } => Some("cancel_test"),
        GuiCommand::SniffDomains => Some("sniff_domains"),
        GuiCommand::PreviewDomainChange { .. } => Some("preview_domain_change"),
        GuiCommand::ApplyDomainChange { .. } => Some("apply_domain_change"),
        GuiCommand::RollbackDomainChange { .. } => Some("rollback_domain_change"),
        GuiCommand::ProbeHost { .. } => Some("probe_host"),
        GuiCommand::SetServiceEnabled { .. } => Some("set_service_enabled"),
        GuiCommand::SetUserList { .. } => Some("set_user_list"),
        GuiCommand::ClearUserList { .. } => Some("clear_user_list"),
        GuiCommand::RemoveUserDomains { .. } => Some("remove_user_domains"),
        GuiCommand::RecordFailedDomain { .. } => Some("record_failed_domain"),
        GuiCommand::RemoveFailedDomain { .. } => Some("remove_failed_domain"),
        GuiCommand::ClearFailedDomains => Some("clear_failed_domains"),
        GuiCommand::CheckUpdate => Some("check_update"),
        GuiCommand::ListReleases => Some("list_releases"),
        GuiCommand::CheckRulesUpdate => Some("check_rules_update"),
        GuiCommand::StageUpdate { .. } => Some("stage_update"),
        GuiCommand::PrepareUninstall => Some("prepare_uninstall"),
        GuiCommand::CancelUninstallPreparation => Some("cancel_uninstall_preparation"),
        GuiCommand::UpdateRules => Some("update_rules"),
        GuiCommand::SetWatchdog { .. } => Some("set_watchdog"),
        GuiCommand::SetAnticheat { .. } => Some("set_anticheat"),
        GuiCommand::SetExperimentalBypass { .. } => Some("set_experimental_bypass"),
        GuiCommand::SetUiSettings { .. } => Some("set_ui_settings"),
        GuiCommand::GetDnsGuard => Some("get_dns_guard"),
        GuiCommand::SetDnsGuard { .. } => Some("set_dns_guard"),
        GuiCommand::DnsGuardApply => Some("dns_guard_apply"),
        GuiCommand::DnsGuardRestore => Some("dns_guard_restore"),
        GuiCommand::DnsGuardRepairBackup => Some("dns_guard_repair_backup"),
        GuiCommand::DnsGuardDiagnose => Some("dns_guard_diagnose"),
        GuiCommand::GetTelegramProxy => Some("get_telegram_proxy"),
        GuiCommand::SetTelegramProxy { .. } => Some("set_telegram_proxy"),
        GuiCommand::RegenerateTelegramProxySecret => Some("regenerate_telegram_proxy_secret"),
    }
}

const GENERATED_MIX_FILES: [&str; 2] = ["otd-mix-discord.txt", "otd-mix-ipset-exclude.txt"];
const MAX_GENERATED_MIX_FILE_BYTES: usize = 4 * 1024 * 1024;

type GeneratedFileSnapshot = Vec<(std::path::PathBuf, Option<Vec<u8>>)>;

fn check_generated_file_target(path: &std::path::Path) -> Result<()> {
    use std::os::windows::fs::MetadataExt as _;

    crate::user_lists::ensure_safe_dir(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_attributes() & 0x400 != 0 || !metadata.is_file() => {
            Err(DaemonError::Domain(format!(
                "generated mix file target is not a regular file: {}",
                path.display()
            )))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn validate_generated_files(files: &[GeneratedFile]) -> Result<Vec<std::path::PathBuf>> {
    let mut seen = HashSet::new();
    let mut paths = Vec::with_capacity(files.len());
    for file in files {
        if !GENERATED_MIX_FILES.contains(&file.file_name.as_str()) {
            return Err(DaemonError::Domain(format!(
                "generated mix file is not allowlisted: {}",
                file.file_name
            )));
        }
        if !seen.insert(file.file_name.as_str()) {
            return Err(DaemonError::Domain(format!(
                "duplicate generated mix file: {}",
                file.file_name
            )));
        }
        if file.contents.len() > MAX_GENERATED_MIX_FILE_BYTES || file.contents.contains('\0') {
            return Err(DaemonError::Domain(format!(
                "generated mix file contents are invalid: {}",
                file.file_name
            )));
        }
        let path = crate::paths::lists_dir()?.join(&file.file_name);
        check_generated_file_target(&path)?;
        paths.push(path);
    }
    Ok(paths)
}

fn generated_mix_paths() -> Result<Vec<std::path::PathBuf>> {
    let lists_dir = crate::paths::lists_dir()?;
    Ok(GENERATED_MIX_FILES
        .iter()
        .map(|file_name| lists_dir.join(file_name))
        .collect())
}

fn preflight_generated_files(files: &[GeneratedFile]) -> Result<()> {
    validate_generated_files(files)?;
    if files.is_empty() {
        return Ok(());
    }
    // Проверяем и отсутствующий в новом наборе allowlisted файл: commit
    // удалит stale-файл, поэтому его target и размер должны быть безопасны
    // ещё до остановки текущего процесса.
    snapshot_generated_files(&generated_mix_paths()?).map(|_| ())
}

fn snapshot_generated_files(paths: &[std::path::PathBuf]) -> Result<GeneratedFileSnapshot> {
    let mut snapshot = Vec::with_capacity(paths.len());
    for path in paths {
        check_generated_file_target(path)?;
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.len() > MAX_GENERATED_MIX_FILE_BYTES as u64 => {
                return Err(DaemonError::Domain(format!(
                    "generated mix file is too large: {}",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                snapshot.push((path.clone(), None));
                continue;
            }
            Err(e) => return Err(e.into()),
        }
        match std::fs::read(path) {
            Ok(bytes) => snapshot.push((path.clone(), Some(bytes))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                snapshot.push((path.clone(), None));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(snapshot)
}

fn rollback_generated_files(snapshot: &GeneratedFileSnapshot) -> Result<()> {
    let mut first_error = None;
    for (path, old) in snapshot {
        let result = (|| -> Result<()> {
            check_generated_file_target(path)?;
            match old {
                Some(bytes) => crate::atomic_write::write(path, bytes),
                None => match std::fs::remove_file(path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e.into()),
                },
            }
        })();
        if let Err(e) = result
            && first_error.is_none()
        {
            first_error = Some(e);
        }
    }
    match first_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn commit_generated_files(files: &[GeneratedFile]) -> Result<GeneratedFileSnapshot> {
    let paths = validate_generated_files(files)?;
    if files.is_empty() {
        return Ok(Vec::new());
    }
    // Материализуем точный набор: allowlisted файл, отсутствующий в новом
    // миксе, удаляется как stale, а snapshot покрывает оба файла для
    // отката при ошибке второй записи, удаления или запуска.
    let snapshot_paths = generated_mix_paths()?;
    let snapshot = snapshot_generated_files(&snapshot_paths)?;
    let result = (|| -> Result<()> {
        for (file, path) in files.iter().zip(paths.iter()) {
            crate::atomic_write::write(path, file.contents.as_bytes())?;
        }
        for (file_name, path) in GENERATED_MIX_FILES.iter().zip(snapshot_paths.iter()) {
            if files.iter().any(|file| file.file_name == *file_name) {
                continue;
            }
            check_generated_file_target(path)?;
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(snapshot),
        Err(e) => match rollback_generated_files(&snapshot) {
            Ok(()) => Err(e),
            Err(rollback) => Err(DaemonError::Domain(format!(
                "generated mix file commit failed: {e}; rollback failed: {rollback}"
            ))),
        },
    }
}

/// Собирает Strategy из пресета манифеста.
pub(crate) fn build_strategy(manifest: &Manifest, strategy_id: &str) -> Result<Strategy> {
    let index = manifest
        .strategies
        .iter()
        .position(|s| s.id == strategy_id)
        .ok_or_else(|| DaemonError::Manifest(format!("strategy '{strategy_id}' not found")))?;
    let preset = &manifest.strategies[index];

    Ok(Strategy {
        id: preset.id.clone(),
        title: preset.title.clone(),
        args: preset.args.clone(),
        // Диапазон нужен только параллельному тестеру; прод-запуск его не
        // использует. Стратегия за пределами слотов честно пойдёт
        // последовательно на эфемерных портах.
        port: crate::runner::port_slot(index)
            .map(|slot| shared::PortRange {
                start: slot.first,
                end: slot.last,
            })
            .unwrap_or_else(|| shared::PortRange::single(0)),
    })
}

/// Успешный ответ.
fn ack() -> PipeResponse {
    PipeResponse::Ok {
        data: ResponseData::Ack,
    }
}

/// Ответ с ошибкой.
fn err(error: impl std::fmt::Display) -> PipeResponse {
    PipeResponse::Err {
        message: error.to_string(),
    }
}

/// Фоновая ASN-детекция провайдера.
fn spawn_asn(
    state: SharedState,
    events: broadcast::Sender<DaemonEvent>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let client = match reqwest::Client::builder()
            .user_agent(concat!("otd-zapret-frame/", env!("CARGO_PKG_VERSION")))
            .build()
        {
            Ok(client) => client,
            Err(e) => {
                tracing::warn!(error = %e, "ASN http client failed");
                return;
            }
        };

        match asn::detect(&client).await {
            Ok(info) => {
                state
                    .update(|s| {
                        s.provider = Some(info.provider.clone());
                        s.region = info.region.clone();
                    })
                    .await;
                tracing::info!(
                    asn = info.provider.asn.as_str(),
                    name = info.provider.name.as_str(),
                    "provider detected"
                );
                let status = state.snapshot().await.status;
                let _ = events.send(DaemonEvent::StatusChanged { status });
            }
            Err(e) => tracing::warn!(error = %e, "ASN detection failed, continuing"),
        }
    })
}

/// Входные каналы фонового watchdog.
struct WatchdogInputs {
    manifest: watch::Receiver<Manifest>,
    config: watch::Receiver<WatchdogConfig>,
    results: watch::Receiver<Vec<TestOutcome>>,
    targets: watch::Receiver<Arc<Vec<ResolvedTarget>>>,
}

/// Как часто повторять DNS-резолвинг целей теста (в секундах).
const TARGET_REFRESH_SECS: u64 = 15;

/// Периодически обновляет цели теста: на старте DNS мог быть недоступен.
fn spawn_target_refresh(
    tester: Arc<StrategyTester>,
    targets_tx: watch::Sender<Arc<Vec<ResolvedTarget>>>,
    mut cancel: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if *cancel.borrow() {
            return;
        }
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(TARGET_REFRESH_SECS)) => {}
                _ = cancel.changed() => return,
            }
            match tester.resolve_targets(&TestTarget::default_targets()).await {
                Ok(resolved) if !resolved.is_empty() => {
                    tracing::debug!(count = resolved.len(), "test targets refreshed");
                    let _ = targets_tx.send(Arc::new(resolved));
                }
                Ok(_) => tracing::warn!("test targets refresh returned empty list"),
                Err(e) => tracing::warn!(error = %e, "test targets refresh failed"),
            }
        }
    })
}

/// Запускает фоновый watchdog (самолечение).
///
/// Настройки интервала/порога приходят по `watch`-каналу и применяются сразу;
/// результат последнего теста используется для выбора резервной стратегии.
fn spawn_watchdog(
    tester: Arc<StrategyTester>,
    state: SharedState,
    internal_tx: mpsc::Sender<InternalEvent>,
    inputs: WatchdogInputs,
    mut cancel: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let WatchdogInputs {
            manifest: mut manifest_rx,
            config: mut config_rx,
            results: mut results_rx,
            targets: targets_rx,
        } = inputs;
        let mut manifest = manifest_rx.borrow().clone();
        let mut results = results_rx.borrow().clone();
        let mut config = *config_rx.borrow_and_update();
        let mut watchdog = Watchdog::new(config, vec![]);
        let mut last_active: Option<String> = None;

        loop {
            let interval = Duration::from_secs(config.check_interval_secs);
            tokio::select! {
                changed = config_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    config = *config_rx.borrow_and_update();
                    watchdog.set_config(config);
                    // Новый интервал начинаем с полной паузы.
                    continue;
                }
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(interval) => {}
            }

            if !config.enabled {
                watchdog.reset_failures();
                last_active = None;
                continue;
            }
            if matches!(manifest_rx.has_changed(), Ok(true)) {
                manifest = manifest_rx.borrow_and_update().clone();
            }
            if matches!(results_rx.has_changed(), Ok(true)) {
                results = results_rx.borrow_and_update().clone();
            }

            // Нет целей — проблема DNS/резолвера, а не стратегии: не переключаем.
            let current_targets = Arc::clone(&targets_rx.borrow());
            let quick_targets = crate::watchdog::quick_targets(&current_targets);
            if quick_targets.is_empty() {
                watchdog.reset_failures();
                continue;
            }

            let snapshot = state.snapshot().await;
            // В UDP-паузе статус остаётся Running, но проба по полной стратегии
            // была бы нерепрезентативной и копила бы серию провалов.
            if snapshot.pause_reason == Some(PauseReason::Anticheat) {
                watchdog.reset_after_pause();
                last_active = None;
                continue;
            }
            // Ручная пауза/тест не должны наследовать серию провалов.
            if snapshot.status != StrategyStatus::Running {
                watchdog.reset_failures();
                last_active = None;
                continue;
            }
            let Some(active_id) = snapshot.active_strategy.clone() else {
                watchdog.reset_failures();
                last_active = None;
                continue;
            };
            if last_active.as_deref() != Some(active_id.as_str()) {
                watchdog.reset_failures();
                last_active = Some(active_id.clone());
            }
            if watchdog.in_cooldown() {
                continue;
            }
            let Ok(strategy) = build_strategy(&manifest, &active_id) else {
                continue;
            };

            let provider_asn = snapshot
                .provider
                .as_ref()
                .map(|provider| provider.asn.as_str());
            let fallbacks = crate::watchdog::ranked_fallbacks(
                &manifest,
                &active_id,
                provider_asn,
                snapshot.region.as_deref(),
                &results,
            );
            if fallbacks.is_empty() {
                continue;
            }
            watchdog.set_fallbacks(fallbacks);

            let decision = watchdog
                .check(&tester, &strategy, &quick_targets, &cancel)
                .await;

            // Пока шла проверка, самолечение могли выключить или остановить службу.
            if !config_rx.borrow().enabled || *cancel.borrow() {
                continue;
            }
            // Пауза античита могла начаться во время check(): его результат уже
            // неактуален, а накопленные провалы/кулдаун нельзя наследовать.
            if state.snapshot().await.pause_reason == Some(PauseReason::Anticheat) {
                watchdog.reset_after_pause();
                last_active = None;
                continue;
            }

            match decision {
                Ok(Some(to)) => {
                    if internal_tx
                        .send(InternalEvent::WatchdogSwitch {
                            from: active_id,
                            to,
                        })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Ok(None) => {}
                Err(e) => tracing::warn!(error = %e, "watchdog check failed"),
            }
        }
    })
}

/// Запускает фоновый детектор античитов с правилами, обновляемыми на лету.
fn spawn_anticheat(
    mut config_rx: watch::Receiver<AnticheatConfig>,
    mut reset_rx: watch::Receiver<u64>,
    mut rescan_rx: watch::Receiver<u64>,
    internal_tx: mpsc::Sender<InternalEvent>,
    mut cancel: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let initial = config_rx.borrow().clone();
        let monitor = match AnticheatMonitor::new(initial) {
            Ok(monitor) => Arc::new(std::sync::Mutex::new(monitor)),
            Err(e) => {
                tracing::error!(error = %e, "anticheat monitor init failed, monitoring disabled");
                return;
            }
        };
        let mut paused = false;
        let mut pending_config: Option<AnticheatConfig> = None;
        let mut first_scan = true;
        // Ядро уже знает о присутствии античита, даже если ручное управление
        // сбросило паузу: закрытие обязано дойти до ядра и очистить флаг.
        let mut core_present = false;
        // Последняя подтверждённая ядром пара процесс+режим.
        let mut applied_reported: Option<(String, AnticheatPauseMode)> = None;
        // Правка правил требует повторного применения после истечения задержки.
        let mut reapply_pending = false;
        // Ядро не подтвердило паузу (winws2 не остановился): событие надо
        // повторять каждый проход, пока остановка не подтвердится.
        let mut pause_unconfirmed = false;
        // Кандидаты на отложенную паузу: отдельно по каждому процессу, чтобы
        // два античита с задержками не сбрасывали таймеры друг друга.
        let mut pending: HashMap<String, Instant> = HashMap::new();

        loop {
            let interval = {
                let cfg = config_rx.borrow();
                Duration::from_secs(cfg.scan_interval_secs.max(1))
            };

            // Ожидание прерывается не только отменой, но и правкой правил или
            // ручным управлением: иначе смена режима ждала бы до 30 с.
            let mut shutdown = false;
            let mut reset_seen = false;
            let mut rescan_seen = false;
            // Первый проход сразу: античит на старте не должен пропускать
            // ручной или стартовый тест до первого интервала сканирования.
            let wait = if first_scan { Duration::ZERO } else { interval };
            first_scan = false;
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                changed = cancel.changed() => shutdown = changed.is_err(),
                changed = reset_rx.changed() => {
                    if changed.is_err() { shutdown = true; } else { reset_seen = true; }
                }
                changed = rescan_rx.changed() => {
                    if changed.is_err() { shutdown = true; } else { rescan_seen = true; }
                }
            }
            if shutdown || *cancel.borrow() {
                return;
            }
            // Сигнал мог прийти между итерациями, пока мы не ждали.
            reset_seen |= reset_rx.has_changed().unwrap_or(false);
            rescan_seen |= rescan_rx.has_changed().unwrap_or(false);

            if rescan_seen {
                let _ = rescan_rx.borrow_and_update();
            }
            if reset_seen {
                let _ = reset_rx.borrow_and_update();
            }

            // Изменившийся конфиг применяется всегда, даже если в том же
            // проходе пришло ручное управление. При ошибке задачи конфиг
            // остаётся pending и повторится на следующем проходе.
            if config_rx.has_changed().unwrap_or(false) {
                pending_config = Some(config_rx.borrow_and_update().clone());
            }
            if let Some(cfg) = pending_config.clone() {
                let monitor = Arc::clone(&monitor);
                let applied = tokio::task::spawn_blocking(move || {
                    let mut guard = match monitor.lock() {
                        Ok(guard) => guard,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    guard.set_config(cfg);
                })
                .await;
                match applied {
                    Ok(()) => pending_config = None,
                    Err(e) => {
                        tracing::warn!(error = %e, "anticheat config apply task failed");
                    }
                }
            }

            if !config_rx.borrow().enabled {
                pending.clear();
                reapply_pending = false;
                if core_present || paused || pause_unconfirmed {
                    core_present = false;
                    applied_reported = None;
                    paused = false;
                    pause_unconfirmed = false;
                    tracing::info!("anticheat monitoring disabled, resuming bypass");
                    if internal_tx
                        .send(InternalEvent::AnticheatClosed)
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                continue;
            }

            // Ручной Start/Resume/Stop уже снял паузу в ядре. Сбрасываем только
            // подтверждённую паузу, но не знание ядра о присутствии: если
            // античит закроется до следующего скана, Closed всё равно уйдёт.
            // Ручное управление важнее правки правил: паузу заново наложит
            // следующий проход, а конфиг выше уже применён.
            if reset_seen {
                paused = false;
                pause_unconfirmed = false;
                applied_reported = None;
                pending.clear();
                reapply_pending = false;
                continue;
            }
            if rescan_seen {
                reapply_pending = true;
            }

            let monitor = Arc::clone(&monitor);
            let scan = tokio::task::spawn_blocking(move || {
                let mut guard = match monitor.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard.scan_all()
            })
            .await;
            let detections = match scan {
                Ok(detections) => detections,
                Err(e) => {
                    tracing::warn!(error = %e, "anticheat scan task failed");
                    continue;
                }
            };

            let seen: HashSet<String> = detections.iter().map(|d| d.process.clone()).collect();
            pending.retain(|name, _| seen.contains(name));

            let mut ready_detections = Vec::new();
            for detection in detections {
                let ready = if detection.delay_secs == 0 {
                    pending.remove(&detection.process);
                    true
                } else {
                    pending
                        .entry(detection.process.clone())
                        .or_insert_with(Instant::now)
                        .elapsed()
                        >= Duration::from_secs(detection.delay_secs)
                };
                if ready {
                    ready_detections.push(detection);
                }
            }
            // Самый жёсткий готовый режим побеждает: второй античит с Full
            // эскалирует UDP-паузу, а закрытие первого не прячет второй.
            ready_detections.sort_by(|a, b| {
                let rank = |mode: AnticheatPauseMode| match mode {
                    AnticheatPauseMode::Full => 0,
                    AnticheatPauseMode::Udp => 1,
                };
                rank(a.mode)
                    .cmp(&rank(b.mode))
                    .then_with(|| a.process.cmp(&b.process))
            });

            if let Some(detection) = ready_detections.into_iter().next() {
                let reported = (detection.process.clone(), detection.mode);
                let should_send = pause_unconfirmed
                    || reapply_pending
                    || applied_reported.as_ref() != Some(&reported);
                if should_send {
                    let process = detection.process;
                    let mode = detection.mode;
                    tracing::info!(process = process.as_str(), "anticheat detected, pausing");
                    let (ack_tx, ack_rx) = oneshot::channel();
                    if internal_tx
                        .send(InternalEvent::AnticheatDetected {
                            process: process.clone(),
                            mode,
                            ack: ack_tx,
                        })
                        .await
                        .is_err()
                    {
                        return;
                    }
                    // Пауза считается активной только после подтверждения
                    // ядра: неподтверждённая остановка winws2 повторяется
                    // на следующем проходе, а не теряется навсегда.
                    match ack_rx.await {
                        Ok(true) => {
                            core_present = true;
                            applied_reported = Some(reported);
                            paused = true;
                            pause_unconfirmed = false;
                            reapply_pending = false;
                            pending.remove(&process);
                        }
                        Ok(false) => {
                            core_present = true;
                            applied_reported = None;
                            paused = false;
                            pause_unconfirmed = true;
                            tracing::warn!(
                                process = process.as_str(),
                                "anticheat pause unconfirmed, will retry"
                            );
                        }
                        Err(_) => return,
                    }
                }
            } else if seen.is_empty() && (core_present || paused || pause_unconfirmed) {
                pending.clear();
                core_present = false;
                applied_reported = None;
                paused = false;
                pause_unconfirmed = false;
                reapply_pending = false;
                tracing::info!("anticheat closed, resuming");
                if internal_tx
                    .send(InternalEvent::AnticheatClosed)
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uninstall_preparation_fallback_expires() {
        let now = Instant::now();
        assert!(!uninstall_preparation_expired(None, now));
        assert!(!uninstall_preparation_expired(
            Some(now + Duration::from_secs(1)),
            now
        ));
        assert!(uninstall_preparation_expired(Some(now), now));
    }

    /// Контракт формата: ровно 32 символа, каждый — цифра или строчная
    /// буква `a`-`f` (не просто hex-цифра: заглавные буквы запрещены).
    fn assert_daemon_boot_id_format(id: &str) {
        assert_eq!(id.len(), 32, "{id}");
        assert!(
            id.bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "{id}"
        );
    }

    #[test]
    fn daemon_boot_id_is_stable_within_process() {
        let first = daemon_boot_id();
        assert_eq!(first, daemon_boot_id());
        assert_daemon_boot_id_format(first);
    }

    #[test]
    fn daemon_boot_id_fallback_format_depends_on_process_inputs() {
        let nanos = 1_700_000_000_000_000_000_u128;
        let ticks = 987_654_321_u64;
        let first = format_daemon_boot_id(nanos, 1234, ticks);

        assert_eq!(first, format_daemon_boot_id(nanos, 1234, ticks));
        assert_daemon_boot_id_format(&first);
        assert_ne!(first, format_daemon_boot_id(nanos + 1, 1234, ticks));
        assert_ne!(first, format_daemon_boot_id(nanos, 1235, ticks));
        assert_ne!(first, format_daemon_boot_id(nanos, 1234, ticks + 1));
        // Вырожденный случай сбитых часов: время раньше UNIX_EPOCH даёт
        // nanos == 0, и при повторно использованном PID перезапуски должны
        // различаться хотя бы монотонными тиками.
        assert_ne!(
            format_daemon_boot_id(0, 1234, ticks),
            format_daemon_boot_id(0, 1234, ticks + 1)
        );
    }

    #[test]
    fn random_daemon_boot_id_format_preserves_all_128_bits() {
        let bytes = [
            0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98,
            0xba, 0xdc,
        ];
        let id = format_random_daemon_boot_id(bytes);

        assert_eq!(id, "000123456789abcdef1032547698badc");
        assert_daemon_boot_id_format(&id);
        assert_eq!(format_random_daemon_boot_id([0; 16]), "0".repeat(32));
    }

    #[test]
    fn daemon_boot_id_prefers_system_random_over_fallback() {
        let fallback_called = std::cell::Cell::new(false);
        let id = daemon_boot_id_from_system_random(Some([0xab; 16]), || {
            fallback_called.set(true);
            "fallback".to_string()
        });

        assert_eq!(id, "ab".repeat(16));
        assert!(!fallback_called.get());
    }

    #[test]
    fn daemon_boot_id_uses_fallback_when_system_random_unavailable() {
        let nanos = 1_700_000_000_000_000_000_u128;
        let id = daemon_boot_id_from_system_random(None, || format_daemon_boot_id(nanos, 1234, 7));

        assert_eq!(id, format_daemon_boot_id(nanos, 1234, 7));
        assert_daemon_boot_id_format(&id);
    }

    /// Рабочий CSPRNG обязан реально отдавать байты, а не молча уходить в
    /// fallback: два вызова дают `Some` и разные значения.
    #[cfg(windows)]
    #[test]
    fn guarded_system_random_bytes_returns_distinct_values() {
        let first =
            guarded_system_random_bytes().expect("system CSPRNG must be available on Windows");
        let second =
            guarded_system_random_bytes().expect("system CSPRNG must be available on Windows");
        assert_ne!(first, second);
    }

    /// Реальный `QueryPerformanceCounter` обязан работать, а не молча
    /// возвращать `0` из-за опечатки в сигнатуре или проверке статуса:
    /// значение ненулевое и не убывает между вызовами.
    #[cfg(windows)]
    #[test]
    fn guarded_monotonic_ticks_are_nonzero_and_non_decreasing() {
        let first = guarded_monotonic_ticks();
        let second = guarded_monotonic_ticks();
        assert_ne!(first, 0);
        assert!(second >= first, "first={first}, second={second}");
    }

    /// Первый установленный кандидат выигрывает: CSPRNG-кандидат,
    /// завершившийся уже после того, как по таймауту прогрева установлен
    /// fallback, не должен заменять уже используемое значение.
    #[test]
    fn first_installed_boot_id_candidate_wins_over_late_candidate() {
        let lock = OnceLock::new();
        let fallback = format_daemon_boot_id(1_700_000_000_000_000_000, 1234, 7);
        let late_random = format_random_daemon_boot_id([0xab; 16]);

        assert_eq!(
            install_boot_id_candidate(&lock, fallback.clone()),
            fallback.as_str()
        );
        assert_eq!(
            install_boot_id_candidate(&lock, late_random),
            fallback.as_str()
        );
        assert_daemon_boot_id_format(&fallback);
    }

    /// Фейковый успешный `BCryptGenRandom`: заполняет весь буфер и
    /// возвращает статус успеха.
    unsafe extern "system" fn fake_bcrypt_gen_random_success(
        _algorithm: *mut std::ffi::c_void,
        buffer: *mut u8,
        length: u32,
        _flags: u32,
    ) -> i32 {
        // SAFETY: вызывающая guarded-обёртка передаёт живой буфер ровно
        // длиной `length` байт, как и настоящему `BCryptGenRandom`.
        unsafe { std::ptr::write_bytes(buffer, 0x5a, length as usize) };
        0
    }

    /// Фейковый неуспешный `BCryptGenRandom`: частично заполняет буфер и
    /// возвращает ненулевой статус, чтобы проверить, что буфер не
    /// используется при ошибке.
    unsafe extern "system" fn fake_bcrypt_gen_random_failure(
        _algorithm: *mut std::ffi::c_void,
        buffer: *mut u8,
        length: u32,
        _flags: u32,
    ) -> i32 {
        // SAFETY: вызывающая guarded-обёртка передаёт живой буфер ровно
        // длиной `length` байт, как и настоящему `BCryptGenRandom`.
        unsafe { std::ptr::write_bytes(buffer, 0xa5, length as usize) };
        -1
    }

    /// Фейковый успешный `QueryPerformanceCounter`.
    unsafe extern "system" fn fake_query_performance_counter_success(counter: *mut i64) -> i32 {
        // SAFETY: вызывающая guarded-обёртка передаёт указатель на живую
        // локальную переменную, как и настоящему `QueryPerformanceCounter`.
        unsafe { *counter = 123_456 };
        1
    }

    /// Фейковый неуспешный `QueryPerformanceCounter`: пишет значение, но
    /// возвращает нулевой статус, поэтому значение использоваться не должно.
    unsafe extern "system" fn fake_query_performance_counter_failure(counter: *mut i64) -> i32 {
        // SAFETY: вызывающая guarded-обёртка передаёт указатель на живую
        // локальную переменную, как и настоящему `QueryPerformanceCounter`.
        unsafe { *counter = 999 };
        0
    }

    /// Недоступный символ и ошибочный статус дают `None`/`0` значением, а
    /// не паникой: именно так fallback остаётся достижим в релизной сборке
    /// с `panic = "abort"`. Успешные фейковые функции дают байты и тики.
    #[test]
    fn guarded_system_functions_handle_unavailable_and_failing_symbols() {
        assert_eq!(guarded_system_random_bytes_with(|| None), None);
        assert_eq!(
            guarded_system_random_bytes_with(|| {
                Some(fake_bcrypt_gen_random_failure as BCryptGenRandomFn)
            }),
            None
        );
        assert_eq!(
            guarded_system_random_bytes_with(|| {
                Some(fake_bcrypt_gen_random_success as BCryptGenRandomFn)
            }),
            Some([0x5a; 16])
        );

        assert_eq!(guarded_monotonic_ticks_with(|| None), 0);
        assert_eq!(
            guarded_monotonic_ticks_with(|| {
                Some(fake_query_performance_counter_failure as QueryPerformanceCounterFn)
            }),
            0
        );
        assert_eq!(
            guarded_monotonic_ticks_with(|| {
                Some(fake_query_performance_counter_success as QueryPerformanceCounterFn)
            }),
            123_456
        );
    }

    /// Фактический отказ разрешения символа — недоступная DLL или
    /// отсутствующий экспорт в системной DLL — даёт `None` для
    /// `BCryptGenRandom` и `0` для `QueryPerformanceCounter`, а не панику.
    #[cfg(windows)]
    #[test]
    fn failed_system_symbol_resolution_gives_none_and_zero_ticks() {
        assert_eq!(
            guarded_system_random_bytes_with(|| {
                load_system_function("otd-bypass-nonexistent-system.dll", b"BCryptGenRandom\0")
            }),
            None
        );
        assert_eq!(
            guarded_system_random_bytes_with(|| {
                load_system_function("bcrypt.dll", b"BCryptGenRandomMissing\0")
            }),
            None
        );
        assert_eq!(
            guarded_monotonic_ticks_with(|| {
                load_system_function(
                    "otd-bypass-nonexistent-system.dll",
                    b"QueryPerformanceCounter\0",
                )
            }),
            0
        );
        assert_eq!(
            guarded_monotonic_ticks_with(|| {
                load_system_function("kernel32.dll", b"QueryPerformanceCounterMissing\0")
            }),
            0
        );
    }

    /// Пока указатель `QueryPerformanceCounter` ещё не разрешён,
    /// `cached_monotonic_ticks` возвращает `0` и не инициирует загрузку
    /// DLL: кэш после вызова остаётся неинициализированным. Разрешённый
    /// указатель при этом используется как обычно.
    #[test]
    fn cached_monotonic_ticks_with_unresolved_pointer_returns_zero_without_loading() {
        let unresolved = OnceLock::new();
        assert_eq!(cached_monotonic_ticks_from(&unresolved), 0);
        assert!(
            unresolved.get().is_none(),
            "cached ticks must not initiate DLL loading"
        );

        let unavailable = OnceLock::new();
        assert!(unavailable.set(None).is_ok());
        assert_eq!(cached_monotonic_ticks_from(&unavailable), 0);

        let resolved = OnceLock::new();
        assert!(
            resolved
                .set(Some(
                    fake_query_performance_counter_success as QueryPerformanceCounterFn,
                ))
                .is_ok()
        );
        assert_eq!(cached_monotonic_ticks_from(&resolved), 123_456);
    }

    /// Ошибка создания потока генерации в прогреве сразу устанавливает
    /// fallback, а не оставляет идентификатор неустановленным.
    #[tokio::test]
    async fn warm_up_thread_spawn_error_installs_fallback() {
        let lock = OnceLock::new();
        let fallback = format_daemon_boot_id(1_700_000_000_000_000_000, 1234, 7);

        warm_up_boot_id(
            &lock,
            || Err(std::io::Error::other("simulated thread spawn failure")),
            Duration::from_secs(1),
            || fallback.clone(),
        )
        .await;

        assert_eq!(lock.get().map(String::as_str), Some(fallback.as_str()));
        assert_daemon_boot_id_format(&fallback);
    }

    /// Таймаут прогрева устанавливает fallback, а кандидат отсоединённого
    /// потока генерации, завершившегося уже после таймаута, отбрасывается и
    /// не заменяет установленное значение.
    #[tokio::test]
    async fn warm_up_timeout_installs_fallback_and_discards_late_candidate() {
        let lock: &'static OnceLock<String> = Box::leak(Box::new(OnceLock::new()));
        let fallback = format_daemon_boot_id(1_700_000_000_000_000_000, 1234, 7);
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let mut done = spawn_boot_id_generation(lock, move || {
            // Имитируем зависший системный вызов: поток завершается только
            // после того, как тест отпустит его уже после таймаута.
            let _ = release_rx.recv();
            format_random_daemon_boot_id([0xab; 16])
        })
        .expect("generation thread must start");

        wait_for_boot_id_warm_up(lock, &mut done, Duration::from_millis(10), || {
            fallback.clone()
        })
        .await;
        assert_eq!(lock.get().map(String::as_str), Some(fallback.as_str()));
        assert_daemon_boot_id_format(&fallback);

        release_tx
            .send(())
            .expect("generation thread must be waiting");
        tokio::time::timeout(Duration::from_secs(1), &mut done)
            .await
            .expect("late generation thread must finish")
            .expect("late generation must signal completion");
        assert_eq!(lock.get().map(String::as_str), Some(fallback.as_str()));
    }

    /// Сбой запуска генерации, при котором канал закрыт без установленного
    /// кандидата, приводит к установке fallback, а не к пустому значению.
    #[tokio::test]
    async fn warm_up_closed_channel_without_candidate_installs_fallback() {
        let lock = OnceLock::new();
        let fallback = format_daemon_boot_id(1_700_000_000_000_000_000, 1234, 7);
        let (done_tx, mut done_rx) = oneshot::channel::<()>();
        drop(done_tx);

        wait_for_boot_id_warm_up(&lock, &mut done_rx, Duration::from_secs(1), || {
            fallback.clone()
        })
        .await;

        assert_eq!(lock.get().map(String::as_str), Some(fallback.as_str()));
        assert_daemon_boot_id_format(&fallback);
    }

    #[test]
    fn future_auto_pick_suppression_is_cleared_without_losing_session() {
        let now = 1_700_000_000_000;
        let mut saved_run = crate::run_state::RunState {
            running: true,
            strategy_id: Some("flowseal-general".into()),
            strategy_mode: StrategyMode::Single,
            mix_selection: None,
            suppress_auto_pick: true,
            suppress_auto_pick_at_ms: now + 1,
            suppress_auto_pick_rules_version: "2026.11".into(),
        };

        assert!(clear_future_auto_pick_suppression(
            &mut saved_run,
            now,
            "2026.11"
        ));
        assert!(saved_run.running);
        assert_eq!(saved_run.strategy_id.as_deref(), Some("flowseal-general"));
        assert!(!saved_run.suppress_auto_pick);
        assert_eq!(saved_run.suppress_auto_pick_at_ms, 0);
        assert!(saved_run.suppress_auto_pick_rules_version.is_empty());
        assert!(!clear_future_auto_pick_suppression(
            &mut saved_run,
            now,
            "2026.11"
        ));
    }

    #[test]
    fn auto_pick_suppression_is_preserved_without_future_timestamp_for_current_rules() {
        let now = 1_700_000_000_000;
        let saved = |suppress_auto_pick_at_ms, suppress_auto_pick_rules_version: &str| {
            crate::run_state::RunState {
                running: true,
                strategy_id: Some("flowseal-general".into()),
                strategy_mode: StrategyMode::Single,
                mix_selection: None,
                suppress_auto_pick: true,
                suppress_auto_pick_at_ms,
                suppress_auto_pick_rules_version: suppress_auto_pick_rules_version.into(),
            }
        };

        for (at_ms, rules_version) in [
            (now + 1, "2026.12"),
            (now, "2026.11"),
            (now - crate::auto_pick_state::RERUN_AFTER, "2026.11"),
        ] {
            let mut saved_run = saved(at_ms, rules_version);
            assert!(!clear_future_auto_pick_suppression(
                &mut saved_run,
                now,
                "2026.11"
            ));
            assert!(saved_run.running);
            assert_eq!(saved_run.strategy_id.as_deref(), Some("flowseal-general"));
            assert!(saved_run.suppress_auto_pick);
            assert_eq!(saved_run.suppress_auto_pick_at_ms, at_ms);
            assert_eq!(
                saved_run.suppress_auto_pick_rules_version.as_str(),
                rules_version
            );
        }
    }

    #[test]
    fn other_rules_suppression_survives_load_and_persist_cycle() {
        let now = 1_700_000_000_000;
        let saved_run = crate::run_state::RunState {
            running: true,
            strategy_id: Some("flowseal-general".into()),
            strategy_mode: StrategyMode::Single,
            mix_selection: None,
            suppress_auto_pick: true,
            suppress_auto_pick_at_ms: now - 1_000,
            suppress_auto_pick_rules_version: "2026.12".into(),
        };
        let mut loaded = saved_run.clone();
        assert!(!clear_future_auto_pick_suppression(
            &mut loaded,
            now,
            "2026.11"
        ));

        let suppression =
            StoredAutoPickSuppression::from_saved_run(&loaded, now, "2026.11").unwrap();
        assert!(!suppression.is_active(now, "2026.11"));

        // Успешное восстановление сессии вызывает `persist_session(true)`:
        // неактивная запись другой версии обязана записаться обратно.
        let loaded_config = BypassConfig::from_saved_run(&loaded);
        let persisted = session_run_state(true, loaded_config.as_ref(), Some(&suppression));
        assert_eq!(persisted, saved_run);

        let restored =
            StoredAutoPickSuppression::from_saved_run(&persisted, now, "2026.12").unwrap();
        assert!(restored.is_active(now, "2026.12"));
    }

    #[test]
    fn stale_current_suppression_is_dropped_but_future_other_is_kept_until_its_rules() {
        let now = 1_700_000_000_000;
        let stale_current = crate::run_state::RunState {
            running: false,
            strategy_id: None,
            strategy_mode: StrategyMode::Single,
            mix_selection: None,
            suppress_auto_pick: true,
            suppress_auto_pick_at_ms: now - crate::auto_pick_state::RERUN_AFTER,
            suppress_auto_pick_rules_version: "2026.11".into(),
        };
        assert!(
            StoredAutoPickSuppression::from_saved_run(&stale_current, now, "2026.11").is_none()
        );

        let mut future_other = crate::run_state::RunState {
            running: true,
            strategy_id: Some("flowseal-general".into()),
            strategy_mode: StrategyMode::Single,
            mix_selection: None,
            suppress_auto_pick: true,
            suppress_auto_pick_at_ms: now + 1,
            suppress_auto_pick_rules_version: "2026.12".into(),
        };
        assert!(!clear_future_auto_pick_suppression(
            &mut future_other,
            now,
            "2026.11"
        ));
        assert!(StoredAutoPickSuppression::from_saved_run(&future_other, now, "2026.11").is_some());
        assert!(clear_future_auto_pick_suppression(
            &mut future_other,
            now,
            "2026.12"
        ));
        assert!(StoredAutoPickSuppression::from_saved_run(&future_other, now, "2026.12").is_none());
    }

    #[test]
    fn suppression_rules_update_decisions_preserve_existing_semantics() {
        let now = 1_700_000_000_000;
        let other = StoredAutoPickSuppression {
            at_ms: now,
            rules_version: "2026.12".into(),
        };
        assert_eq!(
            suppression_on_rules_update(&other, "2026.11", "2026.11", now),
            SuppressionOnRulesUpdate::Keep
        );
        assert_eq!(
            suppression_on_rules_update(&other, "2026.11", "2026.12", now),
            SuppressionOnRulesUpdate::Activate
        );
        assert_eq!(
            suppression_on_rules_update(&other, "2026.11", "2026.13", now),
            SuppressionOnRulesUpdate::Clear
        );

        let active = StoredAutoPickSuppression {
            at_ms: now,
            rules_version: "2026.11".into(),
        };
        assert_eq!(
            suppression_on_rules_update(&active, "2026.11", "2026.12", now),
            SuppressionOnRulesUpdate::Clear
        );

        let future = StoredAutoPickSuppression {
            at_ms: now + 1,
            rules_version: "2026.12".into(),
        };
        assert_eq!(
            suppression_on_rules_update(&future, "2026.11", "2026.12", now),
            SuppressionOnRulesUpdate::Clear
        );
    }

    #[tokio::test]
    async fn awaited_run_state_saves_keep_call_order_and_other_rules_suppression() {
        let suppression = StoredAutoPickSuppression {
            at_ms: 1_700_000_000_000,
            rules_version: "2026.12".into(),
        };
        let config = BypassConfig::single("flowseal-general".into());
        let snapshots = vec![
            session_run_state(false, Some(&config), Some(&suppression)),
            session_run_state(true, Some(&config), Some(&suppression)),
            session_run_state(false, None, Some(&suppression)),
        ];
        let saved = Arc::new(std::sync::Mutex::new(Vec::new()));

        for snapshot in &snapshots {
            let saved = Arc::clone(&saved);
            // Копия снимка нужна владеющей задаче записи; оригинал остаётся
            // для сравнения порядка после всех ожидаемых записей.
            let snapshot = snapshot.clone();
            let result = save_run_state_blocking(snapshot, move |state| {
                saved
                    .lock()
                    .map_err(|error| DaemonError::Sync(error.to_string()))?
                    .push(state.clone());
                Ok(())
            })
            .await;
            assert!(matches!(result, Ok(Ok(()))));
        }

        let saved = saved.lock().unwrap();
        assert_eq!(*saved, snapshots);
        assert!(saved.iter().all(|state| {
            state.suppress_auto_pick
                && state.suppress_auto_pick_at_ms == suppression.at_ms
                && state.suppress_auto_pick_rules_version == suppression.rules_version
        }));
    }

    #[tokio::test]
    async fn saved_state_load_retries_after_task_panic() {
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let load_attempts = Arc::clone(&attempts);
        let loaded = load_saved_state_fail_closed("2026.11", move |rules_version| {
            let attempt = load_attempts.fetch_add(1, Ordering::SeqCst);
            assert_eq!(rules_version, "2026.11");
            if attempt == 0 {
                panic!("simulated saved state load panic");
            }
            LoadedSavedState {
                saved_run: crate::run_state::RunState {
                    running: true,
                    strategy_id: Some("flowseal-general".into()),
                    strategy_mode: StrategyMode::Single,
                    mix_selection: None,
                    suppress_auto_pick: true,
                    suppress_auto_pick_at_ms: 1_700_000_000_000,
                    suppress_auto_pick_rules_version: "2026.12".into(),
                },
                run_state_save_pending: true,
                auto_pick_state_save_pending: Some(crate::auto_pick_state::AutoPickState {
                    last_run_ms: 0,
                    rules_version: "2026.11".into(),
                    chosen: "flowseal-general".into(),
                }),
            }
        })
        .await
        .unwrap();

        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(loaded.saved_run.running);
        assert_eq!(
            loaded.saved_run.strategy_id.as_deref(),
            Some("flowseal-general")
        );
        assert!(loaded.saved_run.suppress_auto_pick);
        assert_eq!(loaded.saved_run.suppress_auto_pick_rules_version, "2026.12");
        assert!(loaded.run_state_save_pending);
        assert!(loaded.auto_pick_state_save_pending.is_some());
    }

    #[tokio::test]
    async fn saved_state_load_fails_closed_after_second_task_panic() {
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let load_attempts = Arc::clone(&attempts);
        let result = load_saved_state_fail_closed("2026.11", move |rules_version| {
            assert_eq!(rules_version, "2026.11");
            load_attempts.fetch_add(1, Ordering::SeqCst);
            panic!("simulated saved state load panic")
        })
        .await;

        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        match result {
            Err(DaemonError::Sync(message)) => {
                assert!(message.contains("refusing to start with unknown run state"));
            }
            other => panic!("expected fail-closed sync error, got {other:?}"),
        }
    }

    #[test]
    fn state_save_retry_is_rate_limited() {
        let start = Instant::now();
        assert!(state_save_retry_due(None, start, false));
        assert!(!state_save_retry_due(Some(start), start, false));
        assert!(state_save_retry_due(Some(start), start, true));
        assert!(state_save_retry_due(
            Some(start),
            start + STATE_SAVE_RETRY_INTERVAL,
            false
        ));
    }

    #[test]
    fn sanitize_resume_plan_stops_running_and_paused_without_strategy() {
        for status in [StrategyStatus::Running, StrategyStatus::Paused] {
            let mut plan = ResumePlan {
                status,
                strategy_id: None,
                config: None,
                pause_reason: Some(PauseReason::Anticheat),
                pause_mode: Some(AnticheatPauseMode::Full),
                auto_pick: false,
                selected_strategy_ids: None,
                quick_check: false,
                test_run_id: Some(7),
            };

            assert_eq!(sanitize_resume_plan_fields(&mut plan, |_| true), None);
            assert_eq!(plan.status, StrategyStatus::Stopped);
            assert!(plan.strategy_id.is_none());
            assert!(plan.pause_reason.is_none());
            assert!(plan.pause_mode.is_none());
        }
    }

    #[test]
    fn adaptive_mix_replaces_only_general_and_persists_selection() {
        let selection = MixStrategySelection {
            youtube_google: "youtube".into(),
            discord: "discord".into(),
            general: "general".into(),
        };
        let config = BypassConfig::adaptive_mix(selection.clone());
        assert_eq!(config.active_id(), "general");
        assert_eq!(config.mode(), StrategyMode::AdaptiveMix);

        let switched = config.with_general("general-2".into());
        assert_eq!(switched.active_id(), "general-2");
        assert_eq!(
            switched
                .selection()
                .map(|selection| selection.youtube_google.as_str()),
            Some("youtube")
        );
        assert_eq!(
            switched
                .selection()
                .map(|selection| selection.discord.as_str()),
            Some("discord")
        );

        let state = session_run_state(true, Some(&config), None);
        assert_eq!(state.strategy_id.as_deref(), Some("general"));
        assert_eq!(state.strategy_mode, StrategyMode::AdaptiveMix);
        assert_eq!(state.mix_selection, Some(selection));
    }

    #[test]
    fn incomplete_saved_mix_does_not_fall_back_to_general() {
        let saved = crate::run_state::RunState {
            running: true,
            strategy_id: Some("general".into()),
            strategy_mode: StrategyMode::AdaptiveMix,
            mix_selection: None,
            suppress_auto_pick: false,
            suppress_auto_pick_at_ms: 0,
            suppress_auto_pick_rules_version: String::new(),
        };

        assert_eq!(BypassConfig::from_saved_run(&saved), None);
    }

    #[test]
    fn sanitize_resume_plan_drops_whole_mix_when_non_general_is_removed() {
        let selection = MixStrategySelection {
            youtube_google: "youtube".into(),
            discord: "discord".into(),
            general: "general".into(),
        };
        let mut plan = ResumePlan {
            status: StrategyStatus::Running,
            strategy_id: Some("general".into()),
            config: Some(BypassConfig::adaptive_mix(selection)),
            pause_reason: None,
            pause_mode: None,
            auto_pick: false,
            selected_strategy_ids: None,
            quick_check: false,
            test_run_id: Some(7),
        };

        assert_eq!(
            sanitize_resume_plan_fields(&mut plan, |id| id != "discord"),
            Some("discord".to_string())
        );
        assert_eq!(plan.status, StrategyStatus::Stopped);
        assert!(plan.strategy_id.is_none());
        assert!(plan.config.is_none());
    }

    #[test]
    fn generated_mix_file_validation_rejects_traversal_and_nul() {
        assert!(
            validate_generated_files(&[GeneratedFile {
                file_name: "../evil.txt".into(),
                contents: "example.com".into(),
            }])
            .is_err()
        );
        assert!(
            validate_generated_files(&[GeneratedFile {
                file_name: "otd-mix-discord.txt".into(),
                contents: "example.com\0".into(),
            }])
            .is_err()
        );
    }

    #[test]
    fn cancel_test_foreign_id_does_not_match_active_run() {
        assert!(test_run_matches(Some(7), true, false, 7));
        assert!(test_run_matches(Some(7), false, true, 7));
        assert!(!test_run_matches(Some(7), true, false, 8));
        assert!(!test_run_matches(Some(7), false, false, 7));
        assert!(!test_run_matches(None, true, true, 7));
    }

    #[test]
    fn embedded_manifest_contains_flowseal_strategies() {
        let manifest = embedded_manifest();
        assert!(
            manifest
                .strategies
                .iter()
                .any(|s| s.id == "flowseal-general")
        );
        assert!(!manifest.services.is_empty());
        let mut ids = std::collections::BTreeSet::new();
        assert!(
            manifest
                .strategies
                .iter()
                .all(|strategy| ids.insert(strategy.id.as_str())),
            "embedded manifest strategy ids must be unique"
        );
    }

    #[test]
    fn selected_strategy_validation_limits_and_orders_ids() {
        let mut manifest = embedded_manifest();
        manifest.strategies = ["a", "b"]
            .into_iter()
            .map(|id| shared::StrategyPreset {
                id: id.to_string(),
                title: id.to_string(),
                description: String::new(),
                args: Vec::new(),
                provider_asns: Vec::new(),
                regions: Vec::new(),
                priority: 0,
            })
            .collect();

        assert_eq!(
            validate_selected_strategy_ids(&manifest, &["b".into(), "a".into()]).unwrap(),
            vec!["a".to_string(), "b".to_string()]
        );
        assert!(validate_selected_strategy_ids(&manifest, &[]).is_err());
        assert!(validate_selected_strategy_ids(&manifest, &["a".into(), "a".into()]).is_err());
        assert!(validate_selected_strategy_ids(&manifest, &["missing".into()]).is_err());
        assert!(
            validate_selected_strategy_ids(&manifest, &["a".into(), "b".into(), "c".into()])
                .is_err()
        );
    }

    #[test]
    fn selective_results_merge_with_previous_and_full_results_replace() {
        let outcome = |id: &str, score: i32| TestOutcome {
            strategy_id: id.to_string(),
            ok: score > 0,
            latency_ms: 0,
            bytes_received: 0,
            http_ok: 0,
            http_total: 0,
            score,
            quic_ok: None,
            note: None,
            invalid_reason: None,
            degraded_reason: None,
            groups: Vec::new(),
        };
        let mut manifest = embedded_manifest();
        manifest.strategies = ["a", "b", "c"]
            .into_iter()
            .map(|id| shared::StrategyPreset {
                id: id.to_string(),
                title: id.to_string(),
                description: String::new(),
                args: Vec::new(),
                provider_asns: Vec::new(),
                regions: Vec::new(),
                priority: 0,
            })
            .collect();
        let previous = vec![outcome("a", 1), outcome("b", 2), outcome("stale", 9)];

        let merged = merge_test_results(
            &manifest,
            &previous,
            vec![outcome("b", 20)],
            Some(&["b".to_string()]),
        );
        assert_eq!(
            merged
                .iter()
                .map(|result| (result.strategy_id.as_str(), result.score))
                .collect::<Vec<_>>(),
            vec![("a", 1), ("b", 20)]
        );

        let full = merge_test_results(&manifest, &previous, vec![outcome("c", 3)], None);
        assert_eq!(full.len(), 3);
        assert_eq!(full[2], outcome("c", 3));
        assert!(full[0].invalid_reason.is_some());
        assert!(full[1].invalid_reason.is_some());
    }

    #[test]
    fn quick_results_keep_confirmed_and_feed_watchdog_candidates() {
        let outcome =
            |id: &str, ok: bool, http_ok: u32, degraded: bool, invalid: bool| TestOutcome {
                strategy_id: id.to_string(),
                ok,
                latency_ms: 0,
                bytes_received: 0,
                http_ok,
                http_total: 20,
                score: http_ok as i32,
                quic_ok: None,
                note: None,
                invalid_reason: invalid.then(|| "winws did not start".to_string()),
                degraded_reason: degraded
                    .then(|| "screening measurement was not sequentially confirmed".to_string()),
                groups: Vec::new(),
            };
        let mut manifest = embedded_manifest();
        manifest.strategies = ["a", "b", "c", "d"]
            .into_iter()
            .map(|id| shared::StrategyPreset {
                id: id.to_string(),
                title: id.to_string(),
                description: String::new(),
                args: Vec::new(),
                provider_asns: Vec::new(),
                regions: Vec::new(),
                priority: 0,
            })
            .collect();
        let previous = vec![
            outcome("a", true, 10, false, false),
            outcome("b", true, 8, true, false),
            outcome("c", false, 0, false, false),
            outcome("d", false, 5, true, false),
        ];
        let fresh = vec![
            outcome("a", false, 0, true, false),
            outcome("b", false, 0, true, false),
            outcome("c", false, 6, true, false),
            outcome("d", false, 0, false, true),
        ];

        let merged = merge_quick_check_results(&manifest, &previous, fresh);

        assert!(merged[0].is_confirmed());
        assert_eq!(merged[0].http_ok, 10);
        assert!(merged[1].is_degraded());
        assert_eq!(merged[1].http_ok, 8);
        assert_eq!(merged[2].http_ok, 6);
        assert!(merged[2].degraded_reason.is_some());
        assert_eq!(merged[3].http_ok, 5);
        assert!(merged[3].invalid_reason.is_none());
    }

    #[test]
    fn udp_pause_removes_udp_blocks_but_keeps_tcp() {
        let manifest = embedded_manifest();
        let strategy = manifest
            .strategies
            .iter()
            .find(|preset| preset.id == "flowseal-general")
            .unwrap();
        let stripped = without_udp_blocks(&strategy.args).expect("TCP filter should remain");
        assert!(!stripped.iter().any(|a| a.starts_with("--filter-udp=")));
        assert!(!stripped.iter().any(|a| a.starts_with("--wf-udp-out=")));
        assert!(!stripped.iter().any(|a| a.starts_with("--wf-udp-in=")));
        assert!(stripped.iter().any(|a| a.starts_with("--filter-tcp=")));
        assert!(stripped.iter().any(|a| a == "--new"));
        // Глобальные lua-init/шаблоны обязаны сохраниться, иначе TCP-профили
        // zapret2 не смогут загрузить скрипты и импортировать списки.
        assert!(stripped.iter().any(|a| a.starts_with("--lua-init=@{LUA}")));
        assert!(stripped.iter().any(|a| a == "--template=h"));
        // Глобальный захват TCP обязан остаться до первого `--new` — иначе
        // winws2 не применит его к мультипрофильной стратегии.
        let first_profile = stripped
            .iter()
            .position(|a| a == "--new")
            .unwrap_or(stripped.len());
        assert!(
            stripped[..first_profile]
                .iter()
                .any(|a| a.starts_with("--wf-tcp-out="))
        );
    }

    #[test]
    fn udp_pause_rejected_when_strategy_is_udp_only() {
        let args = vec![
            "--wf-tcp=80,443".to_string(),
            "--wf-udp=443".to_string(),
            "--filter-udp=443".to_string(),
            "--dpi-desync=fake".to_string(),
        ];
        assert!(without_udp_blocks(&args).is_none());
    }
}
