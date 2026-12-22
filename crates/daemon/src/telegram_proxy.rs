//! Встроенный Telegram MTProto WS-прокси.
//!
//! Повторяет актуальный механизм Flowseal `tg-ws-proxy`: Telegram Desktop
//! подключается к локальному MTProto-прокси, а служба перешифровывает поток
//! и отправляет его WebSocket-ом к `kws<dc>.web.telegram.org`, через
//! CF-домены или прямым TCP к дата-центру Telegram. Отдельный Python-exe
//! в пакет не нужен.

use std::collections::HashMap;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use aes::cipher::{KeyIvInit, StreamCipher};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shared::TelegramProxyState;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::error::{DaemonError, Result};

type AesCtr = ctr::Ctr128BE<aes::Aes256>;

const CONFIG_FILE: &str = shared::security::TELEGRAM_PROXY_CONFIG_FILE;
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const DEFAULT_PORT: u16 = 1443;
const HANDSHAKE_LEN: usize = 64;
const MAX_WS_MESSAGE_LEN: usize = 4 * 1024 * 1024;
const MAX_SPLITTER_BUFFER_LEN: usize = 1024 * 1024;
const MAX_CLIENTS: usize = 32;
const MAX_UNAUTHENTICATED_HANDSHAKES: usize = 8;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const BAD_HANDSHAKE_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const BAD_HANDSHAKE_DRAIN_MAX_BYTES: usize = 16 * 1024;
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const ROUTE_FAILURE_COOLDOWN: Duration = Duration::from_secs(20);
const ROUTE_FAILURE_WINDOW: Duration = Duration::from_secs(15);
const CF_DOMAINS_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt";
const CF_CONNECT_TIMEOUTS_SECS: [u64; 6] = [3, 3, 4, 4, 5, 5];
const CF_MAX_ATTEMPTS: usize = CF_CONNECT_TIMEOUTS_SECS.len();
const CF_TOTAL_TIMEOUT: Duration = Duration::from_secs(20);
const CF_TIMEOUT_COOLDOWN: Duration = Duration::from_secs(30);
const CF_DOMAINS_MAX_BYTES: usize = 64 * 1024;
const CF_DOMAINS_MAX_COUNT: usize = 256;
const WS_HANDSHAKE_MAX_BYTES: usize = 16 * 1024;

const PROTO_TAG_ABRIDGED: [u8; 4] = [0xef, 0xef, 0xef, 0xef];
const PROTO_TAG_INTERMEDIATE: [u8; 4] = [0xee, 0xee, 0xee, 0xee];
const PROTO_TAG_SECURE: [u8; 4] = [0xdd, 0xdd, 0xdd, 0xdd];

fn default_port() -> u16 {
    DEFAULT_PORT
}

/// Сохраняемые настройки прокси. Секрет хранит только daemon.
///
/// `Debug` ручной: секрет не должен попадать в журнал от будущего `?config`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelegramProxyConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
}

impl std::fmt::Debug for TelegramProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramProxyConfig")
            .field("enabled", &self.enabled)
            .field("port", &self.port)
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

impl Default for TelegramProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: DEFAULT_PORT,
            secret: None,
        }
    }
}

impl TelegramProxyConfig {
    fn validate_and_normalize(&mut self) -> std::result::Result<(), String> {
        if self.port == 0 {
            return Err("порт Telegram-прокси не может быть 0".to_string());
        }
        if let Some(secret) = &self.secret {
            let bytes = decode_secret(secret)
                .ok_or_else(|| "секрет Telegram-прокси должен быть 32 hex-символами".to_string())?;
            self.secret = Some(hex_encode(&bytes));
        }
        Ok(())
    }
}

enum ConfigLoad {
    Missing,
    Loaded {
        config: TelegramProxyConfig,
        notice: Option<String>,
    },
    Corrupt(String),
}

/// Корень данных без создания каталогов: `paths::data_dir` делает
/// `create_dir_all` и тем самым следовал бы за junction до проверки.
fn data_root_path() -> Result<PathBuf> {
    let base = shared::windows_paths::program_data_dir().map_err(DaemonError::Windows)?;
    Ok(base.join("OTD Production").join("Zapret Frame"))
}

fn private_config_dir_in(root: &Path) -> PathBuf {
    root.join(shared::security::TELEGRAM_PROXY_PRIVATE_DIR)
}

fn config_path_in(root: &Path) -> PathBuf {
    private_config_dir_in(root).join(CONFIG_FILE)
}

fn legacy_config_path_in(root: &Path) -> PathBuf {
    root.join(CONFIG_FILE)
}

/// Открытые и проверенные компоненты корня данных.
struct ConfigRoot {
    _guards: Vec<shared::security::DirectoryGuard>,
}

/// Private-каталог вместе с guard-ами корня и самого каталога: пока структура
/// жива, компоненты пути нельзя переименовать и подменить ссылкой.
struct PrivateConfigDir {
    dir: PathBuf,
    _root: ConfigRoot,
    _guard: shared::security::DirectoryGuard,
}

/// Проверяет родителя корня (`OTD Production`) и сам корень (`Zapret Frame`)
/// до любого чтения или создания внутри них.
///
/// При `create` отсутствующие компоненты создаются по одному после проверки
/// родителя, а не `create_dir_all` сквозь возможную ссылку. Reparse point в
/// корне не ремонтируется автоматически: это уже подмена дерева данных, а не
/// одного private-каталога, поэтому ошибка явная и fail-closed.
fn open_config_root(root: &Path, create: bool) -> Result<Option<ConfigRoot>> {
    let mut chain = Vec::new();
    if let Some(parent) = root.parent()
        && !parent.as_os_str().is_empty()
    {
        chain.push(parent.to_path_buf());
    }
    chain.push(root.to_path_buf());

    let mut guards = Vec::new();
    for dir in chain {
        match shared::security::open_directory_no_reparse(&dir) {
            Ok(Some(guard)) => guards.push(guard),
            Ok(None) if create => {
                match std::fs::create_dir(&dir) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(e.into()),
                }
                match shared::security::open_directory_no_reparse(&dir) {
                    Ok(Some(guard)) => guards.push(guard),
                    Ok(None) => {
                        return Err(DaemonError::TelegramProxy(format!(
                            "каталог данных не создан: {}",
                            dir.display()
                        )));
                    }
                    Err(e) => {
                        return Err(DaemonError::TelegramProxy(format!(
                            "небезопасный каталог данных Telegram-прокси: {e}; прокси не запущен"
                        )));
                    }
                }
            }
            Ok(None) => return Ok(None),
            Err(e) => {
                return Err(DaemonError::TelegramProxy(format!(
                    "небезопасный каталог данных Telegram-прокси: {e}; прокси не запущен"
                )));
            }
        }
    }
    Ok(Some(ConfigRoot { _guards: guards }))
}

/// Создаёт private-каталог внутри корня данных и закрывает его DACL.
///
/// Каталог остаётся внутри дерева приложения, поэтому `keep_data` сохраняет
/// настройки, а `remove_data` удаляет их вместе с остальными данными. GUI
/// сюда не ходит: секрет он получает только от службы по Named Pipe.
fn ensure_private_config_dir_in(root: &Path, harden: bool) -> Result<PrivateConfigDir> {
    let root_guard = open_config_root(root, true)?.ok_or_else(|| {
        DaemonError::TelegramProxy("корень данных Telegram-прокси отсутствует".to_string())
    })?;
    let dir = private_config_dir_in(root);
    // Ссылку на месте private-каталога ремонтируем заменой самой ссылки:
    // remove_reparse_point удаляет reparse point по дескриптору и не трогает
    // цель. Обычный файл на этом месте не удаляем — это явная ошибка.
    for _ in 0..3 {
        match std::fs::symlink_metadata(&dir) {
            Ok(metadata) if shared::security::metadata_is_reparse(&metadata) => {
                match shared::security::remove_reparse_point(&dir) {
                    Ok(true) => continue,
                    Ok(false) => {
                        return Err(DaemonError::TelegramProxy(format!(
                            "private-каталог Telegram-прокси изменился во время проверки: {}",
                            dir.display()
                        )));
                    }
                    Err(e) => {
                        return Err(DaemonError::TelegramProxy(format!(
                            "не удалось безопасно заменить ссылку private-каталога Telegram-прокси: {e}"
                        )));
                    }
                }
            }
            Ok(metadata) if metadata.is_dir() => break,
            Ok(_) => {
                return Err(DaemonError::TelegramProxy(
                    "private-каталог Telegram-прокси не является каталогом; объект не удалён"
                        .to_string(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match std::fs::create_dir(&dir) {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            },
            Err(e) => return Err(e.into()),
        }
    }
    let guard = match shared::security::open_directory_no_reparse(&dir) {
        Ok(Some(guard)) => guard,
        Ok(None) => {
            return Err(DaemonError::TelegramProxy(
                "не удалось безопасно создать private-каталог Telegram-прокси".to_string(),
            ));
        }
        Err(e) => {
            return Err(DaemonError::TelegramProxy(format!(
                "небезопасный private-каталог Telegram-прокси: {e}; прокси не запущен"
            )));
        }
    };
    if harden {
        shared::security::harden_secret_path(&dir).map_err(|e| {
            DaemonError::TelegramProxy(format!(
                "не удалось закрыть права private-каталога Telegram-прокси: {e}"
            ))
        })?;
    }
    Ok(PrivateConfigDir {
        dir,
        _root: root_guard,
        _guard: guard,
    })
}

fn load_config_from(path: &Path) -> ConfigLoad {
    // Файл открывается как сам объект, без разыменования ссылки: enabled,
    // port и secret по symlink/junction не загружаются никогда.
    let mut file = match shared::security::open_regular_file_no_reparse(path) {
        Ok(Some(file)) => file,
        Ok(None) => return ConfigLoad::Missing,
        Err(e) => {
            return ConfigLoad::Corrupt(format!(
                "небезопасный {CONFIG_FILE}: {e}; настройки по ссылке не загружены, прокси не запущен"
            ));
        }
    };
    let mut bytes = Vec::new();
    if let Err(e) = (&mut file)
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
    {
        return ConfigLoad::Corrupt(format!("не удалось прочитать {CONFIG_FILE}: {e}"));
    }
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return ConfigLoad::Corrupt(format!("{CONFIG_FILE} слишком большой"));
    }
    match serde_json::from_slice::<TelegramProxyConfig>(&bytes) {
        Ok(mut config) => match config.validate_and_normalize() {
            Ok(()) => ConfigLoad::Loaded {
                config,
                notice: None,
            },
            Err(e) => ConfigLoad::Corrupt(format!("{CONFIG_FILE}: {e}")),
        },
        Err(e) => ConfigLoad::Corrupt(format!("не удалось разобрать {CONFIG_FILE}: {e}")),
    }
}

fn remove_legacy_config(path: &Path) -> std::result::Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if shared::security::metadata_is_reparse(&metadata) => {
            match shared::security::remove_reparse_point(path) {
                Ok(true) => Ok(()),
                Ok(false) => Err(format!(
                    "прежний {CONFIG_FILE} изменился во время проверки и не был удалён"
                )),
                Err(e) => Err(format!(
                    "не удалось удалить ссылку прежнего {CONFIG_FILE} из корня данных: {e}"
                )),
            }
        }
        Ok(metadata) if !metadata.is_file() => Err(format!(
            "прежний {CONFIG_FILE} в корне данных не является файлом и не был удалён"
        )),
        Ok(_) => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!(
                "не удалось удалить прежний {CONFIG_FILE} из корня данных: {e}"
            )),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "не удалось проверить прежний {CONFIG_FILE} в корне данных: {e}"
        )),
    }
}

/// Загружает конфиг из private-каталога, мигрируя legacy-файл из корня.
///
/// Legacy-файл наследовал DACL дерева с `BU GRGX`, то есть секрет мог
/// прочитать любой локальный пользователь. Поэтому при миграции секрет не
/// переносится как есть, а ротируется; прежний файл удаляется только после
/// успешной записи нового, а пользователю возвращается честное уведомление
/// открыть ссылку заново. Если private-конфиг уже есть, legacy-копия просто
/// удаляется и не используется как fallback.
fn load_config_from_root(root: &Path) -> Result<ConfigLoad> {
    // Сначала корень и private-каталог, только потом файл: чтение private-
    // конфига до проверки каталога следовало бы за junction в цель ссылки.
    let Some(_root_guard) = open_config_root(root, false)? else {
        return Ok(ConfigLoad::Missing);
    };
    let private_dir = private_config_dir_in(root);
    let private_path = config_path_in(root);
    let legacy_path = legacy_config_path_in(root);
    let private_guard = match shared::security::open_directory_no_reparse(&private_dir) {
        Ok(guard) => guard,
        Err(e) => {
            return Ok(ConfigLoad::Corrupt(format!(
                "небезопасный private-каталог Telegram-прокси: {e}; настройки не загружены, прокси не запущен"
            )));
        }
    };
    if private_guard.is_some() {
        match load_config_from(&private_path) {
            ConfigLoad::Loaded { config, .. } => {
                let legacy_is_link = matches!(
                    shared::security::path_is_reparse_point(&legacy_path),
                    Ok(true)
                );
                let notice = match remove_legacy_config(&legacy_path) {
                    Ok(()) if legacy_is_link => Some(format!(
                        "Прежний {CONFIG_FILE} был ссылкой и удалён без следования за ней; настройки по нему не загружались."
                    )),
                    Ok(()) => None,
                    Err(error) if legacy_is_link => {
                        return Ok(ConfigLoad::Corrupt(format!(
                            "{error}; прокси не запущен, пока ссылка в корне данных не будет удалена"
                        )));
                    }
                    Err(error) => Some(error),
                };
                return Ok(ConfigLoad::Loaded { config, notice });
            }
            ConfigLoad::Corrupt(error) => return Ok(ConfigLoad::Corrupt(error)),
            ConfigLoad::Missing => {}
        }
    }
    match load_config_from(&legacy_path) {
        ConfigLoad::Missing => Ok(ConfigLoad::Missing),
        ConfigLoad::Corrupt(error) => Ok(ConfigLoad::Corrupt(error)),
        ConfigLoad::Loaded { mut config, .. } => {
            let rotated = config.secret.is_some();
            if rotated {
                config.secret = Some(generate_secret());
            }
            let private_dir_guard = ensure_private_config_dir_in(root, true)?;
            save_config_to_with_harden(&private_dir_guard.dir.join(CONFIG_FILE), &config, true)?;
            let mut notices = Vec::new();
            if rotated {
                notices.push(
                    "Секрет Telegram-прокси обновлён при переносе в защищённое хранилище, потому что прежний файл мог прочитать любой локальный пользователь. Откройте ссылку прокси заново."
                        .to_string(),
                );
            }
            if let Err(error) = remove_legacy_config(&legacy_path) {
                notices.push(error);
            }
            Ok(ConfigLoad::Loaded {
                config,
                notice: (!notices.is_empty()).then(|| notices.join(" ")),
            })
        }
    }
}

fn load_config_inner() -> Result<ConfigLoad> {
    let root = data_root_path()?;
    load_config_from_root(&root)
}

fn load_config() -> ConfigLoad {
    match load_config_inner() {
        Ok(load) => load,
        Err(e) => ConfigLoad::Corrupt(e.to_string()),
    }
}

#[cfg(test)]
fn save_config_to(path: &Path, config: &TelegramProxyConfig) -> Result<()> {
    save_config_to_with_harden(path, config, true)
}

fn save_config_to_with_harden(
    path: &Path,
    config: &TelegramProxyConfig,
    harden: bool,
) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(config)?;
    // Приватная запись нужна именно в private-каталоге: имя файла само по себе
    // не должно превращать любой тестовый или временный путь в secret-путь.
    // `harden=false` существует только для тестов ремонта ссылки, чтобы не
    // запирать временный каталог secret-DACL от тестового пользователя.
    let in_private_dir = path
        .parent()
        .and_then(|parent| parent.file_name())
        .and_then(|name| name.to_str())
        == Some(shared::security::TELEGRAM_PROXY_PRIVATE_DIR);
    if in_private_dir && harden {
        crate::atomic_write::write_private(path, &bytes)
    } else if in_private_dir {
        crate::atomic_write::write_checked_without_dacl(path, &bytes)
    } else {
        crate::atomic_write::write(path, &bytes)
    }
}

fn save_config_in(root: &Path, config: &TelegramProxyConfig, harden: bool) -> Result<()> {
    let private_dir_guard = ensure_private_config_dir_in(root, harden)?;
    save_config_to_with_harden(&private_dir_guard.dir.join(CONFIG_FILE), config, harden)
}

fn save_config(config: &TelegramProxyConfig) -> Result<()> {
    let root = data_root_path()?;
    save_config_in(&root, config, true)
}

async fn save_config_async(config: TelegramProxyConfig) -> Result<()> {
    tokio::task::spawn_blocking(move || save_config(&config))
        .await
        .map_err(|e| DaemonError::Sync(format!("telegram proxy settings save task: {e}")))?
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

fn generate_secret() -> String {
    hex_encode(&random_bytes::<16>())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_secret(secret: &str) -> Option<[u8; 16]> {
    let bytes = secret.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        out[index] = (high << 4) | low;
    }
    Some(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

struct Runtime {
    port: u16,
    secret: [u8; 16],
    shutdown: watch::Sender<bool>,
    listener_task: Option<JoinHandle<()>>,
    cf_refresh_task: Option<JoinHandle<()>>,
    stopping: bool,
}

/// Владелец настроек и runtime встроенного Telegram-прокси.
pub(crate) struct TelegramProxy {
    config: TelegramProxyConfig,
    config_loaded: bool,
    load_error: Option<String>,
    migration_notice: Option<String>,
    runtime: Option<Runtime>,
    last_error: Option<String>,
    maintenance_suspended: bool,
    restart_failures: u32,
    restart_not_before: Option<Instant>,
    active_connections: Arc<AtomicUsize>,
    client_slots: Arc<Semaphore>,
    unauthenticated_slots: Arc<Semaphore>,
    /// Все клиентские задачи всех поколений runtime. JoinSet живёт в
    /// владельце прокси, а не в Runtime: смерть listener не должна
    /// превращать сессии в detached-задачи, недоступные stop_runtime.
    client_tasks: Arc<tokio::sync::Mutex<JoinSet<()>>>,
}

impl TelegramProxy {
    pub(crate) fn new() -> Self {
        Self {
            config: TelegramProxyConfig::default(),
            config_loaded: false,
            load_error: None,
            migration_notice: None,
            runtime: None,
            last_error: None,
            maintenance_suspended: false,
            restart_failures: 0,
            restart_not_before: None,
            active_connections: Arc::new(AtomicUsize::new(0)),
            client_slots: Arc::new(Semaphore::new(MAX_CLIENTS)),
            unauthenticated_slots: Arc::new(Semaphore::new(MAX_UNAUTHENTICATED_HANDSHAKES)),
            client_tasks: Arc::new(tokio::sync::Mutex::new(JoinSet::new())),
        }
    }

    /// Загружает настройки и поднимает прокси, если он был включён.
    /// Ошибка bind не роняет службу: она видна в состоянии для UI.
    pub(crate) async fn initialize(&mut self) {
        if self.config_loaded {
            return;
        }
        let loaded = tokio::task::spawn_blocking(load_config).await;
        match loaded {
            Ok(ConfigLoad::Missing) => {}
            Ok(ConfigLoad::Loaded { config, notice }) => {
                self.config = config;
                self.migration_notice = notice;
            }
            Ok(ConfigLoad::Corrupt(error)) => {
                tracing::warn!(error = %error, "telegram proxy settings are corrupt; proxy stays off");
                self.load_error = Some(error.clone());
                self.last_error = Some(error);
            }
            Err(e) => {
                let error = format!("не удалось загрузить настройки Telegram-прокси: {e}");
                self.load_error = Some(error.clone());
                self.last_error = Some(error);
            }
        }
        self.config_loaded = true;

        if !self.config.enabled || self.load_error.is_some() {
            return;
        }
        if self.config.secret.is_none() {
            let mut config = self.config.clone();
            config.secret = Some(generate_secret());
            match save_config_async(config.clone()).await {
                Ok(()) => self.config = config,
                Err(e) => {
                    self.last_error = Some(e.to_string());
                    self.note_restart_failure();
                    return;
                }
            }
        }
        if let Err(e) = self.start_runtime().await {
            tracing::warn!(error = %e, "telegram proxy autostart failed");
            self.last_error = Some(e.to_string());
            self.note_restart_failure();
        }
    }

    async fn ensure_loaded(&mut self) {
        if !self.config_loaded {
            self.initialize().await;
        }
    }

    pub(crate) async fn state(&mut self) -> TelegramProxyState {
        self.ensure_loaded().await;
        self.maintain_health().await;
        self.state_snapshot()
    }

    pub(crate) fn state_snapshot(&self) -> TelegramProxyState {
        let running = self.runtime.as_ref().is_some_and(|runtime| {
            !runtime.stopping
                && runtime
                    .listener_task
                    .as_ref()
                    .is_some_and(|task| !task.is_finished())
        });
        let proxy_link = if running {
            self.config.secret.as_ref().map(|secret| {
                format!(
                    "tg://proxy?server=127.0.0.1&port={}&secret=dd{}",
                    self.config.port, secret
                )
            })
        } else {
            None
        };
        TelegramProxyState {
            enabled: self.config.enabled,
            port: self.config.port,
            secret: self.config.secret.clone(),
            running,
            error: self
                .load_error
                .clone()
                .or_else(|| self.last_error.clone())
                .or_else(|| self.migration_notice.clone()),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            proxy_link,
        }
    }

    /// `true`, если listener неожиданно умер и UI надо обновить.
    pub(crate) fn check_health(&mut self) -> bool {
        let dead = self.runtime.as_ref().is_some_and(|runtime| {
            !runtime.stopping
                && runtime
                    .listener_task
                    .as_ref()
                    .is_none_or(|task| task.is_finished())
        });
        if !dead {
            return false;
        }
        if let Some(mut runtime) = self.runtime.take()
            && let Some(task) = runtime.cf_refresh_task.take()
        {
            task.abort();
        }
        self.last_error = Some("Telegram-прокси неожиданно остановился".to_string());
        if self.config.enabled && self.load_error.is_none() {
            self.restart_not_before = Some(Instant::now());
        }
        tracing::warn!("telegram proxy listener stopped unexpectedly");
        true
    }

    fn note_restart_failure(&mut self) {
        self.restart_failures = self.restart_failures.saturating_add(1);
        let delay = match self.restart_failures {
            1 => Duration::from_secs(2),
            2 => Duration::from_secs(5),
            3 => Duration::from_secs(10),
            4 => Duration::from_secs(30),
            _ => Duration::from_secs(60),
        };
        self.restart_not_before = Some(Instant::now() + delay);
    }

    fn clear_restart_backoff(&mut self) {
        self.restart_failures = 0;
        self.restart_not_before = None;
    }

    /// Поддерживает включённый прокси живым: замечает смерть listener и
    /// повторяет bind с backoff, в том числе после временного конфликта
    /// порта при autostart. `true` — состояние для UI изменилось.
    pub(crate) async fn maintain_health(&mut self) -> bool {
        let mut changed = self.check_health();
        if !self.config.enabled
            || self.load_error.is_some()
            || self.runtime.is_some()
            || self.maintenance_suspended
        {
            return changed;
        }
        if self
            .restart_not_before
            .is_some_and(|at| at > Instant::now())
        {
            return changed;
        }
        match self.start_runtime().await {
            Ok(()) => {
                self.last_error = None;
                self.clear_restart_backoff();
                tracing::info!(
                    port = self.config.port,
                    "telegram proxy restarted by health check"
                );
                true
            }
            Err(e) => {
                let message = e.to_string();
                changed |= self.last_error.as_deref() != Some(message.as_str());
                tracing::warn!(error = %e, "telegram proxy health restart failed");
                self.last_error = Some(message);
                self.note_restart_failure();
                changed
            }
        }
    }

    /// Сразу поднимает прокси, если он включён в настройках.
    ///
    /// Используется после отменённой деинсталляции: подготовка могла уже
    /// остановить listener, но операция не состоялась, поэтому включённый
    /// прокси обязан снова работать, а не ждать health-check.
    pub(crate) async fn restart_if_enabled(&mut self) -> bool {
        self.ensure_loaded().await;
        self.check_health();
        if !self.config.enabled || self.load_error.is_some() {
            return false;
        }
        self.maintenance_suspended = false;
        if self.runtime.is_some() {
            return true;
        }
        match self.start_runtime().await {
            Ok(()) => {
                self.last_error = None;
                self.clear_restart_backoff();
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "telegram proxy restart_if_enabled failed");
                self.last_error = Some(e.to_string());
                self.note_restart_failure();
                false
            }
        }
    }

    /// Возвращает runtime к текущему сохранённому конфигу после неудачной
    /// транзакции: включённый прокси снова слушает свой порт, выключенный не
    /// остаётся работать под чужими настройками.
    async fn restore_runtime_to_config(&mut self) {
        let secret = self.config.secret.as_deref().and_then(decode_secret);
        let matches = self.config.enabled
            && secret.is_some_and(|secret| {
                self.runtime.as_ref().is_some_and(|runtime| {
                    !runtime.stopping
                        && runtime.port == self.config.port
                        && runtime.secret == secret
                })
            });
        if matches {
            return;
        }
        if (self.runtime.is_some() || self.active_connections.load(Ordering::Relaxed) > 0)
            && let Err(e) = self.stop_runtime().await
        {
            // Старые сессии ещё не закрылись: новый listener поверх них не
            // поднимаем. Health-check повторит старт сохранённого конфига
            // после backoff, когда abort уже завершится.
            tracing::warn!(error = %e, "telegram proxy restore could not close old sessions");
            self.maintenance_suspended = false;
            self.last_error = Some(e.to_string());
            self.note_restart_failure();
            return;
        }
        if self.config.enabled
            && let Err(e) = self.start_runtime().await
        {
            tracing::warn!(error = %e, "telegram proxy restore to saved config failed");
            self.last_error = Some(e.to_string());
            self.note_restart_failure();
        }
    }

    pub(crate) async fn set(&mut self, enabled: bool, port: u16) -> Result<TelegramProxyState> {
        self.ensure_loaded().await;
        self.check_health();
        if port == 0 {
            return Err(DaemonError::TelegramProxy(
                "порт Telegram-прокси не может быть 0".to_string(),
            ));
        }

        let mut secret = self.config.secret.clone();
        if enabled && secret.is_none() {
            secret = Some(generate_secret());
        }
        let desired = TelegramProxyConfig {
            enabled,
            port,
            secret: secret.clone(),
        };

        if !enabled {
            if let Err(e) = self.stop_runtime().await {
                // Отключение не состоялось: включённый в настройках прокси
                // обязан снова работать, а не остаться мёртвым до рестарта.
                self.restart_if_enabled().await;
                self.last_error = Some(e.to_string());
                return Err(e);
            }
            if let Err(e) = save_config_async(desired.clone()).await {
                self.restart_if_enabled().await;
                self.last_error = Some(e.to_string());
                return Err(e);
            }
            self.config = desired;
            self.load_error = None;
            self.migration_notice = None;
            self.last_error = None;
            self.clear_restart_backoff();
            return Ok(self.state_snapshot());
        }

        let secret_bytes = secret
            .as_deref()
            .and_then(decode_secret)
            .ok_or_else(|| DaemonError::TelegramProxy("секрет Telegram-прокси повреждён".into()))?;

        let already_running = self.runtime.as_ref().is_some_and(|runtime| {
            !runtime.stopping && runtime.port == port && runtime.secret == secret_bytes
        });
        if already_running {
            if let Err(e) = save_config_async(desired.clone()).await {
                self.restore_runtime_to_config().await;
                self.last_error = Some(e.to_string());
                return Err(e);
            }
            self.config = desired;
            self.load_error = None;
            self.migration_notice = None;
            self.last_error = None;
            self.clear_restart_backoff();
            return Ok(self.state_snapshot());
        }

        if self.runtime.is_none() && self.active_connections.load(Ordering::Relaxed) > 0 {
            // Listener уже умер, но его сессии ещё живы в JoinSet. Смена
            // порта не должна оставлять их работать на старом runtime.
            if let Err(e) = self.stop_runtime().await {
                self.restore_runtime_to_config().await;
                self.last_error = Some(e.to_string());
                return Err(e);
            }
        }

        // Новый порт сначала занимаем, потом сохраняем: при конфликте порта
        // прежний работающий прокси и прежний конфиг остаются нетронутыми.
        let needs_bind_before_save = self
            .runtime
            .as_ref()
            .is_none_or(|runtime| runtime.port != port);
        let mut pending_listener = None;
        if needs_bind_before_save {
            match bind_listener(port).await {
                Ok(listener) => pending_listener = Some(listener),
                Err(e) => {
                    // Желаемый порт занят: прежняя сохранённая конфигурация
                    // остаётся рабочей, а не просто записанной на диске.
                    self.restore_runtime_to_config().await;
                    self.last_error = Some(e.to_string());
                    return Err(e);
                }
            }
        }

        if let Err(e) = save_config_async(desired.clone()).await {
            // Pending listener закрывается явно, старый runtime и старый
            // конфиг остаются рабочей парой.
            drop(pending_listener);
            self.restore_runtime_to_config().await;
            self.last_error = Some(e.to_string());
            return Err(e);
        }
        self.config = desired;
        self.load_error = None;

        if self.runtime.is_some()
            && let Err(e) = self.stop_runtime().await
        {
            // stop_runtime уже очистил runtime даже при ошибке активных
            // соединений. Pending listener при этом не теряем: новый порт
            // поднимается сразу, старые соединения дожимает shutdown.
            tracing::warn!(error = %e, "telegram proxy old runtime stop reported active connections; replacing listener anyway");
        }

        let listener = match pending_listener {
            Some(listener) => listener,
            None => match bind_listener(port).await {
                Ok(listener) => listener,
                Err(e) => {
                    // stop_runtime подавил health-maintenance; новый конфиг
                    // уже сохранён, поэтому повторный bind обязан идти через
                    // maintain_health с backoff.
                    self.maintenance_suspended = false;
                    self.last_error = Some(e.to_string());
                    self.note_restart_failure();
                    return Err(e);
                }
            },
        };
        self.spawn_runtime(listener, port, secret_bytes);
        self.migration_notice = None;
        self.last_error = None;
        self.clear_restart_backoff();
        Ok(self.state_snapshot())
    }

    pub(crate) async fn regenerate_secret(&mut self) -> Result<TelegramProxyState> {
        self.ensure_loaded().await;
        self.check_health();
        let old_config = self.config.clone();
        let mut desired = old_config.clone();
        desired.secret = Some(generate_secret());

        if !desired.enabled {
            // Выключенный в настройках прокси не должен продолжать работать
            // со старым секретом только потому, что runtime когда-то подняли.
            // stop_runtime дожидается клиентских задач даже без listener:
            // новый секрет не сохраняем, пока старые сессии не закрыты.
            if let Err(e) = self.stop_runtime().await {
                self.last_error = Some(e.to_string());
                return Err(e);
            }
            if let Err(e) = save_config_async(desired.clone()).await {
                self.last_error = Some(e.to_string());
                return Err(e);
            }
            self.config = desired;
            self.load_error = None;
            self.migration_notice = None;
            self.last_error = None;
            return Ok(self.state_snapshot());
        }

        // Даже если listener уже умер, его сессии могут жить в JoinSet.
        // Секрет меняем только после фактического закрытия всех задач со
        // старым секретом; при ошибке возвращаем прежний включённый прокси.
        if let Err(e) = self.stop_runtime().await {
            self.restart_if_enabled().await;
            self.last_error = Some(e.to_string());
            return Err(e);
        }
        if let Err(e) = save_config_async(desired.clone()).await {
            self.config = old_config;
            self.restart_if_enabled().await;
            self.last_error = Some(e.to_string());
            return Err(e);
        }
        self.config = desired;
        self.load_error = None;
        if let Err(e) = self.start_runtime().await {
            // Новый секрет уже сохранён и не откатывается к возможно
            // скомпрометированному старому; maintain_health поднимет
            // listener с backoff, ошибка видна в состоянии.
            self.last_error = Some(e.to_string());
            self.note_restart_failure();
            return Err(e);
        }
        self.migration_notice = None;
        self.last_error = None;
        self.clear_restart_backoff();
        Ok(self.state_snapshot())
    }

    /// Останавливает только runtime; настройки и секрет сохраняются.
    /// Используется при shutdown службы и подготовке деинсталляции.
    pub(crate) async fn stop_runtime(&mut self) -> Result<()> {
        // Намеренная остановка не должна воскресать от health-check: после
        // успешной подготовки деинсталляции порт обязан остаться свободным.
        // restart_if_enabled/start_runtime снимают подавление явно.
        self.maintenance_suspended = true;
        let active = self.active_connections.clone();
        // Runtime забирается сразу: даже если активные соединения не успели
        // закрыться за grace, zombie с stopping=true не остаётся и
        // повторный старт не блокируется старым состоянием.
        if let Some(mut runtime) = self.runtime.take() {
            runtime.stopping = true;
            let _ = runtime.shutdown.send(true);
            if let Some(task) = runtime.cf_refresh_task.take() {
                task.abort();
            }
            if let Some(mut task) = runtime.listener_task.take()
                && tokio::time::timeout(Duration::from_secs(2), &mut task)
                    .await
                    .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
        // Клиентские задачи не detached и не зависят от того, жив ли ещё
        // listener. Отменяем их и дожидаемся завершения каждой: только
        // после join гарантированно дропнуты handle_client, bridge и обе
        // половины клиентского/удалённого сокетов. ActiveGuard находится
        // внутри задачи, поэтому счётчик не может считаться доказательством
        // закрытия раньше этого места.
        let mut client_tasks = self.client_tasks.lock().await;
        client_tasks.abort_all();
        let join_deadline = Instant::now() + Duration::from_secs(2);
        while !client_tasks.is_empty() {
            let Some(remaining) = join_deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if tokio::time::timeout(remaining, client_tasks.join_next())
                .await
                .is_err()
            {
                break;
            }
        }
        let tasks_remain = !client_tasks.is_empty();
        drop(client_tasks);
        let deadline = Instant::now() + Duration::from_secs(2);
        while active.load(Ordering::Relaxed) > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if tasks_remain || active.load(Ordering::Relaxed) > 0 {
            return Err(DaemonError::TelegramProxy(
                "активные соединения Telegram-прокси ещё закрываются".to_string(),
            ));
        }
        Ok(())
    }

    async fn start_runtime(&mut self) -> Result<()> {
        self.maintenance_suspended = false;
        if self.config.secret.is_none() {
            let mut config = self.config.clone();
            config.secret = Some(generate_secret());
            save_config_async(config.clone()).await?;
            self.config = config;
        }
        let secret = self
            .config
            .secret
            .as_deref()
            .and_then(decode_secret)
            .ok_or_else(|| DaemonError::TelegramProxy("секрет Telegram-прокси повреждён".into()))?;
        let listener = bind_listener(self.config.port).await?;
        self.spawn_runtime(listener, self.config.port, secret);
        Ok(())
    }

    fn spawn_runtime(&mut self, listener: TcpListener, port: u16, secret: [u8; 16]) {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let active = self.active_connections.clone();
        let slots = self.client_slots.clone();
        let unauthenticated_slots = self.unauthenticated_slots.clone();
        let client_tasks = Arc::clone(&self.client_tasks);
        let listener_shutdown = shutdown_rx.clone();
        let listener_task = tokio::spawn(async move {
            run_listener(
                listener,
                secret,
                active,
                slots,
                unauthenticated_slots,
                client_tasks,
                listener_shutdown,
            )
            .await;
        });
        let cf_shutdown = shutdown_rx.clone();
        let cf_refresh_task = tokio::spawn(async move {
            run_cf_refresh(cf_shutdown).await;
        });
        self.runtime = Some(Runtime {
            port,
            secret,
            shutdown: shutdown_tx,
            listener_task: Some(listener_task),
            cf_refresh_task: Some(cf_refresh_task),
            stopping: false,
        });
        self.maintenance_suspended = false;
        self.clear_restart_backoff();
        tracing::info!(port, "telegram proxy listening on 127.0.0.1");
    }
}

async fn bind_listener(port: u16) -> Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .map_err(|e| DaemonError::TelegramProxy(format!("не удалось занять 127.0.0.1:{port}: {e}")))
}

struct ActiveGuard(Arc<AtomicUsize>);

impl ActiveGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn run_listener(
    listener: TcpListener,
    secret: [u8; 16],
    active: Arc<AtomicUsize>,
    slots: Arc<Semaphore>,
    unauthenticated_slots: Arc<Semaphore>,
    client_tasks: Arc<tokio::sync::Mutex<JoinSet<()>>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut consecutive_errors = 0u32;
    loop {
        if *shutdown.borrow() {
            break;
        }
        // Завершённые клиентские задачи не накапливаем в JoinSet до
        // остановки: reap на каждой итерации accept-цикла.
        if let Ok(mut tasks) = client_tasks.try_lock() {
            while tasks.try_join_next().is_some() {}
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        consecutive_errors = 0;
                        if *shutdown.borrow() {
                            break;
                        }
                        let permit = match slots.clone().try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => {
                                tracing::warn!(%peer, "telegram proxy client limit reached");
                                continue;
                            }
                        };
                        // Отдельный маленький лимит до аутентификации: flood
                        // пустыми соединениями не занимает все клиентские слоты.
                        let unauthenticated_permit =
                            match unauthenticated_slots.clone().try_acquire_owned() {
                                Ok(permit) => permit,
                                Err(_) => {
                                    tracing::warn!(%peer, "telegram proxy handshake limit reached");
                                    continue;
                                }
                            };
                        let guard = ActiveGuard::new(active.clone());
                        let mut client_shutdown = shutdown.clone();
                        // Structured concurrency: задача принадлежит JoinSet
                        // владельца прокси. stop_runtime отменяет её и
                        // дожидается join, а не дропает JoinHandle.
                        client_tasks.lock().await.spawn(async move {
                            let _permit = permit;
                            let _guard = guard;
                            // Receiver мог быть создан уже после send(true):
                            // changed() тогда ждал бы следующего изменения,
                            // поэтому текущее значение проверяем явно.
                            if *client_shutdown.borrow() {
                                return;
                            }
                            tokio::select! {
                                biased;
                                _ = client_shutdown.changed() => {}
                                result = handle_client(stream, peer, secret, unauthenticated_permit) => {
                                    if let Err(e) = result {
                                        tracing::debug!(%peer, error = %e, "telegram proxy client ended with error");
                                    }
                                }
                            }
                        });
                    }
                    Err(e) => {
                        consecutive_errors += 1;
                        tracing::warn!(error = %e, consecutive_errors, "telegram proxy accept failed");
                        if consecutive_errors >= 20 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtoKind {
    Abridged,
    Intermediate,
}

struct Handshake {
    dc: i32,
    is_media: bool,
    proto_tag: [u8; 4],
    proto_kind: ProtoKind,
    client_prekey_iv: [u8; 48],
}

fn cipher(key: &[u8; 32], iv: &[u8; 16]) -> AesCtr {
    AesCtr::new(key.into(), iv.into())
}

fn sha256_key(prekey: &[u8], secret: &[u8; 16]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prekey);
    hasher.update(secret);
    hasher.finalize().into()
}

fn try_handshake(handshake: &[u8; HANDSHAKE_LEN], secret: &[u8; 16]) -> Option<Handshake> {
    let mut client_prekey_iv = [0u8; 48];
    client_prekey_iv.copy_from_slice(&handshake[8..56]);
    let dec_key = sha256_key(&client_prekey_iv[..32], secret);
    let mut dec_iv = [0u8; 16];
    dec_iv.copy_from_slice(&client_prekey_iv[32..]);
    let mut decrypted = *handshake;
    cipher(&dec_key, &dec_iv).apply_keystream(&mut decrypted);

    let mut proto_tag = [0u8; 4];
    proto_tag.copy_from_slice(&decrypted[56..60]);
    let proto_kind = match proto_tag {
        PROTO_TAG_ABRIDGED => ProtoKind::Abridged,
        PROTO_TAG_INTERMEDIATE | PROTO_TAG_SECURE => ProtoKind::Intermediate,
        _ => return None,
    };
    let dc_idx = i16::from_le_bytes([decrypted[60], decrypted[61]]);
    let dc = (dc_idx as i32).abs();
    if dc == 0 {
        return None;
    }
    Some(Handshake {
        dc,
        is_media: dc_idx < 0,
        proto_tag,
        proto_kind,
        client_prekey_iv,
    })
}

fn generate_relay_init(proto_tag: [u8; 4], dc_idx: i16) -> [u8; HANDSHAKE_LEN] {
    loop {
        let rnd = random_bytes::<HANDSHAKE_LEN>();
        if rnd[0] == 0xef {
            continue;
        }
        if matches!(
            &rnd[..4],
            b"HEAD"
                | b"POST"
                | b"GET "
                | b"OPTI"
                | b"\xee\xee\xee\xee"
                | b"\xdd\xdd\xdd\xdd"
                | b"\x16\x03\x01\x02"
        ) {
            continue;
        }
        if rnd[4..8] == [0, 0, 0, 0] {
            continue;
        }
        let mut enc_key = [0u8; 32];
        enc_key.copy_from_slice(&rnd[8..40]);
        let mut enc_iv = [0u8; 16];
        enc_iv.copy_from_slice(&rnd[40..56]);
        let mut encrypted = rnd;
        cipher(&enc_key, &enc_iv).apply_keystream(&mut encrypted);
        let random_tail = random_bytes::<2>();
        let dc_bytes = dc_idx.to_le_bytes();
        let tail_plain = [
            proto_tag[0],
            proto_tag[1],
            proto_tag[2],
            proto_tag[3],
            dc_bytes[0],
            dc_bytes[1],
            random_tail[0],
            random_tail[1],
        ];
        let mut result = rnd;
        for index in 0..8 {
            let keystream = encrypted[56 + index] ^ rnd[56 + index];
            result[56 + index] = tail_plain[index] ^ keystream;
        }
        return result;
    }
}

struct CryptoCtx {
    clt_dec: AesCtr,
    clt_enc: AesCtr,
    tg_enc: AesCtr,
    tg_dec: AesCtr,
}

fn build_crypto_ctx(
    client_prekey_iv: &[u8; 48],
    secret: &[u8; 16],
    relay_init: &[u8; HANDSHAKE_LEN],
) -> CryptoCtx {
    let clt_dec_key = sha256_key(&client_prekey_iv[..32], secret);
    let mut clt_dec_iv = [0u8; 16];
    clt_dec_iv.copy_from_slice(&client_prekey_iv[32..]);
    let mut clt_dec = cipher(&clt_dec_key, &clt_dec_iv);
    clt_dec.apply_keystream(&mut [0u8; HANDSHAKE_LEN]);

    let mut reversed_client = *client_prekey_iv;
    reversed_client.reverse();
    let clt_enc_key = sha256_key(&reversed_client[..32], secret);
    let mut clt_enc_iv = [0u8; 16];
    clt_enc_iv.copy_from_slice(&reversed_client[32..]);
    let clt_enc = cipher(&clt_enc_key, &clt_enc_iv);

    let mut relay_prekey_iv = [0u8; 48];
    relay_prekey_iv.copy_from_slice(&relay_init[8..56]);
    let mut tg_enc_key = [0u8; 32];
    tg_enc_key.copy_from_slice(&relay_prekey_iv[..32]);
    let mut tg_enc_iv = [0u8; 16];
    tg_enc_iv.copy_from_slice(&relay_prekey_iv[32..]);
    let mut tg_enc = cipher(&tg_enc_key, &tg_enc_iv);
    tg_enc.apply_keystream(&mut [0u8; HANDSHAKE_LEN]);

    let mut reversed_relay = relay_prekey_iv;
    reversed_relay.reverse();
    let mut tg_dec_key = [0u8; 32];
    tg_dec_key.copy_from_slice(&reversed_relay[..32]);
    let mut tg_dec_iv = [0u8; 16];
    tg_dec_iv.copy_from_slice(&reversed_relay[32..]);
    let tg_dec = cipher(&tg_dec_key, &tg_dec_iv);

    CryptoCtx {
        clt_dec,
        clt_enc,
        tg_enc,
        tg_dec,
    }
}

/// Режет поток на MTProto-пакеты: каждый пакет уходит отдельным WS-кадром.
struct MsgSplitter {
    proto: ProtoKind,
    cipher_buf: Vec<u8>,
    /// Только заголовок текущего пакета (не больше 4 байт), а не полная
    /// plain-копия буферизованного cipher-пакета.
    plain_header: Vec<u8>,
    expected_packet_len: Option<usize>,
    disabled: bool,
}

impl MsgSplitter {
    fn new(proto: ProtoKind) -> Self {
        Self {
            proto,
            cipher_buf: Vec::new(),
            plain_header: Vec::new(),
            expected_packet_len: None,
            disabled: false,
        }
    }

    fn split(&mut self, cipher_chunk: Vec<u8>, plain_chunk: Vec<u8>) -> Result<Vec<Vec<u8>>> {
        if cipher_chunk.is_empty() {
            return Ok(Vec::new());
        }
        if cipher_chunk.len() != plain_chunk.len() {
            return Err(DaemonError::TelegramProxy(
                "внутренняя ошибка splitter: cipher/plain длины разошлись".to_string(),
            ));
        }
        if self.disabled {
            return Ok(vec![cipher_chunk]);
        }
        let mut parts = Vec::new();
        let mut offset = 0usize;
        while offset < cipher_chunk.len() {
            if self.expected_packet_len.is_none() {
                // Заголовок собираем по байту: plain-копия нужна только для
                // длины пакета, тело хранится один раз в cipher_buf.
                self.plain_header.push(plain_chunk[offset]);
                self.cipher_buf.push(cipher_chunk[offset]);
                offset += 1;
                let Some(packet_len) = self.header_packet_len() else {
                    continue;
                };
                self.plain_header.clear();
                if packet_len == 0 || packet_len > MAX_SPLITTER_BUFFER_LEN {
                    // Слишком большой пакет не накапливаем: дальше поток идёт
                    // pass-through чанками чтения, а не одним гигантским кадром.
                    self.disabled = true;
                    let mut passthrough = std::mem::take(&mut self.cipher_buf);
                    passthrough.extend_from_slice(&cipher_chunk[offset..]);
                    parts.push(passthrough);
                    return Ok(parts);
                }
                self.expected_packet_len = Some(packet_len);
                if self.cipher_buf.len() == packet_len {
                    parts.push(std::mem::take(&mut self.cipher_buf));
                    self.expected_packet_len = None;
                }
                continue;
            }
            let Some(expected) = self.expected_packet_len else {
                continue;
            };
            let remaining = expected.saturating_sub(self.cipher_buf.len());
            if remaining == 0 {
                parts.push(std::mem::take(&mut self.cipher_buf));
                self.expected_packet_len = None;
                continue;
            }
            let take = remaining.min(cipher_chunk.len() - offset);
            self.cipher_buf
                .extend_from_slice(&cipher_chunk[offset..offset + take]);
            offset += take;
            if self.cipher_buf.len() == expected {
                parts.push(std::mem::take(&mut self.cipher_buf));
                self.expected_packet_len = None;
            }
        }
        Ok(parts)
    }

    fn flush(&mut self) -> Vec<Vec<u8>> {
        if self.cipher_buf.is_empty() {
            return Vec::new();
        }
        self.plain_header.clear();
        self.expected_packet_len = None;
        vec![std::mem::take(&mut self.cipher_buf)]
    }

    fn header_packet_len(&self) -> Option<usize> {
        let avail = self.plain_header.len();
        let offset = 0usize;
        match self.proto {
            ProtoKind::Abridged => {
                let first = self.plain_header[offset];
                let (header_len, payload_len) = if first == 0x7f || first == 0xff {
                    if avail < 4 {
                        return None;
                    }
                    let words = u32::from_le_bytes([
                        self.plain_header[offset + 1],
                        self.plain_header[offset + 2],
                        self.plain_header[offset + 3],
                        0,
                    ]);
                    (4usize, words as usize * 4)
                } else {
                    (1usize, (first & 0x7f) as usize * 4)
                };
                if payload_len == 0 || payload_len > MAX_WS_MESSAGE_LEN {
                    return Some(0);
                }
                Some(header_len + payload_len)
            }
            ProtoKind::Intermediate => {
                if avail < 4 {
                    return None;
                }
                let payload_len = (u32::from_le_bytes([
                    self.plain_header[offset],
                    self.plain_header[offset + 1],
                    self.plain_header[offset + 2],
                    self.plain_header[offset + 3],
                ]) & 0x7fff_ffff) as usize;
                if payload_len == 0 || payload_len > MAX_WS_MESSAGE_LEN {
                    return Some(0);
                }
                Some(4 + payload_len)
            }
        }
    }
}

fn dc_redirect_ip(dc: i32) -> Option<Ipv4Addr> {
    match dc {
        2 | 4 => Some(Ipv4Addr::new(149, 154, 167, 220)),
        _ => None,
    }
}

fn dc_default_ip(dc: i32, is_test_dc: bool) -> Option<Ipv4Addr> {
    if is_test_dc {
        return match dc {
            1 => Some(Ipv4Addr::new(149, 154, 175, 10)),
            2 => Some(Ipv4Addr::new(149, 154, 167, 40)),
            3 => Some(Ipv4Addr::new(149, 154, 175, 117)),
            _ => None,
        };
    }
    match dc {
        1 => Some(Ipv4Addr::new(149, 154, 175, 50)),
        2 => Some(Ipv4Addr::new(149, 154, 167, 51)),
        3 => Some(Ipv4Addr::new(149, 154, 175, 100)),
        4 => Some(Ipv4Addr::new(149, 154, 167, 91)),
        5 => Some(Ipv4Addr::new(149, 154, 171, 5)),
        203 => Some(Ipv4Addr::new(91, 105, 192, 100)),
        _ => None,
    }
}

fn ws_domains(dc: i32, is_media: bool) -> Vec<String> {
    let dc = if dc == 203 { 2 } else { dc };
    if is_media {
        vec![
            format!("kws{dc}-1.web.telegram.org"),
            format!("kws{dc}.web.telegram.org"),
        ]
    } else {
        vec![format!("kws{dc}.web.telegram.org")]
    }
}

async fn handle_client(
    mut stream: TcpStream,
    peer: std::net::SocketAddr,
    secret: [u8; 16],
    unauthenticated_permit: OwnedSemaphorePermit,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let mut handshake = [0u8; HANDSHAKE_LEN];
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut handshake)).await {
        Ok(Ok(_)) => {}
        _ => return Ok(()),
    }

    let Some(parsed) = try_handshake(&handshake, &secret) else {
        tracing::warn!(%peer, "telegram proxy bad handshake (wrong secret or proto)");
        drain_bad_handshake(&mut stream).await;
        return Ok(());
    };

    let mut dc = parsed.dc;
    let is_test_dc = dc >= 10_000;
    if is_test_dc {
        dc -= 10_000;
    }
    if dc == 0 || dc > 1000 {
        return Err(DaemonError::TelegramProxy(format!("неизвестный DC{dc}")));
    }
    // Handshake аутентифицирован: дальше действует только общий лимит
    // клиентов, а не маленький handshake-лимит.
    drop(unauthenticated_permit);
    let dc_idx = if parsed.is_media {
        -(dc as i16)
    } else {
        dc as i16
    };
    let relay_init = generate_relay_init(parsed.proto_tag, dc_idx);
    let ctx = build_crypto_ctx(&parsed.client_prekey_iv, &secret, &relay_init);
    let path = if is_test_dc { "/apiws_test" } else { "/apiws" };
    let media_tag = if parsed.is_media { " media" } else { "" };

    if let Some(ip) = dc_redirect_ip(dc) {
        if route_in_cooldown(dc, parsed.is_media, RouteKind::DirectWs) {
            tracing::info!(%peer, dc, media = parsed.is_media, route = "direct-ws", "telegram proxy route in cooldown, trying fallback");
        } else {
            let mut direct_init_failed = false;
            for domain in ws_domains(dc, parsed.is_media) {
                match connect_ws(
                    WsTarget::Ip(ip),
                    &domain,
                    path,
                    true,
                    Duration::from_secs(10),
                )
                .await
                {
                    Ok(ws) => {
                        if ws
                            .writer
                            .send_binary_parts(&[relay_init.to_vec()])
                            .await
                            .is_ok()
                        {
                            tracing::info!(%peer, dc, media = parsed.is_media, route = "direct-ws", "telegram proxy connected");
                            let outcome = bridge_ws(stream, ws, ctx, parsed.proto_kind).await?;
                            note_route_outcome(dc, parsed.is_media, RouteKind::DirectWs, &outcome);
                            return Ok(());
                        }
                        direct_init_failed = true;
                        tracing::debug!(dc, domain, "telegram direct WS init send failed");
                    }
                    Err(e) => {
                        tracing::debug!(dc, domain, error = %e, "telegram direct WS failed");
                    }
                }
            }
            if direct_init_failed {
                mark_route_cooldown(dc, parsed.is_media, RouteKind::DirectWs);
            }
        }
    }

    if !is_test_dc {
        if route_in_cooldown(dc, parsed.is_media, RouteKind::CfWs) {
            tracing::info!(%peer, dc, media = parsed.is_media, route = "cf-ws", "telegram proxy route in cooldown, trying TCP fallback");
        } else if let Some(ws) = connect_cf(dc).await {
            if ws
                .writer
                .send_binary_parts(&[relay_init.to_vec()])
                .await
                .is_ok()
            {
                tracing::info!(%peer, dc, media = parsed.is_media, route = "cf-ws", "telegram proxy connected");
                let outcome = bridge_ws(stream, ws, ctx, parsed.proto_kind).await?;
                note_route_outcome(dc, parsed.is_media, RouteKind::CfWs, &outcome);
                return Ok(());
            }
            mark_route_cooldown(dc, parsed.is_media, RouteKind::CfWs);
            tracing::debug!(dc, "telegram CF WS init send failed");
        }
    }

    if let Some(ip) = dc_default_ip(dc, is_test_dc) {
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((ip, 443))).await {
            Ok(Ok(mut remote)) => {
                let _ = remote.set_nodelay(true);
                if remote.write_all(&relay_init).await.is_ok() && remote.flush().await.is_ok() {
                    tracing::info!(%peer, dc, media = parsed.is_media, route = "tcp", "telegram proxy connected");
                    bridge_tcp(stream, remote, ctx).await?;
                    return Ok(());
                }
            }
            Ok(Err(e)) => {
                tracing::debug!(dc, %ip, error = %e, "telegram TCP fallback failed");
            }
            Err(_) => {
                tracing::debug!(dc, %ip, "telegram TCP fallback timed out");
            }
        }
    }

    Err(DaemonError::TelegramProxy(format!(
        "не удалось подключиться к Telegram DC{dc}{media_tag}"
    )))
}

async fn drain_bad_handshake(stream: &mut TcpStream) {
    // Короткий drain только чтобы клиент успел увидеть закрытие, а не
    // держать handshake-слот на медленном мусоре.
    let _ = tokio::time::timeout(BAD_HANDSHAKE_DRAIN_TIMEOUT, async {
        let mut remaining = BAD_HANDSHAKE_DRAIN_MAX_BYTES;
        let mut buf = [0u8; 4096];
        while remaining > 0 {
            let limit = remaining.min(buf.len());
            match stream.read(&mut buf[..limit]).await {
                Ok(0) => break,
                Ok(n) => remaining -= n,
                Err(_) => break,
            }
        }
    })
    .await;
}

/// Маршрут, который можно временно пропустить после раннего закрытия.
///
/// Crypto-контекст клиента после relay_init и первого ввода нельзя честно
/// переиспользовать для другого маршрута: клиентский поток уже частично
/// расшифрован и отправлен. Поэтому fallback делается при повторном
/// подключении клиента через короткий cooldown именно этого DC/media/route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RouteKind {
    DirectWs,
    CfWs,
}

impl RouteKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::DirectWs => "direct-ws",
            Self::CfWs => "cf-ws",
        }
    }
}

type RouteCooldownMap = HashMap<(i32, bool, RouteKind), Instant>;

fn route_cooldowns() -> MutexGuard<'static, RouteCooldownMap> {
    static STATE: OnceLock<Mutex<RouteCooldownMap>> = OnceLock::new();
    let mutex = STATE.get_or_init(|| Mutex::new(HashMap::new()));
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn route_in_cooldown(dc: i32, is_media: bool, route: RouteKind) -> bool {
    let mut cooldowns = route_cooldowns();
    match cooldowns.get(&(dc, is_media, route)) {
        Some(until) if *until > Instant::now() => true,
        Some(_) => {
            cooldowns.remove(&(dc, is_media, route));
            false
        }
        None => false,
    }
}

fn mark_route_cooldown(dc: i32, is_media: bool, route: RouteKind) {
    route_cooldowns().insert(
        (dc, is_media, route),
        Instant::now() + ROUTE_FAILURE_COOLDOWN,
    );
    tracing::warn!(
        dc,
        media = is_media,
        route = route.as_str(),
        cooldown_secs = ROUTE_FAILURE_COOLDOWN.as_secs(),
        "telegram proxy route failed early; next connection will try fallback"
    );
}

fn note_route_outcome(dc: i32, is_media: bool, route: RouteKind, outcome: &BridgeOutcome) {
    if outcome.is_early_route_failure() {
        mark_route_cooldown(dc, is_media, route);
    } else if outcome.downstream_bytes > 0 {
        route_cooldowns().remove(&(dc, is_media, route));
    }
}

#[derive(Debug, Clone, Copy)]
struct BridgeOutcome {
    client_bytes: usize,
    downstream_bytes: usize,
    since_first_client_input: Option<Duration>,
    client_closed_first: bool,
    remote_closed_first: bool,
}

impl BridgeOutcome {
    /// Маршрут принял upgrade и relay_init, клиент уже отправил данные, а
    /// удалённая сторона быстро закрылась, так и не прислав downstream.
    /// Долгое соединение и чистое отключение клиента сюда не попадают.
    fn is_early_route_failure(&self) -> bool {
        self.remote_closed_first
            && !self.client_closed_first
            && self.client_bytes > 0
            && self.downstream_bytes == 0
            && self
                .since_first_client_input
                .is_some_and(|elapsed| elapsed <= ROUTE_FAILURE_WINDOW)
    }
}

struct BridgeStats {
    last_activity: Mutex<Instant>,
    first_client_input: Mutex<Option<Instant>>,
    client_bytes: AtomicUsize,
    downstream_bytes: AtomicUsize,
    client_closed: AtomicBool,
    remote_closed: AtomicBool,
}

impl BridgeStats {
    fn new() -> Self {
        Self {
            last_activity: Mutex::new(Instant::now()),
            first_client_input: Mutex::new(None),
            client_bytes: AtomicUsize::new(0),
            downstream_bytes: AtomicUsize::new(0),
            client_closed: AtomicBool::new(false),
            remote_closed: AtomicBool::new(false),
        }
    }

    fn touch(&self) {
        let mut last = match self.last_activity.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *last = Instant::now();
    }

    fn note_client(&self, bytes: usize) {
        self.client_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.touch();
        let mut first = match self.first_client_input.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if first.is_none() {
            *first = Some(Instant::now());
        }
    }

    fn note_downstream(&self, bytes: usize) {
        self.downstream_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.touch();
    }

    fn idle_expired(&self) -> bool {
        let last = match self.last_activity.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        last.elapsed() >= CLIENT_IDLE_TIMEOUT
    }

    fn outcome(&self) -> BridgeOutcome {
        let first = match self.first_client_input.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let client_closed = self.client_closed.load(Ordering::Relaxed);
        let remote_closed = self.remote_closed.load(Ordering::Relaxed);
        BridgeOutcome {
            client_bytes: self.client_bytes.load(Ordering::Relaxed),
            downstream_bytes: self.downstream_bytes.load(Ordering::Relaxed),
            since_first_client_input: first.map(|at| at.elapsed()),
            client_closed_first: client_closed && !remote_closed,
            remote_closed_first: remote_closed && !client_closed,
        }
    }
}

async fn bridge_ws(
    client: TcpStream,
    ws: WsConn,
    ctx: CryptoCtx,
    proto: ProtoKind,
) -> Result<BridgeOutcome> {
    let (mut client_read, mut client_write) = client.into_split();
    let WsConn { mut reader, writer } = ws;
    let up_writer = writer.clone();
    let CryptoCtx {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = ctx;
    let mut splitter = MsgSplitter::new(proto);
    let stats = Arc::new(BridgeStats::new());
    let up_stats = Arc::clone(&stats);
    let down_stats = Arc::clone(&stats);

    let mut up = Box::pin(async move {
        let mut buf = [0u8; 65_536];
        loop {
            match client_read.read(&mut buf).await {
                Ok(0) => {
                    up_stats.client_closed.store(true, Ordering::Relaxed);
                    let tail = splitter.flush();
                    if !tail.is_empty() {
                        let _ = up_writer.send_binary_parts(&tail).await;
                    }
                    break;
                }
                Ok(n) => {
                    up_stats.note_client(n);
                    let mut plain = buf[..n].to_vec();
                    clt_dec.apply_keystream(&mut plain);
                    let mut cipher_chunk = plain.clone();
                    tg_enc.apply_keystream(&mut cipher_chunk);
                    let parts = match splitter.split(cipher_chunk, plain) {
                        Ok(parts) => parts,
                        Err(_) => {
                            up_stats.client_closed.store(true, Ordering::Relaxed);
                            break;
                        }
                    };
                    if !parts.is_empty() && up_writer.send_binary_parts(&parts).await.is_err() {
                        up_stats.remote_closed.store(true, Ordering::Relaxed);
                        break;
                    }
                }
                Err(_) => {
                    up_stats.client_closed.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    });
    let mut down = Box::pin(async move {
        loop {
            match reader.recv().await {
                Ok(Some(mut data)) => {
                    down_stats.note_downstream(data.len());
                    tg_dec.apply_keystream(&mut data);
                    clt_enc.apply_keystream(&mut data);
                    if client_write.write_all(&data).await.is_err()
                        || client_write.flush().await.is_err()
                    {
                        down_stats.client_closed.store(true, Ordering::Relaxed);
                        break;
                    }
                }
                Ok(None) | Err(_) => {
                    down_stats.remote_closed.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    });
    // Idle-watchdog не отменяет recv() посреди WS-кадра: он только смотрит
    // общую активность обоих направлений и завершает bridge при простое.
    loop {
        tokio::select! {
            _ = &mut up => break,
            _ = &mut down => break,
            _ = tokio::time::sleep(Duration::from_secs(30)) => {
                if stats.idle_expired() {
                    break;
                }
            }
        }
    }
    drop(up);
    drop(down);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer.send_frame(0x8, &[])).await;
    Ok(stats.outcome())
}

async fn bridge_tcp(client: TcpStream, remote: TcpStream, ctx: CryptoCtx) -> Result<BridgeOutcome> {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut remote_read, mut remote_write) = remote.into_split();
    let CryptoCtx {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = ctx;
    let stats = Arc::new(BridgeStats::new());
    let up_stats = Arc::clone(&stats);
    let down_stats = Arc::clone(&stats);
    let mut up = Box::pin(async move {
        let mut buf = [0u8; 65_536];
        loop {
            match client_read.read(&mut buf).await {
                Ok(0) => {
                    up_stats.client_closed.store(true, Ordering::Relaxed);
                    break;
                }
                Ok(n) => {
                    up_stats.note_client(n);
                    let mut data = buf[..n].to_vec();
                    clt_dec.apply_keystream(&mut data);
                    tg_enc.apply_keystream(&mut data);
                    if remote_write.write_all(&data).await.is_err()
                        || remote_write.flush().await.is_err()
                    {
                        up_stats.remote_closed.store(true, Ordering::Relaxed);
                        break;
                    }
                }
                Err(_) => {
                    up_stats.client_closed.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    });
    let mut down = Box::pin(async move {
        let mut buf = [0u8; 65_536];
        loop {
            match remote_read.read(&mut buf).await {
                Ok(0) => {
                    down_stats.remote_closed.store(true, Ordering::Relaxed);
                    break;
                }
                Ok(n) => {
                    down_stats.note_downstream(n);
                    let mut data = buf[..n].to_vec();
                    tg_dec.apply_keystream(&mut data);
                    clt_enc.apply_keystream(&mut data);
                    if client_write.write_all(&data).await.is_err()
                        || client_write.flush().await.is_err()
                    {
                        down_stats.client_closed.store(true, Ordering::Relaxed);
                        break;
                    }
                }
                Err(_) => {
                    down_stats.remote_closed.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    });
    loop {
        tokio::select! {
            _ = &mut up => break,
            _ = &mut down => break,
            _ = tokio::time::sleep(Duration::from_secs(30)) => {
                if stats.idle_expired() {
                    break;
                }
            }
        }
    }
    // Явно закрываем обе половины обоих сокетов до возврата outcome:
    // завершение одной стороны или idle-timeout не оставляет вторую
    // сторону жить в detached-задаче.
    drop(up);
    drop(down);
    Ok(stats.outcome())
}

#[derive(Debug)]
enum ConnectError {
    Timeout,
    Other(String),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => write!(f, "timeout"),
            Self::Other(message) => write!(f, "{message}"),
        }
    }
}

enum WsTarget {
    Ip(Ipv4Addr),
    Host(String),
}

trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite + ?Sized> AsyncReadWrite for T {}

#[derive(Clone)]
struct WsWriter {
    inner: Arc<tokio::sync::Mutex<Pin<Box<dyn AsyncWrite + Send>>>>,
}

impl WsWriter {
    async fn write_raw(&self, data: &[u8]) -> std::io::Result<()> {
        let mut writer = self.inner.lock().await;
        writer.write_all(data).await?;
        writer.flush().await
    }

    async fn send_frame(&self, opcode: u8, payload: &[u8]) -> std::io::Result<()> {
        let frame = build_ws_frame(opcode, payload);
        self.write_raw(&frame).await
    }

    async fn send_binary_parts(&self, parts: &[Vec<u8>]) -> std::io::Result<()> {
        let mut writer = self.inner.lock().await;
        for part in parts {
            let frame = build_ws_frame(0x2, part);
            writer.write_all(&frame).await?;
        }
        writer.flush().await
    }
}

struct WsReader {
    reader: BufReader<Pin<Box<dyn AsyncRead + Send>>>,
    writer: WsWriter,
    frag: Vec<u8>,
    frag_in_progress: bool,
}

impl WsReader {
    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            let (fin, opcode, payload) = self.read_frame().await?;
            match opcode {
                0x8 => {
                    let echo = payload.get(..2).unwrap_or(&[]);
                    let _ = self.writer.send_frame(0x8, echo).await;
                    return Ok(None);
                }
                0x9 => {
                    let _ = self.writer.send_frame(0xA, &payload).await;
                }
                0xA => {}
                0x0..=0x2 => {
                    if opcode == 0x0 && !self.frag_in_progress {
                        return Err(DaemonError::TelegramProxy(
                            "WebSocket continuation без начала сообщения".into(),
                        ));
                    }
                    if opcode != 0x0 && self.frag_in_progress {
                        return Err(DaemonError::TelegramProxy(
                            "WebSocket сообщение внутри фрагмента".into(),
                        ));
                    }
                    if fin && !self.frag_in_progress {
                        return Ok(Some(payload));
                    }
                    self.frag_in_progress = true;
                    self.frag.extend_from_slice(&payload);
                    if self.frag.len() > MAX_WS_MESSAGE_LEN {
                        return Err(DaemonError::TelegramProxy(
                            "WebSocket сообщение слишком большое".into(),
                        ));
                    }
                    if fin {
                        self.frag_in_progress = false;
                        return Ok(Some(std::mem::take(&mut self.frag)));
                    }
                }
                _ => {
                    return Err(DaemonError::TelegramProxy(format!(
                        "неизвестный WebSocket opcode {opcode}"
                    )));
                }
            }
        }
    }

    async fn read_frame(&mut self) -> Result<(bool, u8, Vec<u8>)> {
        let mut header = [0u8; 2];
        self.reader.read_exact(&mut header).await?;
        let fin = header[0] & 0x80 != 0;
        let opcode = header[0] & 0x0f;
        if header[0] & 0x70 != 0 || !matches!(opcode, 0x0 | 0x1 | 0x2 | 0x8 | 0x9 | 0xA) {
            return Err(DaemonError::TelegramProxy(
                "некорректный WebSocket кадр".into(),
            ));
        }
        let masked = header[1] & 0x80 != 0;
        let mut length = (header[1] & 0x7f) as u64;
        if length == 126 {
            let mut ext = [0u8; 2];
            self.reader.read_exact(&mut ext).await?;
            length = u16::from_be_bytes(ext) as u64;
        } else if length == 127 {
            let mut ext = [0u8; 8];
            self.reader.read_exact(&mut ext).await?;
            length = u64::from_be_bytes(ext);
        }
        if length > MAX_WS_MESSAGE_LEN as u64 {
            return Err(DaemonError::TelegramProxy(format!(
                "WebSocket кадр слишком большой: {length}"
            )));
        }
        // Frag-буфер входит в тот же бюджет: кадр, который вместе с уже
        // накопленным фрагментом превысит cap, отклоняем до аллокации payload.
        if opcode <= 0x2 && length > MAX_WS_MESSAGE_LEN.saturating_sub(self.frag.len()) as u64 {
            return Err(DaemonError::TelegramProxy(
                "WebSocket сообщение слишком большое".into(),
            ));
        }
        if opcode >= 0x8 && (!fin || length > 125) {
            return Err(DaemonError::TelegramProxy(
                "некорректный WebSocket control-кадр".into(),
            ));
        }
        let mask = if masked {
            let mut mask = [0u8; 4];
            self.reader.read_exact(&mut mask).await?;
            Some(mask)
        } else {
            None
        };
        let mut payload = vec![0u8; length as usize];
        if !payload.is_empty() {
            self.reader.read_exact(&mut payload).await?;
        }
        if let Some(mask) = mask {
            xor_mask(&mut payload, &mask);
        }
        Ok((fin, opcode, payload))
    }
}

struct WsConn {
    reader: WsReader,
    writer: WsWriter,
}

fn xor_mask(data: &mut [u8], mask: &[u8; 4]) {
    for (index, byte) in data.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
}

fn build_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = random_bytes::<4>();
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | opcode);
    if payload.len() < 126 {
        frame.push(0x80 | payload.len() as u8);
    } else if payload.len() < 65_536 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    let mut masked = payload.to_vec();
    xor_mask(&mut masked, &mask);
    frame.extend_from_slice(&masked);
    frame
}

fn tls_connector() -> tokio_rustls::TlsConnector {
    static CONNECTOR: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut config = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            tokio_rustls::TlsConnector::from(Arc::new(config))
        })
        .clone()
}

async fn connect_ws(
    target: WsTarget,
    domain: &str,
    path: &str,
    secure: bool,
    timeout: Duration,
) -> std::result::Result<WsConn, ConnectError> {
    match tokio::time::timeout(timeout, connect_ws_inner(target, domain, path, secure)).await {
        Ok(result) => result,
        Err(_) => Err(ConnectError::Timeout),
    }
}

async fn connect_ws_inner(
    target: WsTarget,
    domain: &str,
    path: &str,
    secure: bool,
) -> std::result::Result<WsConn, ConnectError> {
    let port = if secure { 443 } else { 80 };
    let tcp = match &target {
        WsTarget::Ip(ip) => TcpStream::connect((*ip, port))
            .await
            .map_err(|e| ConnectError::Other(format!("tcp connect: {e}")))?,
        // CF-хост резолвим сами и подключаемся только к публичному адресу:
        // список доменов не должен уводить daemon во внутреннюю сеть, а
        // повторный резолв внутри TcpStream::connect открыл бы DNS-rebinding.
        WsTarget::Host(host) => connect_public_host(host, port).await?,
    };
    let _ = tcp.set_nodelay(true);

    let stream: Pin<Box<dyn AsyncReadWrite + Send>> = if secure {
        let server_name = rustls::pki_types::ServerName::try_from(domain.to_owned())
            .map_err(|e| ConnectError::Other(format!("bad server name: {e}")))?;
        let tls = tls_connector()
            .connect(server_name, tcp)
            .await
            .map_err(|e| ConnectError::Other(format!("tls connect: {e}")))?;
        Box::pin(tls)
    } else {
        Box::pin(tcp)
    };

    let (read_half, write_half) = tokio::io::split(stream);
    let read_box: Pin<Box<dyn AsyncRead + Send>> = Box::pin(read_half);
    let write_box: Pin<Box<dyn AsyncWrite + Send>> = Box::pin(write_half);
    let writer = WsWriter {
        inner: Arc::new(tokio::sync::Mutex::new(write_box)),
    };
    let mut reader = BufReader::new(read_box);

    let ws_key = BASE64.encode(random_bytes::<16>());
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {domain}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n"
    );
    writer
        .write_raw(request.as_bytes())
        .await
        .map_err(|e| ConnectError::Other(format!("ws handshake write: {e}")))?;

    read_ws_handshake_response(&mut reader, &ws_key).await?;

    Ok(WsConn {
        reader: WsReader {
            reader,
            writer: writer.clone(),
            frag: Vec::new(),
            frag_in_progress: false,
        },
        writer,
    })
}

fn is_public_ip(ip: IpAddr) -> bool {
    if let IpAddr::V6(ip) = ip {
        let segments = ip.segments();
        if segments[..5].iter().all(|segment| *segment == 0) && segments[5] == 0xffff {
            return is_public_ip(IpAddr::V4(Ipv4Addr::new(
                (segments[6] >> 8) as u8,
                segments[6] as u8,
                (segments[7] >> 8) as u8,
                segments[7] as u8,
            )));
        }
    }
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            !(octets[0] == 0
                || ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_multicast()
                || ip.is_documentation()
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 198 && (18..=19).contains(&octets[1]))
                || octets[0] >= 240)
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || segments[0] & 0xfe00 == 0xfc00
                || segments[0] & 0xffc0 == 0xfe80
                || segments[0] & 0xffc0 == 0xfec0
                || (segments[0] == 0x2001 && segments[1] == 0x0db8))
        }
    }
}

async fn connect_public_host(
    host: &str,
    port: u16,
) -> std::result::Result<TcpStream, ConnectError> {
    let addresses = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| ConnectError::Other(format!("dns lookup: {e}")))?;
    let mut saw_address = false;
    let mut last_error = None;
    for address in addresses {
        saw_address = true;
        if !is_public_ip(address.ip()) {
            tracing::warn!(host, %address, "telegram CF host resolved to non-public address; skipping");
            continue;
        }
        match TcpStream::connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_error = Some(e),
        }
    }
    Err(ConnectError::Other(match last_error {
        Some(e) => format!("tcp connect: {e}"),
        None if saw_address => {
            "CF host resolved only to private/loopback/link-local addresses".to_string()
        }
        None => "CF host did not resolve".to_string(),
    }))
}

/// Читает WS-handshake с жёстким cap во время чтения.
///
/// По байту через BufReader: заголовок не может вырасти в памяти до проверки
/// длины, а байты первого WS-кадра после пустой строки не потребляются.
async fn read_ws_handshake_response(
    reader: &mut BufReader<Pin<Box<dyn AsyncRead + Send>>>,
    ws_key: &str,
) -> std::result::Result<(), ConnectError> {
    let mut header = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        if header.len() >= WS_HANDSHAKE_MAX_BYTES {
            return Err(ConnectError::Other("ws handshake headers too large".into()));
        }
        let read = reader
            .read(&mut byte)
            .await
            .map_err(|e| ConnectError::Other(format!("ws handshake read: {e}")))?;
        if read == 0 {
            return Err(ConnectError::Other(
                "empty or incomplete ws handshake response".into(),
            ));
        }
        header.push(byte[0]);
        if header.ends_with(b"\r\n\r\n") || header.ends_with(b"\n\n") {
            break;
        }
    }
    validate_ws_handshake_response(&header, ws_key).map_err(ConnectError::Other)
}

fn validate_ws_handshake_response(header: &[u8], ws_key: &str) -> std::result::Result<(), String> {
    let text = std::str::from_utf8(header)
        .map_err(|_| "ws handshake response is not UTF-8".to_string())?;
    let mut lines = text.lines();
    let status = lines
        .next()
        .ok_or_else(|| "empty ws handshake response".to_string())?;
    let mut status_parts = status.split_whitespace();
    let version_ok = status_parts
        .next()
        .is_some_and(|version| version.starts_with("HTTP/"));
    if !version_ok || status_parts.next() != Some("101") {
        return Err(format!("ws handshake status {}", status.trim()));
    }
    let mut upgrade = false;
    let mut connection = false;
    let mut accept_count = 0usize;
    let mut accept_ok = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err("malformed ws handshake header".to_string());
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "upgrade" => {
                upgrade = value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("websocket"));
            }
            "connection" => {
                connection = value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
            }
            "sec-websocket-accept" => {
                accept_count += 1;
                accept_ok = value == ws_accept_key(ws_key);
            }
            _ => {}
        }
    }
    if upgrade && connection && accept_count == 1 && accept_ok {
        Ok(())
    } else {
        Err("ws handshake response failed validation".to_string())
    }
}

fn ws_accept_key(ws_key: &str) -> String {
    let mut input = String::with_capacity(ws_key.len() + 36);
    input.push_str(ws_key);
    input.push_str("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    BASE64.encode(sha1(input.as_bytes()))
}

/// Минимальный SHA-1 только для Sec-WebSocket-Accept: тяжёлая зависимость
/// ради 20 байт handshake не нужна, а проверка закрывает подмену upgrade.
fn sha1(input: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut message = Vec::with_capacity(input.len() + 72);
    message.extend_from_slice(input);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.chunks_exact(64) {
        let mut words = [0u32; 80];
        for index in 0..16 {
            words[index] = u32::from_be_bytes([
                chunk[index * 4],
                chunk[index * 4 + 1],
                chunk[index * 4 + 2],
                chunk[index * 4 + 3],
            ]);
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) =
            (state[0], state[1], state[2], state[3], state[4]);
        for (index, word) in words.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (index, value) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&value.to_be_bytes());
    }
    out
}

struct CfState {
    domains: Vec<String>,
    dc_domain: HashMap<i32, String>,
    timeout_until: HashMap<(String, bool), Instant>,
    tls_success: u64,
    plain_success: u64,
    last_refresh_attempt: Option<Instant>,
}

impl CfState {
    fn new() -> Self {
        let domains = default_cf_domains();
        let dc_domain = random_dc_domains(&domains);
        Self {
            domains,
            dc_domain,
            timeout_until: HashMap::new(),
            tls_success: 0,
            plain_success: 0,
            last_refresh_attempt: None,
        }
    }
}

fn cf_state() -> MutexGuard<'static, CfState> {
    static STATE: OnceLock<Mutex<CfState>> = OnceLock::new();
    let mutex = STATE.get_or_init(|| Mutex::new(CfState::new()));
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn random_u64() -> u64 {
    u64::from_le_bytes(random_bytes::<8>())
}

fn random_dc_domains(domains: &[String]) -> HashMap<i32, String> {
    let mut map = HashMap::new();
    if domains.is_empty() {
        return map;
    }
    for dc in [1, 2, 3, 4, 5, 203] {
        let index = (random_u64() % domains.len() as u64) as usize;
        map.insert(dc, domains[index].clone());
    }
    map
}

fn shuffled(mut domains: Vec<String>) -> Vec<String> {
    let mut keyed: Vec<(u64, String)> = domains
        .drain(..)
        .map(|domain| (random_u64(), domain))
        .collect();
    keyed.sort_by_key(|(key, _)| *key);
    keyed.into_iter().map(|(_, domain)| domain).collect()
}

fn cf_domains_for_dc(dc: i32) -> Vec<String> {
    let (current, domains) = {
        let state = cf_state();
        (state.dc_domain.get(&dc).cloned(), state.domains.clone())
    };
    let rest: Vec<String> = domains
        .into_iter()
        .filter(|domain| Some(domain) != current.as_ref())
        .collect();
    let mut result = Vec::new();
    if let Some(current) = current {
        result.push(current);
    }
    result.extend(shuffled(rest));
    result
}

/// CF-хост для DC: DC203 обслуживает тот же kws2, что и direct WS.
/// Исходный dc_idx при этом сохраняется в relay_init вызывающим кодом.
fn cf_host(dc: i32, base: &str) -> String {
    let host_dc = if dc == 203 { 2 } else { dc };
    format!("kws{host_dc}.{base}")
}

async fn connect_cf(dc: i32) -> Option<WsConn> {
    let bases = cf_domains_for_dc(dc);
    let tls_first = {
        let state = cf_state();
        state.tls_success >= state.plain_success
    };
    let deadline = Instant::now() + CF_TOTAL_TIMEOUT;
    let mut attempts = 0usize;
    let mut flip_mode = false;
    for base in bases {
        if attempts >= CF_MAX_ATTEMPTS {
            break;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        // TLS/plain чередуются после любой ошибки маршрута, а не только
        // timeout: DPI может резать TLS handshake быстрым RST/close.
        let use_tls = tls_first != flip_mode;
        {
            let state = cf_state();
            if state
                .timeout_until
                .get(&(base.clone(), use_tls))
                .is_some_and(|until| *until > Instant::now())
            {
                // Пропуск из-за cooldown тоже чередует режим: иначе все
                // оставшиеся домены попробуют только один транспорт.
                flip_mode = !flip_mode;
                continue;
            }
        }
        let host = cf_host(dc, &base);
        let timeout = Duration::from_secs(CF_CONNECT_TIMEOUTS_SECS[attempts]).min(remaining);
        match connect_ws(
            WsTarget::Host(host.clone()),
            &host,
            "/apiws",
            use_tls,
            timeout,
        )
        .await
        {
            Ok(ws) => {
                let mut state = cf_state();
                state.timeout_until.remove(&(base.clone(), use_tls));
                if use_tls {
                    state.tls_success += 1;
                } else {
                    state.plain_success += 1;
                }
                state.dc_domain.insert(dc, base);
                return Some(ws);
            }
            Err(e) => {
                tracing::debug!(dc, host, tls = use_tls, error = %e, "telegram CF WS failed");
                {
                    let mut state = cf_state();
                    state
                        .timeout_until
                        .insert((base, use_tls), Instant::now() + CF_TIMEOUT_COOLDOWN);
                }
                flip_mode = !flip_mode;
                attempts += 1;
            }
        }
    }
    None
}

async fn run_cf_refresh(mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = refresh_cf_domains_if_due() => {}
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
        }
    }
}

async fn refresh_cf_domains_if_due() {
    {
        let mut state = cf_state();
        if state
            .last_refresh_attempt
            .is_some_and(|at| at.elapsed() < Duration::from_secs(3600))
        {
            return;
        }
        state.last_refresh_attempt = Some(Instant::now());
    }
    match fetch_cf_domains().await {
        Ok(domains) if domains.len() >= 3 => {
            let mut state = cf_state();
            let mut old_sorted = state.domains.clone();
            let mut new_sorted = domains.clone();
            old_sorted.sort();
            new_sorted.sort();
            if old_sorted != new_sorted {
                state.dc_domain = random_dc_domains(&domains);
                state.domains = domains;
                tracing::info!("telegram CF domain pool updated");
            }
        }
        Ok(_) => {
            tracing::debug!("telegram CF domain refresh returned too few domains");
        }
        Err(e) => {
            tracing::debug!(error = %e, "telegram CF domain refresh failed");
        }
    }
}

async fn fetch_cf_domains() -> std::result::Result<Vec<String>, String> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(10))
        .user_agent("OTD-Bypass")
        .build()
        .map_err(|e| e.to_string())?;
    let suffix: String = random_bytes::<7>()
        .into_iter()
        .map(|byte| (b'a' + (byte % 26)) as char)
        .collect();
    let mut response = client
        .get(format!("{CF_DOMAINS_URL}?{suffix}"))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?;
    if response
        .content_length()
        .is_some_and(|length| length > CF_DOMAINS_MAX_BYTES as u64)
    {
        return Err("CF domain list too large".to_string());
    }
    // Streaming с cap до накопления: ответ без Content-Length не может
    // сначала целиком лечь в память и только потом быть отклонённым.
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if chunk.len() > CF_DOMAINS_MAX_BYTES.saturating_sub(bytes.len()) {
            return Err("CF domain list too large".to_string());
        }
        bytes.extend_from_slice(&chunk);
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut domains = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let decoded = decode_cf_domain(line).to_lowercase();
        if is_valid_domain(&decoded) && !domains.contains(&decoded) {
            domains.push(decoded);
            if domains.len() >= CF_DOMAINS_MAX_COUNT {
                break;
            }
        }
    }
    Ok(domains)
}

fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || domain.starts_with('.') || domain.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        {
            return false;
        }
    }
    let tld = labels[labels.len() - 1];
    tld.len() >= 2 && tld.chars().any(|ch| ch.is_ascii_alphabetic())
}

fn decode_cf_domain(encoded: &str) -> String {
    let Some(prefix) = encoded.strip_suffix(".com") else {
        return encoded.to_string();
    };
    let shift = prefix.chars().filter(|ch| ch.is_ascii_alphabetic()).count() as i32;
    let mut decoded = String::with_capacity(prefix.len() + 6);
    for ch in prefix.chars() {
        if ch.is_ascii_lowercase() {
            let value = (ch as i32 - 'a' as i32 - shift).rem_euclid(26);
            decoded.push((b'a' + value as u8) as char);
        } else if ch.is_ascii_uppercase() {
            let value = (ch as i32 - 'A' as i32 - shift).rem_euclid(26);
            decoded.push((b'A' + value as u8) as char);
        } else {
            decoded.push(ch);
        }
    }
    decoded.push_str(".co.uk");
    decoded
}

fn default_cf_domains() -> Vec<String> {
    const ENCODED: [&str; 20] = [
        "virkgj.com",
        "vmmzovy.com",
        "mkuosckvso.com",
        "zaewayzmplad.com",
        "twdmbzcm.com",
        "awzwsldi.com",
        "clngqrflngqin.com",
        "tjacxbqtj.com",
        "bxaxtxmrw.com",
        "dmohrsgmohcrwb.com",
        "vwbmtmoi.com",
        "khgrre.com",
        "ulihssf.com",
        "tmhqsdqmfpmk.com",
        "xwuwoqbm.com",
        "orgcnunpj.com",
        "zhkuldz.com",
        "zypoljnslxa.com",
        "efabnxaowuzs.com",
        "zaftuzsftqdq.com",
    ];
    ENCODED
        .into_iter()
        .map(|domain| decode_cf_domain(domain).to_lowercase())
        .filter(|domain| is_valid_domain(domain))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_hex_roundtrip() {
        let secret = [0xabu8; 16];
        let encoded = hex_encode(&secret);
        assert_eq!(encoded.len(), 32);
        assert_eq!(decode_secret(&encoded), Some(secret));
        assert_eq!(decode_secret("xyz"), None);
    }

    #[test]
    fn config_save_load_roundtrip() {
        let path = std::env::temp_dir().join(format!(
            "otd-telegram-proxy-test-{}.json",
            std::process::id()
        ));
        let config = TelegramProxyConfig {
            enabled: true,
            port: 1443,
            secret: Some(hex_encode(&[7u8; 16])),
        };
        save_config_to(&path, &config).unwrap();
        match load_config_from(&path) {
            ConfigLoad::Loaded { config: loaded, .. } => assert_eq!(loaded, config),
            _ => panic!("config did not load"),
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn handshake_and_relay_init_parse() {
        let secret = [7u8; 16];
        let mut handshake = [3u8; HANDSHAKE_LEN];
        let prekey_iv: [u8; 48] = std::array::from_fn(|index| index as u8);
        handshake[8..56].copy_from_slice(&prekey_iv);
        let dec_key = sha256_key(&prekey_iv[..32], &secret);
        let mut dec_iv = [0u8; 16];
        dec_iv.copy_from_slice(&prekey_iv[32..]);
        let mut encrypted = handshake;
        cipher(&dec_key, &dec_iv).apply_keystream(&mut encrypted);
        let tail_plain = [0xdd, 0xdd, 0xdd, 0xdd, 0xfe, 0xff, 0, 0];
        for index in 0..8 {
            let keystream = encrypted[56 + index] ^ handshake[56 + index];
            handshake[56 + index] = tail_plain[index] ^ keystream;
        }
        let parsed = try_handshake(&handshake, &secret).unwrap();
        assert_eq!(parsed.dc, 2);
        assert!(parsed.is_media);
        assert_eq!(parsed.proto_tag, PROTO_TAG_SECURE);

        let relay = generate_relay_init(PROTO_TAG_SECURE, -2);
        let mut relay_key = [0u8; 32];
        relay_key.copy_from_slice(&relay[8..40]);
        let mut relay_iv = [0u8; 16];
        relay_iv.copy_from_slice(&relay[40..56]);
        let mut decrypted = relay;
        cipher(&relay_key, &relay_iv).apply_keystream(&mut decrypted);
        assert_eq!(&decrypted[56..60], &PROTO_TAG_SECURE);
        assert_eq!(i16::from_le_bytes([decrypted[60], decrypted[61]]), -2);
    }

    #[test]
    fn crypto_ctx_reencrypts_client_to_telegram() {
        let secret = [9u8; 16];
        let prekey_iv: [u8; 48] = std::array::from_fn(|index| (index * 3) as u8);
        let relay = generate_relay_init(PROTO_TAG_INTERMEDIATE, 4);
        let mut ctx = build_crypto_ctx(&prekey_iv, &secret, &relay);

        let client_key = sha256_key(&prekey_iv[..32], &secret);
        let mut client_iv = [0u8; 16];
        client_iv.copy_from_slice(&prekey_iv[32..]);
        let mut client_send = cipher(&client_key, &client_iv);
        client_send.apply_keystream(&mut [0u8; HANDSHAKE_LEN]);

        let plain = b"hello telegram".to_vec();
        let mut data = plain.clone();
        client_send.apply_keystream(&mut data);
        ctx.clt_dec.apply_keystream(&mut data);
        assert_eq!(data, plain);
        ctx.tg_enc.apply_keystream(&mut data);

        // Дата-центр расшифровывает этот поток тем же сырым ключом из
        // relay init; обратный ключ относится к направлению от Telegram.
        let mut relay_prekey_iv = [0u8; 48];
        relay_prekey_iv.copy_from_slice(&relay[8..56]);
        let mut tg_key = [0u8; 32];
        tg_key.copy_from_slice(&relay_prekey_iv[..32]);
        let mut tg_iv = [0u8; 16];
        tg_iv.copy_from_slice(&relay_prekey_iv[32..]);
        let mut tg_receive = cipher(&tg_key, &tg_iv);
        tg_receive.apply_keystream(&mut [0u8; HANDSHAKE_LEN]);
        tg_receive.apply_keystream(&mut data);
        assert_eq!(data, plain);
    }

    #[test]
    fn splitter_handles_partial_intermediate_packets() {
        let mut splitter = MsgSplitter::new(ProtoKind::Intermediate);
        let packet1 = vec![4, 0, 0, 0, 1, 2, 3, 4];
        let packet2 = vec![2, 0, 0, 0, 5, 6];
        let mut all = packet1.clone();
        all.extend_from_slice(&packet2);
        assert!(
            splitter
                .split(all[..5].to_vec(), all[..5].to_vec())
                .unwrap()
                .is_empty()
        );
        let parts = splitter
            .split(all[5..].to_vec(), all[5..].to_vec())
            .unwrap();
        assert_eq!(parts, vec![packet1, packet2]);
    }

    #[test]
    fn ws_frame_is_masked_and_roundtrips() {
        let payload = b"abc";
        let frame = build_ws_frame(0x2, payload);
        assert_eq!(frame[0], 0x82);
        assert_eq!(frame[1], 0x80 | 3);
        let mask = [frame[2], frame[3], frame[4], frame[5]];
        let mut masked = frame[6..].to_vec();
        xor_mask(&mut masked, &mask);
        assert_eq!(masked, payload);
    }

    #[test]
    fn default_cf_domains_decode() {
        let domains = default_cf_domains();
        assert_eq!(domains.len(), 20);
        assert!(domains.iter().all(|domain| domain.ends_with(".co.uk")));
    }

    #[test]
    fn cf_host_normalizes_dc203_to_kws2() {
        assert_eq!(cf_host(203, "example.co.uk"), "kws2.example.co.uk");
        assert_eq!(cf_host(4, "example.co.uk"), "kws4.example.co.uk");
    }

    #[test]
    fn early_route_failure_requires_remote_close_after_client_input() {
        let early = BridgeOutcome {
            client_bytes: 128,
            downstream_bytes: 0,
            since_first_client_input: Some(Duration::from_secs(1)),
            client_closed_first: false,
            remote_closed_first: true,
        };
        assert!(early.is_early_route_failure());
        assert!(
            !BridgeOutcome {
                downstream_bytes: 1,
                ..early
            }
            .is_early_route_failure()
        );
        assert!(
            !BridgeOutcome {
                since_first_client_input: Some(ROUTE_FAILURE_WINDOW + Duration::from_secs(1)),
                ..early
            }
            .is_early_route_failure()
        );
        assert!(
            !BridgeOutcome {
                client_bytes: 0,
                client_closed_first: true,
                remote_closed_first: false,
                ..early
            }
            .is_early_route_failure()
        );
    }

    #[test]
    fn cf_addresses_must_be_public() {
        for rejected in [
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "fec0::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.1",
        ] {
            assert!(!is_public_ip(rejected.parse().unwrap()), "{rejected}");
        }
        assert!(is_public_ip("149.154.167.51".parse().unwrap()));
        assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn ws_accept_key_matches_rfc6455_vector() {
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let good = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==")
        );
        assert!(
            validate_ws_handshake_response(good.as_bytes(), "dGhlIHNhbXBsZSBub25jZQ==").is_ok()
        );
        let bad = good.replace(
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        );
        assert!(
            validate_ws_handshake_response(bad.as_bytes(), "dGhlIHNhbXBsZSBub25jZQ==").is_err()
        );
    }

    #[test]
    fn splitter_passes_through_oversized_packet_without_buffering_it() {
        let mut splitter = MsgSplitter::new(ProtoKind::Intermediate);
        let mut chunk = ((MAX_SPLITTER_BUFFER_LEN + 1) as u32)
            .to_le_bytes()
            .to_vec();
        chunk.extend_from_slice(&[1, 2, 3, 4]);
        let parts = splitter.split(chunk.clone(), chunk.clone()).unwrap();
        assert_eq!(parts, vec![chunk]);
        assert!(splitter.disabled);
        assert!(splitter.cipher_buf.is_empty());
    }

    fn temp_config_root(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "otd-telegram-{name}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn write_config_file(path: &Path, config: &TelegramProxyConfig) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, serde_json::to_vec(config).unwrap()).unwrap();
    }

    fn make_dir_link(link: &Path, target: &Path) -> bool {
        std::os::windows::fs::symlink_dir(target, link).is_ok()
    }

    #[test]
    fn private_dir_link_is_not_loaded_and_save_repairs_it() {
        let root = temp_config_root("private-dir-link");
        let target = root.join("target-private");
        let linked_config = TelegramProxyConfig {
            enabled: true,
            port: 1443,
            secret: Some(hex_encode(&[7u8; 16])),
        };
        write_config_file(&target.join(CONFIG_FILE), &linked_config);
        let private_dir = private_config_dir_in(&root);
        if !make_dir_link(&private_dir, &target) {
            let _ = std::fs::remove_dir_all(root);
            return;
        }

        match load_config_from_root(&root).unwrap() {
            ConfigLoad::Corrupt(error) => {
                assert!(
                    error.contains("reparse") || error.contains("ссыл"),
                    "{error}"
                );
            }
            _ => panic!("config behind private dir link was loaded"),
        }

        let desired = TelegramProxyConfig {
            enabled: true,
            port: 1444,
            secret: Some(hex_encode(&[8u8; 16])),
        };
        save_config_in(&root, &desired, false).unwrap();
        assert!(!shared::security::path_is_reparse_point(&private_dir).unwrap());
        match load_config_from_root(&root).unwrap() {
            ConfigLoad::Loaded { config, .. } => assert_eq!(config, desired),
            _ => panic!("repaired private config did not load"),
        }
        let target_text = std::fs::read_to_string(target.join(CONFIG_FILE)).unwrap();
        assert!(target_text.contains("1443"));
        assert!(target_text.contains(&hex_encode(&[7u8; 16])));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn config_file_link_is_not_loaded_and_save_replaces_link() {
        let root = temp_config_root("config-file-link");
        let target = root.join("target");
        let linked_config = TelegramProxyConfig {
            enabled: true,
            port: 1443,
            secret: Some(hex_encode(&[7u8; 16])),
        };
        write_config_file(&target.join(CONFIG_FILE), &linked_config);
        let private_dir = private_config_dir_in(&root);
        std::fs::create_dir_all(&private_dir).unwrap();
        let config_path = config_path_in(&root);
        if !make_dir_link(&config_path, &target) {
            let _ = std::fs::remove_dir_all(root);
            return;
        }

        match load_config_from_root(&root).unwrap() {
            ConfigLoad::Corrupt(error) => {
                assert!(
                    error.contains("reparse") || error.contains("ссыл"),
                    "{error}"
                );
            }
            _ => panic!("config behind file link was loaded"),
        }

        let desired = TelegramProxyConfig {
            enabled: false,
            port: 1445,
            secret: Some(hex_encode(&[9u8; 16])),
        };
        save_config_in(&root, &desired, false).unwrap();
        assert!(!shared::security::path_is_reparse_point(&config_path).unwrap());
        match load_config_from_root(&root).unwrap() {
            ConfigLoad::Loaded { config, .. } => assert_eq!(config, desired),
            _ => panic!("repaired config file did not load"),
        }
        let target_text = std::fs::read_to_string(target.join(CONFIG_FILE)).unwrap();
        assert!(target_text.contains("1443"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn legacy_link_is_not_loaded() {
        let root = temp_config_root("legacy-link");
        let target = root.join("target");
        let linked_config = TelegramProxyConfig {
            enabled: true,
            port: 1443,
            secret: Some(hex_encode(&[7u8; 16])),
        };
        write_config_file(&target.join(CONFIG_FILE), &linked_config);
        let legacy_path = legacy_config_path_in(&root);
        if !make_dir_link(&legacy_path, &target) {
            let _ = std::fs::remove_dir_all(root);
            return;
        }

        match load_config_from_root(&root).unwrap() {
            ConfigLoad::Corrupt(error) => {
                assert!(
                    error.contains("reparse") || error.contains("ссыл"),
                    "{error}"
                );
            }
            _ => panic!("legacy config behind link was loaded"),
        }
        let _ = shared::security::remove_reparse_point(&legacy_path);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn config_debug_redacts_secret() {
        let secret = hex_encode(&[7u8; 16]);
        let config = TelegramProxyConfig {
            enabled: true,
            port: 1443,
            secret: Some(secret.clone()),
        };
        let debug = format!("{config:?}");
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains(&secret));
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (peer, server)
    }

    async fn assert_eof(stream: &mut TcpStream) {
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, 0);
    }

    #[tokio::test]
    async fn cancelling_bridge_tcp_closes_both_sockets() {
        let (mut client_peer, client_server) = tcp_pair().await;
        let (mut remote_peer, remote_server) = tcp_pair().await;
        let relay = generate_relay_init(PROTO_TAG_INTERMEDIATE, 2);
        let ctx = build_crypto_ctx(&[1u8; 48], &[2u8; 16], &relay);
        let task = tokio::spawn(bridge_tcp(client_server, remote_server, ctx));
        tokio::task::yield_now().await;
        task.abort();
        match task.await {
            Err(error) if error.is_cancelled() => {}
            _ => panic!("bridge_tcp task was not cancelled"),
        }
        assert_eof(&mut client_peer).await;
        assert_eof(&mut remote_peer).await;
    }

    #[tokio::test]
    async fn cancelling_bridge_ws_closes_client_and_remote() {
        let (mut client_peer, client_server) = tcp_pair().await;
        let (mut remote_peer, remote_server) = tokio::io::duplex(1024);
        let (remote_read, remote_write) = tokio::io::split(remote_server);
        let writer = WsWriter {
            inner: Arc::new(tokio::sync::Mutex::new(
                Box::pin(remote_write) as Pin<Box<dyn AsyncWrite + Send>>
            )),
        };
        let ws = WsConn {
            reader: WsReader {
                reader: BufReader::new(Box::pin(remote_read) as Pin<Box<dyn AsyncRead + Send>>),
                writer: writer.clone(),
                frag: Vec::new(),
                frag_in_progress: false,
            },
            writer,
        };
        let relay = generate_relay_init(PROTO_TAG_INTERMEDIATE, 2);
        let ctx = build_crypto_ctx(&[1u8; 48], &[2u8; 16], &relay);
        let task = tokio::spawn(bridge_ws(client_server, ws, ctx, ProtoKind::Intermediate));
        tokio::task::yield_now().await;
        task.abort();
        match task.await {
            Err(error) if error.is_cancelled() => {}
            _ => panic!("bridge_ws task was not cancelled"),
        }
        assert_eof(&mut client_peer).await;
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), remote_peer.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, 0);
    }

    #[tokio::test]
    async fn stop_runtime_closes_active_client_before_returning_ok() {
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let mut proxy = TelegramProxy::new();
        proxy.config.enabled = true;
        proxy.config.port = port;
        proxy.config.secret = Some(hex_encode(&[3u8; 16]));
        let listener = bind_listener(port).await.unwrap();
        proxy.spawn_runtime(listener, port, [3u8; 16]);

        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        for _ in 0..100 {
            if proxy.active_connections.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(proxy.active_connections.load(Ordering::Relaxed), 1);

        proxy.stop_runtime().await.unwrap();
        assert_eq!(proxy.active_connections.load(Ordering::Relaxed), 0);
        assert_eof(&mut client).await;
        let rebound = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        drop(rebound);
    }
}
