//! Smart DNS Guard («Автоматическая защита и коррекция DNS»).
//!
//! Обнаруживает подмену DNS провайдером (TSPU перехватывает UDP/53 и отдаёт
//! фейковый IP-заглушку), чистит кэш (`DnsFlushResolverCache`) и по согласию
//! включает локальный **DoH-прокси** на `127.0.0.1:53`, пересылающий сырые
//! DNS-сообщения (RFC 8484, `application/dns-message`, POST) на доверенный
//! DoH-резолвер. При выключении обхода/службы настройки адаптера возвращаются
//! из `dns_backup.json`, при аварийном старте — сбрасываются на DHCP.
//!
//! Цикл: Диагностика -> Очистка -> Защита -> Откат.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket as TokioUdpSocket};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

use crate::error::{DaemonError, Result};
use crate::paths;

/// Контрольные домены для сравнения «системный DNS» vs «эталон DoH».
pub const PROBE_DOMAINS: [&str; 3] = ["discord.com", "youtube.com", "www.google.com"];

/// Локальный адрес DoH-прокси (оба UDP и TCP).
pub const PROXY_ADDR: &str = "127.0.0.1:53";
/// IPv6 loopback-адрес DoH-прокси (оба UDP и TCP).
pub const PROXY_ADDR_V6: &str = "[::1]:53";

/// Режим работы Smart DNS Guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnsGuardMode {
    /// Включать защиту при обнаружении подмены DNS (по умолчанию).
    #[default]
    Auto,
    /// Всегда включать DoH вместе с обходом.
    Always,
    /// Выключено.
    Off,
}

/// Провайдер DoH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "lowercase", tag = "kind")]
pub enum DohProvider {
    /// `https://dns.google`
    #[default]
    Google,
    /// `https://dns.comss.one`
    Comss,
    /// Яндекс DNS (`https://common.dns.yandex.net`, `https://safe.dns.yandex.ru`...).
    Yandex,
    /// Свой URL (RFC 8484 `application/dns-message`).
    Custom { url: String },
}

// Строгая десериализация провайдера: serde не поддерживает
// `deny_unknown_fields` на вариантах internally-tagged enum, а без неё
// `{"kind":"google","url":...}` молча терял бы лишнее поле. Raw-форма
// запрещает неизвестные поля, а match запрещает url у встроенных
// провайдеров и требует его у custom.
impl<'de> Deserialize<'de> for DohProvider {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawProvider {
            kind: String,
            url: Option<String>,
        }

        let raw = RawProvider::deserialize(deserializer)?;
        match (raw.kind.as_str(), raw.url) {
            ("google", None) => Ok(Self::Google),
            ("comss", None) => Ok(Self::Comss),
            ("yandex", None) => Ok(Self::Yandex),
            ("custom", Some(url)) => Ok(Self::Custom { url }),
            ("google" | "comss" | "yandex", Some(_)) => Err(serde::de::Error::custom(
                "built-in DoH provider must not contain url",
            )),
            ("custom", None) => Err(serde::de::Error::custom("custom DoH provider requires url")),
            _ => Err(serde::de::Error::custom("unknown DoH provider kind")),
        }
    }
}

impl DohProvider {
    /// Базовый URL DoH-эндпоинта.
    pub fn endpoint(&self) -> String {
        match self {
            DohProvider::Google => "https://dns.google/dns-query".to_string(),
            DohProvider::Comss => "https://dns.comss.one/dns-query".to_string(),
            DohProvider::Yandex => "https://common.dns.yandex.net/dns-query".to_string(),
            DohProvider::Custom { url } => url.clone(),
        }
    }

    /// Запасной эндпоинт. Молча уходить к другому провайдеру нельзя:
    /// пользователь выбрал конкретный DoH, особенно в режиме Custom.
    pub fn fallback(&self) -> Option<String> {
        None
    }
}

/// Персистентные настройки Smart DNS Guard (`dns_guard.json`).
///
/// Схема строгая: все три поля обязательны, неизвестные поля запрещены.
/// `{}` или файл без provider/`user_consent` — повреждённые настройки
/// (`settings_unknown`), а не молчаливые Auto/Google/no-consent. Значение
/// по умолчанию существует только для доказанно отсутствующего файла
/// первого запуска и никогда не получается из неполного JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DnsGuardSettings {
    pub mode: DnsGuardMode,
    pub provider: DohProvider,
    /// Было ли согласие пользователя (для режима Auto-применения без вопроса).
    pub user_consent: bool,
}

impl DnsGuardSettings {
    pub fn validate(&self) -> std::result::Result<(), String> {
        if let DohProvider::Custom { url } = &self.provider {
            // Custom DoH обязан быть настоящим https-эндпоинтом: непустой
            // host, без credentials и fragment (fragment на сервер не уходит
            // и означает, что URL скопирован не как эндпоинт), без пробелов,
            // управляющих символов и обратных слэшей, которые парсер мог бы
            // молча нормализовать в другой адрес.
            let parsed = reqwest::Url::parse(url)
                .map_err(|_| "custom DoH URL must be a valid https:// URL".to_string())?;
            // WHATWG-парсер нормализует `https:///dns-query` в host
            // `dns-query`; такая запись не является явным эндпоинтом.
            // Требуем канонический префикс и непустой authority без `@`.
            let authority = url
                .get(8..)
                .and_then(|rest| rest.split(['/', '?', '#']).next())
                .unwrap_or("");
            let canonical_https = url
                .get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
                && !authority.is_empty()
                && !authority.contains('@');
            let valid = canonical_https
                && parsed.scheme() == "https"
                && parsed.host_str().is_some_and(|host| !host.is_empty())
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.fragment().is_none()
                && !url
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\');
            if !valid {
                return Err(
                    "custom DoH URL must be an https:// URL with a host and without credentials or a fragment"
                        .to_string(),
                );
            }
        }
        Ok(())
    }
}

/// Загрузка настроек различает первый запуск, валидный файл и повреждение.
/// Corrupt нельзя превращать в Auto/Google/no-consent: это неизвестное
/// намерение пользователя, а не значение по умолчанию.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsGuardSettingsLoad {
    Missing,
    Loaded(DnsGuardSettings),
    Corrupt(String),
}

fn parse_settings_bytes(bytes: Option<&[u8]>) -> DnsGuardSettingsLoad {
    match bytes {
        None => DnsGuardSettingsLoad::Missing,
        Some(bytes) => match serde_json::from_slice::<DnsGuardSettings>(bytes) {
            Ok(settings) => match settings.validate() {
                Ok(()) => DnsGuardSettingsLoad::Loaded(settings),
                Err(error) => DnsGuardSettingsLoad::Corrupt(error),
            },
            Err(error) => DnsGuardSettingsLoad::Corrupt(error.to_string()),
        },
    }
}

fn load_settings_file(path: &Path) -> DnsGuardSettingsLoad {
    match std::fs::read(path) {
        Ok(bytes) => parse_settings_bytes(Some(&bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => DnsGuardSettingsLoad::Missing,
        Err(error) => DnsGuardSettingsLoad::Corrupt(format!("read {}: {error}", path.display())),
    }
}

/// Непрозрачная ревизия фактического состояния `dns_guard.json` для CAS
/// формы настроек. Это канонический снимок загруженного состояния, а не
/// счётчик событий: ручная правка файла меняет ревизию даже без события
/// daemon. Форматирование JSON без изменения значений ревизию не меняет.
pub fn settings_revision(load: &DnsGuardSettingsLoad) -> String {
    match load {
        DnsGuardSettingsLoad::Missing => "missing".to_string(),
        DnsGuardSettingsLoad::Loaded(settings) => format!(
            "loaded:{}",
            serde_json::to_string(settings).unwrap_or_else(|_| "unserializable".to_string())
        ),
        DnsGuardSettingsLoad::Corrupt(error) => format!("corrupt:{error}"),
    }
}

/// Сохранять форму можно только поверх того состояния файла, которое форма
/// фактически прочитала. Отсутствующая ревизия старого клиента не является
/// разрешением перезаписать файл вслепую.
pub fn settings_revision_matches(expected: Option<&str>, actual: &DnsGuardSettingsLoad) -> bool {
    expected.is_some_and(|expected| expected == settings_revision(actual))
}

/// Результат диагностики одного домена.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainDiagnosis {
    pub domain: String,
    /// IP из системного DNS (UDP/53 через текущий резолвер).
    pub system_ips: Vec<String>,
    /// IP из эталонного DoH.
    pub doh_ips: Vec<String>,
    /// Системный DNS вернул ошибку/таймаут.
    pub system_failed: bool,
    /// Эталон DoH вернул ответ.
    pub doh_ok: bool,
    /// Признак подмены для этого домена: `None` — эталона недостаточно,
    /// чтобы доказать clean или spoofed.
    pub spoofed: Option<bool>,
}

/// Итог диагностики.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsDiagnosis {
    pub domains: Vec<DomainDiagnosis>,
    /// Подмена доказана, чистота доказана по всем доменам или вердикт
    /// неизвестен из-за неполного эталона/измерения.
    pub spoofed: Option<bool>,
    /// Рекомендация включить защиту DoH; неизвестность не равна `false`.
    pub recommend_doh: Option<bool>,
}

/// Бэкап DNS-настроек адаптера (`dns_backup.json`).
///
/// Поля `servers`/`dhcp` оставлены для чтения старых бэкапов. Новые бэкапы
/// отдельно хранят IPv4 и IPv6: пустой список сам по себе не означает DHCP,
/// потому что Windows возвращает в списке и серверы, полученные автоматически.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DnsBackup {
    /// Имя сетевого адаптера на момент бэкапа (только подсказка для человека).
    #[serde(default)]
    pub adapter: String,
    /// Стабильный GUID интерфейса; главный идентификатор при восстановлении.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    /// LUID адаптера как hex-строка (второй стабильный идентификатор).
    #[serde(default)]
    pub luid: Option<String>,
    /// Legacy-список всех исходных DNS-серверов для совместимости.
    #[serde(default)]
    pub servers: Vec<String>,
    /// Исходные IPv4 DNS-серверы из фактического состояния адаптера.
    #[serde(default)]
    pub servers_v4: Vec<String>,
    /// Исходные IPv6 DNS-серверы из фактического состояния адаптера.
    #[serde(default)]
    pub servers_v6: Vec<String>,
    /// Legacy-флаг автоматического IPv4 DNS.
    #[serde(default)]
    pub dhcp: bool,
    /// Был ли IPv4 DNS автоматическим по реестру интерфейса.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_v4: Option<bool>,
    /// Был ли IPv6 DNS автоматическим по реестру интерфейса.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_v6: Option<bool>,
    /// Был ли IPv6 включён на адаптере на момент бэкапа.
    #[serde(default)]
    pub ipv6_enabled: bool,
    /// Меняли ли мы настройки адаптера и нужен ли откат при старте.
    #[serde(default)]
    pub applied_by_us: bool,
}

impl DnsBackup {
    fn identity(&self) -> AdapterIdentity {
        AdapterIdentity {
            name: self.adapter.clone(),
            guid: self.guid.clone(),
            luid: self.luid.clone(),
        }
    }
}

/// Стабильная идентичность адаптера между фазами чтения, плана и применения.
/// Между `.await` и блокирующими вызовами передаётся только этот owned-снимок,
/// а не ссылка на список адаптеров или системный буфер.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AdapterIdentity {
    name: String,
    guid: Option<String>,
    luid: Option<String>,
}

impl AdapterIdentity {
    fn has_stable_id(&self) -> bool {
        self.guid.as_deref().and_then(normalize_guid).is_some()
            || self.luid.as_deref().and_then(normalize_luid).is_some()
    }

    fn is_empty(&self) -> bool {
        self.name.trim().is_empty() && !self.has_stable_id()
    }
}

/// Owned-снимок фактического состояния одного адаптера.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AdapterSnapshot {
    name: String,
    guid: Option<String>,
    luid: Option<String>,
    gateway: Option<IpAddr>,
    dns_v4: Vec<IpAddr>,
    dns_v6: Vec<IpAddr>,
    /// `None` означает, что автоматический режим не удалось честно определить.
    dhcp_v4: Option<bool>,
    dhcp_v6: Option<bool>,
    ipv6_enabled: bool,
    up: bool,
}

impl AdapterSnapshot {
    fn identity(&self) -> AdapterIdentity {
        AdapterIdentity {
            name: self.name.clone(),
            guid: self.guid.clone(),
            luid: self.luid.clone(),
        }
    }

    fn contains_localhost_dns(&self) -> bool {
        self.dns_v4
            .iter()
            .chain(self.dns_v6.iter())
            .any(IpAddr::is_loopback)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsFamily {
    V4,
    V6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DnsFamilyTarget {
    Automatic,
    Static(Vec<IpAddr>),
    Unchanged,
}

/// Чистый план изменения DNS: вычисляется из owned-снимка до применения и
/// затем отдельно сверяется с readback фактического состояния.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsTarget {
    v4: DnsFamilyTarget,
    v6: DnsFamilyTarget,
}

fn normalize_guid(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .unwrap_or(trimmed);
    let groups: Vec<&str> = inner.split('-').collect();
    if groups.len() != 5
        || groups.iter().map(|group| group.len()).collect::<Vec<_>>() != [8, 4, 4, 4, 12]
        || !groups
            .iter()
            .all(|group| group.chars().all(|ch| ch.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(format!("{{{}}}", inner.to_ascii_uppercase()))
}

fn normalize_luid(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    let normalized = hex.trim_start_matches('0').to_ascii_lowercase();
    (!normalized.is_empty()).then_some(normalized)
}

/// Статический `NameServer` в реестре интерфейса отсутствует или пуст при
/// автоматическом DNS. Фактический список серверов для этого вывода не
/// используется: он содержит и адреса, полученные от DHCP/RA.
fn registry_name_server_is_automatic(value: Option<&str>) -> bool {
    value.is_none_or(|value| {
        value
            .split([',', ' ', '\t', ';'])
            .all(|part| part.trim().is_empty())
    })
}

/// Чистый разбор уже скопированных байтов `sockaddr`.
///
/// Требуем полную минимальную структуру: `SOCKADDR_IN` — 16 байт,
/// `SOCKADDR_IN6` — 28 байт. Обрезанный адрес не читается частично.
fn parse_sockaddr_ip(family: u16, bytes: &[u8]) -> Option<IpAddr> {
    match family {
        2 if bytes.len() >= 16 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[4], bytes[5], bytes[6], bytes[7],
        ))),
        23 if bytes.len() >= 28 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Найти тот же адаптер по GUID, затем по LUID.
///
/// Имя используется только для legacy-бэкапов без стабильных идентификаторов
/// или когда вызывающий код явно разрешил такой fallback. Если GUID/LUID
/// сохранены, но адаптер не найден, молча переезжать на другой нельзя.
fn find_adapter_index(
    snapshots: &[AdapterSnapshot],
    identity: &AdapterIdentity,
    allow_name_fallback: bool,
) -> Option<usize> {
    let guid = identity.guid.as_deref().and_then(normalize_guid);
    let luid = identity.luid.as_deref().and_then(normalize_luid);
    let guid_matches: Vec<usize> = match guid.as_deref() {
        Some(guid) => snapshots
            .iter()
            .enumerate()
            .filter(|(_, snapshot)| {
                snapshot.guid.as_deref().and_then(normalize_guid).as_deref() == Some(guid)
            })
            .map(|(index, _)| index)
            .collect(),
        None => Vec::new(),
    };
    if guid_matches.len() > 1 {
        // Дубли стабильного ID — неоднозначная идентичность, а не первый адаптер.
        return None;
    }
    if let Some(index) = guid_matches.first().copied() {
        if let Some(luid) = luid.as_deref()
            && let Some(actual_luid) = snapshots[index].luid.as_deref().and_then(normalize_luid)
            && actual_luid != luid
        {
            return None;
        }
        return Some(index);
    }
    let luid_matches: Vec<usize> = match luid.as_deref() {
        Some(luid) => snapshots
            .iter()
            .enumerate()
            .filter(|(_, snapshot)| {
                snapshot.luid.as_deref().and_then(normalize_luid).as_deref() == Some(luid)
            })
            .map(|(index, _)| index)
            .collect(),
        None => Vec::new(),
    };
    if luid_matches.len() > 1 {
        return None;
    }
    if let Some(index) = luid_matches.first().copied() {
        if let Some(guid) = guid.as_deref()
            && let Some(actual_guid) = snapshots[index].guid.as_deref().and_then(normalize_guid)
            && actual_guid != guid
        {
            return None;
        }
        return Some(index);
    }
    if (guid.is_some() || luid.is_some()) && !allow_name_fallback {
        return None;
    }
    let name = identity.name.trim();
    if name.is_empty() {
        return None;
    }
    let mut matches = snapshots
        .iter()
        .enumerate()
        .filter(|(_, snapshot)| snapshot.name == name)
        .map(|(index, _)| index);
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

fn dns_family_target_matches(
    actual: &[IpAddr],
    automatic: Option<bool>,
    target: &DnsFamilyTarget,
) -> bool {
    match target {
        // Для автоматического режима фактический список задаёт DHCP/RA, но
        // оставшийся loopback означает, что адаптер ещё не ушёл с нашего
        // прокси либо DHCP честно выдал loopback; в обоих случаях останавливать
        // прокси и заявлять подтверждённый откат нельзя.
        DnsFamilyTarget::Automatic => {
            automatic == Some(true) && actual.iter().all(|ip| !ip.is_loopback())
        }
        DnsFamilyTarget::Static(servers) => automatic == Some(false) && actual == servers,
        DnsFamilyTarget::Unchanged => true,
    }
}

fn dns_target_matches(snapshot: &AdapterSnapshot, target: &DnsTarget) -> bool {
    dns_family_target_matches(&snapshot.dns_v4, snapshot.dhcp_v4, &target.v4)
        && dns_family_target_matches(&snapshot.dns_v6, snapshot.dhcp_v6, &target.v6)
}

/// Команды netsh как отдельные argv, без shell-строки.
///
/// Вторичные серверы добавляются отдельными `add dnsservers ... index=N`:
/// `set dnsservers` с несколькими index в одной команде не является честным
/// способом задать полный список.
fn netsh_dns_commands(adapter: &str, target: &DnsTarget) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    for (family, family_target) in [("ipv4", &target.v4), ("ipv6", &target.v6)] {
        match family_target {
            DnsFamilyTarget::Automatic => commands.push(vec![
                "interface".to_string(),
                family.to_string(),
                "set".to_string(),
                "dnsservers".to_string(),
                format!("name={adapter}"),
                "source=dhcp".to_string(),
            ]),
            DnsFamilyTarget::Static(servers) => {
                if let Some(primary) = servers.first() {
                    commands.push(vec![
                        "interface".to_string(),
                        family.to_string(),
                        "set".to_string(),
                        "dnsservers".to_string(),
                        format!("name={adapter}"),
                        "source=static".to_string(),
                        format!("address={primary}"),
                        "register=primary".to_string(),
                        "validate=no".to_string(),
                    ]);
                    for (offset, server) in servers.iter().skip(1).enumerate() {
                        commands.push(vec![
                            "interface".to_string(),
                            family.to_string(),
                            "add".to_string(),
                            "dnsservers".to_string(),
                            format!("name={adapter}"),
                            format!("address={server}"),
                            format!("index={}", offset + 2),
                            "validate=no".to_string(),
                        ]);
                    }
                }
            }
            DnsFamilyTarget::Unchanged => {}
        }
    }
    commands
}

fn is_virtual_adapter(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("vpn")
        || name.contains("tunnel")
        || name.contains("teredo")
        || name.contains("loopback")
        || name.contains("pseudo")
        || name.contains("radmin")
        || name.contains("hamachi")
        || name.contains("wintun")
}

/// Все адаптеры самого сильного доступного уровня активности.
///
/// Несколько кандидатов одного уровня — неоднозначность: снимок не содержит
/// route metric/default-route proof, поэтому выбирать первый нельзя. Для
/// поиска релевантного loopback рассматриваются все кандидаты, а для нового
/// apply допустим только единственный кандидат.
fn active_candidate_indices(snapshots: &[AdapterSnapshot]) -> Vec<usize> {
    let tiers: [fn(&AdapterSnapshot) -> bool; 4] = [
        |snapshot| snapshot.up && !is_virtual_adapter(&snapshot.name) && snapshot.gateway.is_some(),
        |snapshot| snapshot.up && !is_virtual_adapter(&snapshot.name),
        |snapshot| snapshot.up && snapshot.gateway.is_some(),
        |snapshot| snapshot.up,
    ];
    for tier in tiers {
        let candidates: Vec<usize> = snapshots
            .iter()
            .enumerate()
            .filter(|(_, snapshot)| tier(snapshot))
            .map(|(index, _)| index)
            .collect();
        if !candidates.is_empty() {
            return candidates;
        }
    }
    Vec::new()
}

fn select_active_snapshot_index(snapshots: &[AdapterSnapshot]) -> Option<usize> {
    let candidates = active_candidate_indices(snapshots);
    (candidates.len() == 1).then(|| candidates[0])
}

fn select_active_snapshot(snapshots: &[AdapterSnapshot]) -> Option<&AdapterSnapshot> {
    select_active_snapshot_index(snapshots).and_then(|index| snapshots.get(index))
}

/// Loopback, относящийся именно к DNS Guard: активный выбранный адаптер и
/// адаптер из backup/current identity (даже временно выключенный). Loopback
/// на несвязанном down/virtual/VPN-адаптере не блокирует основной адаптер и
/// не становится идентичностью guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LoopbackAssessment {
    relevant_index: Option<usize>,
    ambiguous: bool,
}

fn assess_relevant_loopback(
    snapshots: &[AdapterSnapshot],
    backup: &BackupLoad,
    current_identity: Option<&AdapterIdentity>,
) -> LoopbackAssessment {
    let backup_identity = match backup {
        BackupLoad::Loaded(backup) => Some(backup.identity()),
        BackupLoad::Missing | BackupLoad::Corrupt(_) => None,
    };
    let identities: Vec<&AdapterIdentity> = backup_identity
        .iter()
        .chain(current_identity)
        .filter(|identity| !identity.is_empty())
        .collect();
    let identity_indices: Vec<Option<usize>> = identities
        .iter()
        .map(|identity| find_adapter_index(snapshots, identity, false))
        .collect();
    let identity_conflict = identities.iter().enumerate().any(|(index, identity)| {
        identities[index + 1..]
            .iter()
            .any(|other| identities_conflict(identity, other))
    });

    let active_candidates = active_candidate_indices(snapshots);
    let active_ambiguous = active_candidates.len() > 1;
    let mut candidate_indices = active_candidates;
    for index in identity_indices.iter().flatten() {
        if !candidate_indices.contains(index) {
            candidate_indices.push(*index);
        }
    }
    let loopback_indices: Vec<usize> = candidate_indices
        .into_iter()
        .filter(|index| {
            snapshots
                .get(*index)
                .is_some_and(AdapterSnapshot::contains_localhost_dns)
        })
        .collect();
    let relevant_index = loopback_indices.first().copied();
    let ambiguous = match relevant_index {
        None => false,
        Some(relevant) => {
            loopback_indices.len() > 1
                || identity_conflict
                || identity_indices
                    .iter()
                    .any(|index| *index != Some(relevant))
                || (active_ambiguous && !identity_indices.contains(&Some(relevant)))
        }
    };
    LoopbackAssessment {
        relevant_index,
        ambiguous,
    }
}

fn ip_strings(servers: &[IpAddr]) -> Vec<String> {
    servers.iter().map(ToString::to_string).collect()
}

fn parse_ip_strings(servers: &[String], family: DnsFamily) -> Vec<IpAddr> {
    let mut parsed = Vec::new();
    for server in servers {
        if let Ok(ip) = server.trim().parse::<IpAddr>() {
            let family_matches = match family {
                DnsFamily::V4 => ip.is_ipv4(),
                DnsFamily::V6 => ip.is_ipv6(),
            };
            if family_matches && !parsed.contains(&ip) {
                parsed.push(ip);
            }
        }
    }
    parsed
}

/// Снимок в бэкап. Если автоматический режим включённого семейства определить
/// не удалось, бэкап не создаётся: иначе откат мог бы потерять исходный DNS.
fn backup_from_snapshot(snapshot: &AdapterSnapshot) -> std::result::Result<DnsBackup, String> {
    if snapshot.dhcp_v4.is_none() {
        return Err(format!(
            "не удалось определить, автоматический ли IPv4 DNS у адаптера {}",
            snapshot.name
        ));
    }
    if snapshot.ipv6_enabled && snapshot.dhcp_v6.is_none() {
        return Err(format!(
            "не удалось определить, автоматический ли IPv6 DNS у адаптера {}",
            snapshot.name
        ));
    }
    let mut servers = ip_strings(&snapshot.dns_v4);
    servers.extend(ip_strings(&snapshot.dns_v6));
    Ok(DnsBackup {
        adapter: snapshot.name.clone(),
        guid: snapshot.guid.clone(),
        luid: snapshot.luid.clone(),
        servers,
        servers_v4: ip_strings(&snapshot.dns_v4),
        servers_v6: ip_strings(&snapshot.dns_v6),
        dhcp: snapshot.dhcp_v4 == Some(true),
        dhcp_v4: snapshot.dhcp_v4,
        dhcp_v6: snapshot.dhcp_v6,
        ipv6_enabled: snapshot.ipv6_enabled,
        applied_by_us: false,
    })
}

/// Восстановительный бэкап, когда адаптер уже на loopback, а исходный бэкап
/// потерян или повреждён. Исходные серверы неизвестны, поэтому честный откат
/// для такого состояния — автоматический DNS, а не текущий loopback.
fn repair_backup_from_snapshot(snapshot: &AdapterSnapshot) -> DnsBackup {
    DnsBackup {
        adapter: snapshot.name.clone(),
        guid: snapshot.guid.clone(),
        luid: snapshot.luid.clone(),
        servers: Vec::new(),
        servers_v4: Vec::new(),
        servers_v6: Vec::new(),
        dhcp: true,
        dhcp_v4: Some(true),
        dhcp_v6: snapshot.ipv6_enabled.then_some(true).or(snapshot.dhcp_v6),
        ipv6_enabled: snapshot.ipv6_enabled,
        applied_by_us: true,
    }
}

fn apply_target_for_snapshot(snapshot: &AdapterSnapshot) -> DnsTarget {
    DnsTarget {
        v4: DnsFamilyTarget::Static(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        v6: if snapshot.ipv6_enabled {
            DnsFamilyTarget::Static(vec![IpAddr::V6(Ipv6Addr::LOCALHOST)])
        } else {
            DnsFamilyTarget::Unchanged
        },
    }
}

fn restore_target_for_backup(backup: &DnsBackup, current: &AdapterSnapshot) -> DnsTarget {
    let legacy_v4 = parse_ip_strings(&backup.servers, DnsFamily::V4);
    let legacy_v6 = parse_ip_strings(&backup.servers, DnsFamily::V6);
    let servers_v4 = if backup.servers_v4.is_empty() {
        legacy_v4
    } else {
        parse_ip_strings(&backup.servers_v4, DnsFamily::V4)
    };
    let servers_v6 = if backup.servers_v6.is_empty() {
        legacy_v6
    } else {
        parse_ip_strings(&backup.servers_v6, DnsFamily::V6)
    };
    let v4 = if backup.dhcp_v4 == Some(true) || (backup.dhcp_v4.is_none() && backup.dhcp) {
        DnsFamilyTarget::Automatic
    } else if servers_v4.is_empty() {
        // Статический бэкап без серверов повреждён или неполон. Автоматический
        // DNS здесь — восстановительный откат, а не утверждение об исходном
        // состоянии; вызывающий код сохраняет applied до readback.
        DnsFamilyTarget::Automatic
    } else {
        DnsFamilyTarget::Static(servers_v4)
    };
    let v6 = match backup.dhcp_v6 {
        Some(true) => DnsFamilyTarget::Automatic,
        Some(false) if !servers_v6.is_empty() => DnsFamilyTarget::Static(servers_v6),
        Some(false) => DnsFamilyTarget::Automatic,
        None if !servers_v6.is_empty() => DnsFamilyTarget::Static(servers_v6),
        None if backup.ipv6_enabled => DnsFamilyTarget::Automatic,
        None if current.ipv6_enabled
            && current.dns_v6.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)) =>
        {
            DnsFamilyTarget::Automatic
        }
        None => DnsFamilyTarget::Unchanged,
    };
    DnsTarget { v4, v6 }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BackupLoad {
    Missing,
    Loaded(DnsBackup),
    Corrupt(String),
}

fn parse_backup_servers(
    servers: &[String],
    family: Option<DnsFamily>,
    field: &str,
) -> std::result::Result<Vec<IpAddr>, String> {
    let mut parsed = Vec::new();
    for server in servers {
        if server.is_empty() || server.trim() != server {
            return Err(format!("{field} contains an empty or padded server"));
        }
        let ip = server
            .parse::<IpAddr>()
            .map_err(|_| format!("{field} contains invalid IP {server:?}"))?;
        let family_matches = match family {
            Some(DnsFamily::V4) => ip.is_ipv4(),
            Some(DnsFamily::V6) => ip.is_ipv6(),
            None => true,
        };
        if !family_matches {
            return Err(format!("{field} contains an IP from the wrong family"));
        }
        if ip.is_loopback() {
            return Err(format!("{field} contains loopback DNS"));
        }
        if parsed.contains(&ip) {
            return Err(format!("{field} contains a duplicate server"));
        }
        parsed.push(ip);
    }
    Ok(parsed)
}

/// Синтаксически валидный JSON ещё не является валидным backup: identity,
/// серверы, семейства и automatic/static флаги обязаны быть согласованы.
/// Иначе файл считается corrupt и ведёт в backup_unknown, а не в угаданный
/// rollback.
fn validate_backup(backup: &DnsBackup) -> std::result::Result<(), String> {
    if backup
        .guid
        .as_deref()
        .is_some_and(|guid| normalize_guid(guid).is_none())
    {
        return Err("backup GUID is invalid".to_string());
    }
    if backup
        .luid
        .as_deref()
        .is_some_and(|luid| normalize_luid(luid).is_none())
    {
        return Err("backup LUID is invalid".to_string());
    }
    if backup.adapter.trim().is_empty() && backup.guid.is_none() && backup.luid.is_none() {
        return Err("backup adapter identity is empty".to_string());
    }
    let legacy = parse_backup_servers(&backup.servers, None, "servers")?;
    let servers_v4 = parse_backup_servers(&backup.servers_v4, Some(DnsFamily::V4), "servers_v4")?;
    let servers_v6 = parse_backup_servers(&backup.servers_v6, Some(DnsFamily::V6), "servers_v6")?;
    if !legacy.is_empty() && (!servers_v4.is_empty() || !servers_v6.is_empty()) {
        let mut combined = servers_v4.clone();
        combined.extend(servers_v6.iter().copied());
        if legacy != combined {
            return Err("legacy servers do not match servers_v4/servers_v6".to_string());
        }
    }
    let effective_v4 = if servers_v4.is_empty() {
        legacy
            .iter()
            .copied()
            .filter(IpAddr::is_ipv4)
            .collect::<Vec<_>>()
    } else {
        servers_v4
    };
    let effective_v6 = if servers_v6.is_empty() {
        legacy
            .iter()
            .copied()
            .filter(IpAddr::is_ipv6)
            .collect::<Vec<_>>()
    } else {
        servers_v6
    };
    if backup.dhcp_v4.is_some_and(|dhcp_v4| dhcp_v4 != backup.dhcp) {
        return Err("backup dhcp and dhcp_v4 disagree".to_string());
    }
    let automatic_v4 = backup.dhcp_v4.unwrap_or(backup.dhcp);
    if !automatic_v4 && effective_v4.is_empty() {
        return Err("static IPv4 backup has no servers".to_string());
    }
    if backup.ipv6_enabled {
        match backup.dhcp_v6 {
            Some(false) if effective_v6.is_empty() => {
                return Err("static IPv6 backup has no servers".to_string());
            }
            None if effective_v6.is_empty() => {
                return Err("IPv6 backup mode is ambiguous".to_string());
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_backup_bytes(bytes: Option<&[u8]>) -> BackupLoad {
    match bytes {
        None => BackupLoad::Missing,
        Some(bytes) => match serde_json::from_slice::<DnsBackup>(bytes) {
            Ok(backup) => match validate_backup(&backup) {
                Ok(()) => BackupLoad::Loaded(backup),
                Err(error) => BackupLoad::Corrupt(format!("semantic validation: {error}")),
            },
            Err(error) => BackupLoad::Corrupt(error.to_string()),
        },
    }
}

fn load_backup_file(path: &Path) -> BackupLoad {
    match std::fs::read(path) {
        Ok(bytes) => parse_backup_bytes(Some(&bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => BackupLoad::Missing,
        Err(error) => BackupLoad::Corrupt(format!("read {}: {error}", path.display())),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StartupDnsState {
    applied: bool,
    identity: Option<AdapterIdentity>,
    backup_unknown: bool,
    /// Фактическое состояние адаптера ещё не подтверждено успешным чтением
    /// либо происхождение loopback неизвестно. В этом состоянии нельзя
    /// заявлять достоверное `applied=false`.
    state_unknown: bool,
    /// Валидный бэкап помечен `applied_by_us=false`, но адаптер уже на
    /// loopback: это может быть потерянный флаг нашего guard или ручная
    /// настройка пользователя, поэтому состояние fail-closed.
    loopback_origin_unknown: bool,
}

/// Стартовое состояние нельзя выводить только из файла.
///
/// `snapshots=None` означает ошибку перечисления адаптеров, а не успешный
/// пустой список. При отсутствующем/повреждённом бэкапе или валидном
/// `applied_by_us=false` это applied-pending unknown до следующего успешного
/// чтения. Валидный `applied_by_us=false` при loopback тоже unknown:
/// перезаписывать такой бэкап loopback-серверами или молча захватывать
/// ручную настройку нельзя.
fn startup_dns_state(
    backup: &BackupLoad,
    snapshots: Option<&[AdapterSnapshot]>,
    current_identity: Option<&AdapterIdentity>,
) -> StartupDnsState {
    match backup {
        BackupLoad::Loaded(loaded) if loaded.applied_by_us => {
            let backup_identity = loaded.identity();
            let assessment = snapshots
                .map(|snapshots| assess_relevant_loopback(snapshots, backup, current_identity));
            let identity = if backup_identity.is_empty() {
                assessment
                    .and_then(|assessment| assessment.relevant_index)
                    .and_then(|index| snapshots.and_then(|snapshots| snapshots.get(index)))
                    .map(AdapterSnapshot::identity)
                    .or_else(|| current_identity.cloned())
            } else {
                Some(backup_identity)
            };
            // Валидный applied_by_us сам по себе не доказывает фактический DNS:
            // ручное изменение, исчезновение адаптера, частичный loopback или
            // ошибка перечисления оставляют guard applied, но state_unknown.
            let state_unknown = match snapshots {
                None => true,
                Some(snapshots) => {
                    assessment.is_some_and(|assessment| assessment.ambiguous)
                        || identity
                            .as_ref()
                            .and_then(|identity| find_adapter_index(snapshots, identity, false))
                            .and_then(|index| snapshots.get(index))
                            .is_none_or(|snapshot| {
                                !dns_target_matches(snapshot, &apply_target_for_snapshot(snapshot))
                            })
                }
            };
            StartupDnsState {
                applied: true,
                identity,
                backup_unknown: false,
                state_unknown,
                loopback_origin_unknown: false,
            }
        }
        BackupLoad::Loaded(loaded) => match snapshots {
            Some(snapshots) => {
                let assessment = assess_relevant_loopback(snapshots, backup, current_identity);
                if let Some(snapshot) = assessment
                    .relevant_index
                    .and_then(|index| snapshots.get(index))
                {
                    StartupDnsState {
                        applied: true,
                        identity: Some(snapshot.identity()),
                        backup_unknown: false,
                        state_unknown: true,
                        loopback_origin_unknown: true,
                    }
                } else {
                    StartupDnsState {
                        applied: false,
                        identity: None,
                        backup_unknown: false,
                        state_unknown: false,
                        loopback_origin_unknown: false,
                    }
                }
            }
            None => {
                let identity = loaded.identity();
                StartupDnsState {
                    applied: true,
                    identity: (!identity.is_empty())
                        .then_some(identity)
                        .or_else(|| current_identity.cloned()),
                    backup_unknown: false,
                    state_unknown: true,
                    loopback_origin_unknown: false,
                }
            }
        },
        BackupLoad::Missing | BackupLoad::Corrupt(_) => match snapshots {
            Some(snapshots) => {
                let assessment = assess_relevant_loopback(snapshots, backup, current_identity);
                if let Some(snapshot) = assessment
                    .relevant_index
                    .and_then(|index| snapshots.get(index))
                {
                    StartupDnsState {
                        applied: true,
                        identity: Some(snapshot.identity()),
                        backup_unknown: true,
                        state_unknown: assessment.ambiguous
                            || !dns_target_matches(snapshot, &apply_target_for_snapshot(snapshot)),
                        loopback_origin_unknown: false,
                    }
                } else {
                    StartupDnsState {
                        applied: false,
                        identity: None,
                        backup_unknown: matches!(backup, BackupLoad::Corrupt(_)),
                        state_unknown: false,
                        loopback_origin_unknown: false,
                    }
                }
            }
            None => StartupDnsState {
                applied: true,
                identity: current_identity.cloned(),
                backup_unknown: true,
                state_unknown: true,
                loopback_origin_unknown: false,
            },
        },
    }
}

/// Reconciliation уже работающего guard с фактическими адаптерами и backup.
///
/// База та же, что и на старте: ручная смена DNS, переименование или
/// выключение адаптера, переключение IPv6, подмена backup и ошибка
/// перечисления не могут остаться скрыты за прежним достоверным кэшем.
/// Единственное отличие от старта — доказанное в памяти применение: потеря
/// флага `applied_by_us` в backup не превращает собственный loopback в
/// чужой, но фактический DNS всё равно обязан точно совпасть с целью,
/// иначе состояние остаётся unknown.
fn reconciled_dns_state(
    backup: &BackupLoad,
    snapshots: Option<&[AdapterSnapshot]>,
    current_identity: Option<&AdapterIdentity>,
    was_confirmed_applied: bool,
    was_loopback_origin_unknown: bool,
) -> StartupDnsState {
    let mut state = startup_dns_state(backup, snapshots, current_identity);
    match snapshots {
        None => {
            // Ошибка перечисления не доказывает ни происхождение loopback,
            // ни его исчезновение.
            state.loopback_origin_unknown |= was_loopback_origin_unknown;
            state
        }
        Some(snapshots) => {
            let same_adapter = match (current_identity, state.identity.as_ref()) {
                (Some(current), Some(actual)) => !identities_conflict(current, actual),
                _ => false,
            };
            if was_confirmed_applied && state.loopback_origin_unknown && same_adapter {
                let assessment = assess_relevant_loopback(snapshots, backup, current_identity);
                state.loopback_origin_unknown = false;
                state.identity = current_identity.cloned();
                state.state_unknown = assessment.ambiguous
                    || current_identity
                        .and_then(|identity| find_adapter_index(snapshots, identity, false))
                        .and_then(|index| snapshots.get(index))
                        .is_none_or(|snapshot| {
                            !dns_target_matches(snapshot, &apply_target_for_snapshot(snapshot))
                        });
            }
            state
        }
    }
}

/// Расхождение файла настроек с живым guard как чистая функция матрицы:
/// повреждённый файл — unknown и diverged; пропавший файл при живом guard,
/// режим Off при живом guard, Auto без согласия при применённом guard,
/// неизвестный провайдер применённого guard и другой провайдер proxy —
/// diverged. Always или Auto при выключенном обходе расхождением не являются.
fn settings_state_divergence(
    load: &DnsGuardSettingsLoad,
    is_applied: bool,
    applied: bool,
    applied_provider: Option<&DohProvider>,
) -> (bool, bool) {
    let settings = match load {
        DnsGuardSettingsLoad::Missing => DnsGuardSettings::default(),
        DnsGuardSettingsLoad::Loaded(settings) => settings.clone(),
        DnsGuardSettingsLoad::Corrupt(_) => return (true, true),
    };
    let diverged = ((matches!(load, DnsGuardSettingsLoad::Missing)
        || settings.mode == DnsGuardMode::Off)
        && is_applied)
        || (applied
            && ((settings.mode == DnsGuardMode::Auto && !settings.user_consent)
                || applied_provider.is_none()
                || applied_provider.is_some_and(|provider| *provider != settings.provider)));
    (false, diverged)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApplyLoopbackDecision {
    Normal,
    AlreadyApplied,
    SuspiciousLoopback,
}

/// Чистое решение для apply/restore по бэкапу и фактическому loopback.
///
/// Подтверждённое в памяти применение позволяет восстановить потерянный
/// флаг валидного бэкапа, сохранив исходные серверы. Без такого
/// подтверждения валидный `applied_by_us=false` при loopback не считается
/// обычным первым запуском.
fn apply_loopback_decision(
    backup: &BackupLoad,
    has_localhost: bool,
    ambiguous: bool,
    confirmed_applied: bool,
) -> ApplyLoopbackDecision {
    if has_localhost && ambiguous {
        // Несколько релевантных loopback-адаптеров или конфликт identity:
        // обычный apply/restore мог бы тронуть не тот адаптер.
        ApplyLoopbackDecision::SuspiciousLoopback
    } else if confirmed_applied
        || matches!(backup, BackupLoad::Loaded(backup) if backup.applied_by_us)
        || (matches!(backup, BackupLoad::Missing | BackupLoad::Corrupt(_)) && has_localhost)
    {
        ApplyLoopbackDecision::AlreadyApplied
    } else if matches!(backup, BackupLoad::Loaded(_)) && has_localhost {
        ApplyLoopbackDecision::SuspiciousLoopback
    } else {
        ApplyLoopbackDecision::Normal
    }
}

/// IPv4-only proxy допустим как fallback только когда точно подтверждено,
/// что IPv6 DNS не указывает на `::1`. Неизвестное состояние fallback не
/// разрешает.
fn ipv4_proxy_fallback_allowed(require_ipv6: bool, ipv6_dns_loopback: Option<bool>) -> bool {
    !require_ipv6 || ipv6_dns_loopback == Some(false)
}

/// Повреждённый backup можно явно сбросить только когда фактический DNS
/// подтверждён и релевантного loopback нет. Валидный или отсутствующий
/// backup этим путём не трогается.
fn corrupt_backup_dismissal_allowed(backup: &BackupLoad, assessment: LoopbackAssessment) -> bool {
    matches!(backup, BackupLoad::Corrupt(_))
        && assessment.relevant_index.is_none()
        && !assessment.ambiguous
}

/// Новый proxy нельзя запускать ради loopback неизвестного происхождения:
/// это захватило бы порт 53 и чужой DNS. Сохраняется только уже
/// существующий proxy, который был нашим до появления неизвестности.
fn may_start_new_proxy(loopback_origin_unknown: bool, has_existing_proxy: bool) -> bool {
    has_existing_proxy || !loopback_origin_unknown
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApplyFailureDisposition {
    KeepProxyApplied,
    StopProxyClearApplied,
}

/// После неудачного apply прокси можно гасить только когда точно известно,
/// что guard раньше не был применён и адаптер сейчас не смотрит на loopback.
fn apply_failure_disposition(
    already_applied: bool,
    actual_contains_localhost: Option<bool>,
) -> ApplyFailureDisposition {
    if already_applied || actual_contains_localhost != Some(false) {
        ApplyFailureDisposition::KeepProxyApplied
    } else {
        ApplyFailureDisposition::StopProxyClearApplied
    }
}

// ---------------------------------------------------------------------------
// Чистая логика (тестируемо без Windows/сети)
// ---------------------------------------------------------------------------

/// Домен считается локальным (отдавать роутеру, не интернету).
pub fn is_local_domain(name: &str) -> bool {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    if n.is_empty() {
        return true;
    }
    if n == "localhost" || n.ends_with(".localhost") {
        return true;
    }
    const LOCAL_SUFFIXES: [&str; 8] = [
        ".local",
        ".lan",
        ".home",
        ".arpa",
        ".localdomain",
        ".router",
        ".internal",
        ".home.arpa",
    ];
    if LOCAL_SUFFIXES.iter().any(|s| n.ends_with(s)) {
        return true;
    }
    // keenetic/OpenWrt/Asus/ASUS/MikroTik и типовые домены роутеров.
    const LOCAL_NAMES: [&str; 10] = [
        "keenetic.net",
        "router",
        "router.local",
        "my.router",
        "gateway",
        "openwrt",
        "asusrouter.com",
        "router.asus.com",
        "mikrotik",
        "fritz.box",
    ];
    LOCAL_NAMES
        .iter()
        .any(|s| &n == s || n.ends_with(&format!(".{s}")))
}

/// Два набора IP «совпадают», если пересекаются.
pub fn ip_sets_match(a: &[String], b: &[String]) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let normalize = |v: &String| v.trim().to_ascii_lowercase();
    let set_a: std::collections::BTreeSet<_> = a.iter().map(normalize).collect();
    let set_b: std::collections::BTreeSet<_> = b.iter().map(normalize).collect();
    !set_a.is_disjoint(&set_b)
}

/// Подмена для одного домена.
///
/// Без эталона вердикт неизвестен, а не clean. Clean доказывается только
/// совпадением системного ответа с эталоном.
pub fn is_spoofed(
    system_failed: bool,
    system_ips: &[String],
    doh_ok: bool,
    doh_ips: &[String],
) -> Option<bool> {
    if !doh_ok || doh_ips.is_empty() {
        return None;
    }
    if system_failed || system_ips.is_empty() || !ip_sets_match(system_ips, doh_ips) {
        return Some(true);
    }
    Some(false)
}

/// Итоговый вердикт диагностики: один доказанный spoofed даёт `true`,
/// `false` требует полного набора conclusive-clean доменов, всё остальное
/// остаётся unknown.
fn diagnosis_verdict(domains: &[DomainDiagnosis], expected: usize) -> Option<bool> {
    if domains.iter().any(|domain| domain.spoofed == Some(true)) {
        return Some(true);
    }
    if domains.len() == expected && domains.iter().all(|domain| domain.spoofed == Some(false)) {
        return Some(false);
    }
    None
}

/// Минимальный разбор имени из DNS-запроса (секция QUESTION первого вопроса).
pub fn parse_dns_question_name(packet: &[u8]) -> Option<String> {
    // Заголовок DNS = 12 байт; QDCOUNT на смещении 4.
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut idx = 12usize;
    let mut labels = Vec::new();
    loop {
        if idx >= packet.len() {
            return None;
        }
        let len = packet[idx] as usize;
        idx += 1;
        if len == 0 {
            break;
        }
        // Сжатие указателями в вопросе обычно не встречается; не поддерживаем.
        if len & 0xC0 != 0 {
            return None;
        }
        if idx + len > packet.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&packet[idx..idx + len]).into_owned());
        idx += len;
    }
    Some(labels.join("."))
}

// ---------------------------------------------------------------------------
// Диагностика
// ---------------------------------------------------------------------------

fn system_lookup(domain: &str) -> (bool, Vec<String>) {
    match (domain, 443u16).to_socket_addrs() {
        Ok(addrs) => {
            let mut ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
            ips.sort();
            ips.dedup();
            (false, ips)
        }
        Err(_) => (true, Vec::new()),
    }
}

/// Собирает DNS-запрос A-записи для эталонного DoH (RFC 8484).
fn build_dns_query(domain: &str, id: u16) -> Option<Vec<u8>> {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() || domain.len() > 253 {
        return None;
    }
    let mut query = Vec::with_capacity(domain.len() + 18);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    Some(query)
}

fn skip_dns_name(packet: &[u8], mut idx: usize) -> Option<usize> {
    loop {
        let len = *packet.get(idx)? as usize;
        if len == 0 {
            return Some(idx + 1);
        }
        if len & 0xC0 == 0xC0 {
            return (idx + 2 <= packet.len()).then_some(idx + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        idx = idx.checked_add(1 + len)?;
        if idx > packet.len() {
            return None;
        }
    }
}

/// Достаёт A-записи из сырого DNS-ответа DoH.
fn parse_dns_a_answers(packet: &[u8]) -> Vec<String> {
    if packet.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut idx = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(packet, idx) else {
            return Vec::new();
        };
        idx = next + 4;
        if idx > packet.len() {
            return Vec::new();
        }
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(packet, idx) else {
            break;
        };
        idx = next;
        if idx + 10 > packet.len() {
            break;
        }
        let record_type = u16::from_be_bytes([packet[idx], packet[idx + 1]]);
        let record_class = u16::from_be_bytes([packet[idx + 2], packet[idx + 3]]);
        let rdlen = u16::from_be_bytes([packet[idx + 8], packet[idx + 9]]) as usize;
        idx += 10;
        if idx + rdlen > packet.len() {
            break;
        }
        if record_type == 1 && record_class == 1 && rdlen == 4 {
            ips.push(
                Ipv4Addr::new(
                    packet[idx],
                    packet[idx + 1],
                    packet[idx + 2],
                    packet[idx + 3],
                )
                .to_string(),
            );
        }
        idx += rdlen;
    }
    ips.sort();
    ips.dedup();
    ips
}

/// Эталонный запрос через выбранный DoH в wire-формате RFC 8484.
/// JSON `/resolve` гарантирован не у всех провайдеров, поэтому диагностика
/// не должна зависеть от него для Comss/Yandex/Custom.
async fn doh_lookup_wire(
    client: &reqwest::Client,
    provider: &DohProvider,
    domain: &str,
) -> Vec<String> {
    let Some(query) = build_dns_query(domain, 0x4f44) else {
        return Vec::new();
    };
    let mut endpoints = vec![provider.endpoint()];
    if let Some(fallback) = provider.fallback()
        && !endpoints.contains(&fallback)
    {
        endpoints.push(fallback);
    }
    for endpoint in &endpoints {
        let resp = client
            .post(endpoint)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .timeout(Duration::from_secs(3))
            .body(query.clone())
            .send()
            .await;
        if let Ok(resp) = resp
            && resp.status().is_success()
            && let Ok(bytes) = resp.bytes().await
        {
            let ips = parse_dns_a_answers(&bytes);
            if !ips.is_empty() {
                return ips;
            }
        }
    }
    Vec::new()
}

/// Полная диагностика: контрольные домены параллельно, системный DNS vs DoH.
pub async fn diagnose(client: &reqwest::Client, provider: &DohProvider) -> DnsDiagnosis {
    let mut set = JoinSet::new();
    for (index, domain) in PROBE_DOMAINS.iter().enumerate() {
        let client = client.clone();
        let provider = provider.clone();
        let domain = (*domain).to_string();
        let _ = set.spawn(async move {
            // Системный резолвер может висеть на подменённом DNS: ограничиваем
            // ожидание и идём в DoH параллельно, чтобы диагностика не держала
            // диспетчер daemon дольше одного таймаута.
            let lookup_domain = domain.clone();
            let system_future = async move {
                tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::task::spawn_blocking(move || system_lookup(&lookup_domain)),
                )
                .await
            };
            let (system, doh_ips) =
                tokio::join!(system_future, doh_lookup_wire(&client, &provider, &domain));
            let (system_failed, system_ips) = match system {
                Ok(Ok(value)) => value,
                _ => (true, Vec::new()),
            };
            let doh_ok = !doh_ips.is_empty();
            let spoofed = is_spoofed(system_failed, &system_ips, doh_ok, &doh_ips);
            (
                index,
                DomainDiagnosis {
                    domain,
                    system_ips,
                    doh_ips,
                    system_failed,
                    doh_ok,
                    spoofed,
                },
            )
        });
    }
    let mut domains = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            domains.push(item);
        }
    }
    domains.sort_by_key(|(index, _)| *index);
    let domains: Vec<DomainDiagnosis> = domains.into_iter().map(|(_, domain)| domain).collect();
    let spoofed = diagnosis_verdict(&domains, PROBE_DOMAINS.len());
    DnsDiagnosis {
        domains,
        spoofed,
        recommend_doh: spoofed,
    }
}

// ---------------------------------------------------------------------------
// DoH-прокси на 127.0.0.1:53
// ---------------------------------------------------------------------------

/// Предел одновременных DNS-запросов через локальный прокси.
const MAX_CONCURRENT_DNS_QUERIES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListenerProtocol {
    Udp,
    Tcp,
}

struct ProxyListener {
    address: &'static str,
    protocol: ListenerProtocol,
    healthy: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl ProxyListener {
    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire) && !self.task.is_finished()
    }
}

/// Временные ошибки listener-а не должны убивать proxy, но и не должны
/// превращаться в busy-loop: вызывающий цикл делает короткую паузу.
/// Остальные ошибки означают, что listener больше не может обслуживать DNS.
fn listener_error_is_fatal(kind: std::io::ErrorKind) -> bool {
    !matches!(
        kind,
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
    )
}

/// Результат доказательства forwarding: DoH обязателен, gateway обязателен
/// только когда он задан для локальных доменов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UpstreamProbe {
    doh_ok: bool,
    gateway_ok: bool,
}

impl UpstreamProbe {
    fn is_healthy(self) -> bool {
        self.doh_ok && self.gateway_ok
    }
}

/// Наблюдаемое здоровье forwarding, общее для listener-задач и probe.
/// Живой bind сам по себе не доказывает, что DNS реально обслуживается.
#[derive(Debug, Clone)]
struct ProxyForwardingHealth {
    doh_ok: Arc<AtomicBool>,
    gateway_ok: Arc<AtomicBool>,
}

impl ProxyForwardingHealth {
    fn new(gateway_required: bool) -> Self {
        Self {
            doh_ok: Arc::new(AtomicBool::new(false)),
            gateway_ok: Arc::new(AtomicBool::new(!gateway_required)),
        }
    }

    fn is_healthy(&self) -> bool {
        self.doh_ok.load(Ordering::Acquire) && self.gateway_ok.load(Ordering::Acquire)
    }

    fn record_doh(&self, ok: bool) {
        self.doh_ok.store(ok, Ordering::Release);
    }

    fn record_gateway(&self, ok: bool) {
        self.gateway_ok.store(ok, Ordering::Release);
    }

    fn mark_probe(&self, probe: UpstreamProbe) {
        self.record_doh(probe.doh_ok);
        self.record_gateway(probe.gateway_ok);
    }

    fn reset_doh(&self) {
        self.record_doh(false);
    }

    fn reset_gateway(&self, gateway_required: bool) {
        self.record_gateway(!gateway_required);
    }
}

/// Состояние прокси.
pub struct DohProxy {
    shutdown: Arc<AtomicBool>,
    listeners: Vec<ProxyListener>,
    queries: Arc<Mutex<JoinSet<()>>>,
    provider: Arc<Mutex<DohProvider>>,
    client: reqwest::Client,
    gateway: Arc<Mutex<Option<IpAddr>>>,
    forwarding_health: ProxyForwardingHealth,
    semaphore: Arc<Semaphore>,
    /// Требуются ли listener-ы также на [::1]:53.
    ipv6: bool,
}

impl DohProxy {
    /// Поднять UDP+TCP слушатели loopback и пересылку RFC 8484.
    ///
    /// При включённом IPv6 `[::1]:53` обязателен наравне с `127.0.0.1:53`:
    /// без него IPv6 DNS либо обошёл бы guard, либо после перевода на
    /// loopback просто перестал бы отвечать. Ошибка любого bind возвращается
    /// до изменения адаптера.
    pub async fn start(
        client: reqwest::Client,
        provider: DohProvider,
        gateway: Option<IpAddr>,
        require_ipv6: bool,
    ) -> Result<Self> {
        let mut udp_sockets = Vec::new();
        let mut tcp_listeners = Vec::new();
        let addresses: &[&str] = if require_ipv6 {
            &[PROXY_ADDR, PROXY_ADDR_V6]
        } else {
            &[PROXY_ADDR]
        };
        for address in addresses {
            udp_sockets.push((
                *address,
                TokioUdpSocket::bind(address).await.map_err(|e| {
                    DaemonError::Windows(format!("DoH proxy UDP bind {address}: {e}"))
                })?,
            ));
            tcp_listeners.push((
                *address,
                TcpListener::bind(address).await.map_err(|e| {
                    DaemonError::Windows(format!("DoH proxy TCP bind {address}: {e}"))
                })?,
            ));
        }
        let mut proxy = Self {
            shutdown: Arc::new(AtomicBool::new(false)),
            listeners: Vec::new(),
            queries: Arc::new(Mutex::new(JoinSet::new())),
            provider: Arc::new(Mutex::new(provider)),
            client,
            forwarding_health: ProxyForwardingHealth::new(gateway.is_some()),
            gateway: Arc::new(Mutex::new(gateway)),
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_QUERIES)),
            ipv6: require_ipv6,
        };
        for (address, sock) in udp_sockets {
            let listener = proxy.spawn_udp_listener(address, sock);
            proxy.listeners.push(listener);
        }
        for (address, listener) in tcp_listeners {
            let listener = proxy.spawn_tcp_listener(address, listener);
            proxy.listeners.push(listener);
        }
        Ok(proxy)
    }

    fn spawn_udp_listener(&self, address: &'static str, sock: TokioUdpSocket) -> ProxyListener {
        let sock = Arc::new(sock);
        let shutdown = self.shutdown.clone();
        let client = self.client.clone();
        let provider = self.provider.clone();
        let gateway = self.gateway.clone();
        let forwarding_health = self.forwarding_health.clone();
        let queries = self.queries.clone();
        let semaphore = self.semaphore.clone();
        let healthy = Arc::new(AtomicBool::new(true));
        let task_healthy = healthy.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                let recv =
                    tokio::time::timeout(Duration::from_millis(500), sock.recv_from(&mut buf))
                        .await;
                let (n, peer) = match recv {
                    Ok(Ok(value)) => value,
                    Ok(Err(error)) if !listener_error_is_fatal(error.kind()) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    Ok(Err(error)) => {
                        task_healthy.store(false, Ordering::Release);
                        tracing::error!(error = %error, "Smart DNS Guard: UDP proxy listener failed");
                        break;
                    }
                    Err(_) => continue,
                };
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    continue;
                };
                let query = buf[..n].to_vec();
                let sock = sock.clone();
                let client = client.clone();
                let provider = provider.clone();
                let gateway = gateway.clone();
                let forwarding_health = forwarding_health.clone();
                let mut queries = queries.lock().await;
                while queries.try_join_next().is_some() {}
                let _ = queries.spawn(async move {
                    let _permit = permit;
                    let provider = provider.lock().await.clone();
                    let gateway = *gateway.lock().await;
                    let response =
                        forward_query(&client, &provider, &query, gateway, &forwarding_health)
                            .await;
                    if let Some(resp) = response {
                        let _ = sock.send_to(&resp, peer).await;
                    }
                });
            }
        });
        ProxyListener {
            address,
            protocol: ListenerProtocol::Udp,
            healthy,
            task,
        }
    }

    fn spawn_tcp_listener(&self, address: &'static str, listener: TcpListener) -> ProxyListener {
        let shutdown = self.shutdown.clone();
        let client = self.client.clone();
        let provider = self.provider.clone();
        let gateway = self.gateway.clone();
        let forwarding_health = self.forwarding_health.clone();
        let queries = self.queries.clone();
        let semaphore = self.semaphore.clone();
        let healthy = Arc::new(AtomicBool::new(true));
        let task_healthy = healthy.clone();
        let task = tokio::spawn(async move {
            loop {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                let accept =
                    tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
                let (stream, _peer) = match accept {
                    Ok(Ok(value)) => value,
                    Ok(Err(error)) if !listener_error_is_fatal(error.kind()) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    Ok(Err(error)) => {
                        task_healthy.store(false, Ordering::Release);
                        tracing::error!(error = %error, "Smart DNS Guard: TCP proxy listener failed");
                        break;
                    }
                    Err(_) => continue,
                };
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    continue;
                };
                let client = client.clone();
                let provider = provider.clone();
                let gateway = gateway.clone();
                let forwarding_health = forwarding_health.clone();
                let mut queries = queries.lock().await;
                while queries.try_join_next().is_some() {}
                let _ = queries.spawn(async move {
                    handle_tcp_query(stream, client, provider, gateway, forwarding_health, permit)
                        .await;
                });
            }
        });
        ProxyListener {
            address,
            protocol: ListenerProtocol::Tcp,
            healthy,
            task,
        }
    }

    /// Фактически слушает ли прокси IPv6 loopback по UDP и TCP.
    pub fn ipv6(&self) -> bool {
        [ListenerProtocol::Udp, ListenerProtocol::Tcp]
            .into_iter()
            .all(|protocol| {
                self.listeners.iter().any(|listener| {
                    listener.address == PROXY_ADDR_V6
                        && listener.protocol == protocol
                        && listener.is_healthy()
                })
            })
    }

    /// Сменить провайдера без перепривязки `127.0.0.1:53`. Новый провайдер
    /// не считается здоровым до probe или успешного фактического ответа.
    pub async fn set_provider(&self, provider: DohProvider) {
        let mut current = self.provider.lock().await;
        if *current != provider {
            *current = provider;
            self.forwarding_health.reset_doh();
        }
    }

    /// Обновить gateway для уже запущенных listener-задач. Смена gateway
    /// сбрасывает доказательство его forwarding до probe/ответа.
    pub async fn set_gateway(&self, gateway: Option<IpAddr>) {
        let mut current = self.gateway.lock().await;
        if *current != gateway {
            *current = gateway;
            self.forwarding_health.reset_gateway(gateway.is_some());
        }
    }

    fn mark_upstream_probe(&self, probe: UpstreamProbe) {
        self.forwarding_health.mark_probe(probe);
    }

    fn forwarding_healthy(&self) -> bool {
        self.forwarding_health.is_healthy()
    }

    /// Доказать forwarding через текущий DoH и, если задан, gateway.
    pub(crate) async fn probe_upstream(&self) -> UpstreamProbe {
        let provider = self.provider.lock().await.clone();
        let gateway = *self.gateway.lock().await;
        let probe = probe_proxy_upstream(&self.client, &provider, gateway).await;
        self.mark_upstream_probe(probe);
        probe
    }

    /// Может ли прокси обслуживать все требуемые loopback-адреса по UDP и TCP.
    pub fn is_alive(&self) -> bool {
        let addresses: &[&'static str] = if self.ipv6 {
            &[PROXY_ADDR, PROXY_ADDR_V6]
        } else {
            &[PROXY_ADDR]
        };
        addresses.iter().all(|address| {
            [ListenerProtocol::Udp, ListenerProtocol::Tcp]
                .into_iter()
                .all(|protocol| {
                    self.listeners.iter().any(|listener| {
                        listener.address == *address
                            && listener.protocol == protocol
                            && listener.is_healthy()
                    })
                })
        })
    }

    /// Добавить или отремонтировать недостающие listener-ы, не останавливая
    /// уже работающие. Для каждого адреса все нужные сокеты сначала успешно
    /// bind-ятся и только потом запускаются задачи; ошибка bind IPv6 поэтому
    /// не лишает DNS прежнего IPv4-прокси.
    pub async fn ensure_listeners(&mut self, require_ipv6: bool) -> Result<()> {
        // Флаг требования меняем только после успешных bind: при ошибке
        // прежний proxy остаётся полностью рабочим в прежнем режиме, а
        // здоровые IPv6 listener-ы при downgrade не останавливаем.
        let addresses: &[&'static str] = if require_ipv6 {
            &[PROXY_ADDR, PROXY_ADDR_V6]
        } else {
            &[PROXY_ADDR]
        };
        for address in addresses {
            let needed = [ListenerProtocol::Udp, ListenerProtocol::Tcp]
                .into_iter()
                .filter(|protocol| {
                    !self.listeners.iter().any(|listener| {
                        listener.address == *address
                            && listener.protocol == *protocol
                            && listener.is_healthy()
                    })
                })
                .collect::<Vec<_>>();
            if needed.is_empty() {
                continue;
            }
            let mut retained = Vec::new();
            let mut removed = Vec::new();
            for listener in self.listeners.drain(..) {
                if listener.address == *address
                    && needed.contains(&listener.protocol)
                    && !listener.is_healthy()
                {
                    removed.push(listener);
                } else {
                    retained.push(listener);
                }
            }
            self.listeners = retained;
            for listener in removed {
                listener.task.abort();
                let _ = listener.task.await;
            }
            let udp_socket = if needed.contains(&ListenerProtocol::Udp) {
                Some(TokioUdpSocket::bind(*address).await.map_err(|error| {
                    DaemonError::Windows(format!("DoH proxy UDP bind {address}: {error}"))
                })?)
            } else {
                None
            };
            let tcp_listener = if needed.contains(&ListenerProtocol::Tcp) {
                Some(TcpListener::bind(*address).await.map_err(|error| {
                    DaemonError::Windows(format!("DoH proxy TCP bind {address}: {error}"))
                })?)
            } else {
                None
            };
            if let Some(sock) = udp_socket {
                let listener = self.spawn_udp_listener(address, sock);
                self.listeners.push(listener);
            }
            if let Some(listener) = tcp_listener {
                let listener = self.spawn_tcp_listener(address, listener);
                self.listeners.push(listener);
            }
        }
        self.ipv6 = require_ipv6;
        if self.is_alive() && (!require_ipv6 || self.ipv6()) {
            Ok(())
        } else {
            Err(DaemonError::Windows(
                "DoH proxy listeners are not healthy after repair".into(),
            ))
        }
    }

    /// Остановить прокси и дождаться освобождения UDP/TCP `127.0.0.1:53`.
    pub async fn stop(mut self) {
        self.shutdown.store(true, Ordering::Release);
        for listener in self.listeners.drain(..) {
            listener.task.abort();
            let _ = listener.task.await;
        }
        let mut queries = self.queries.lock().await;
        queries.abort_all();
        while queries.join_next().await.is_some() {}
    }
}

impl Drop for DohProxy {
    fn drop(&mut self) {
        // Явный stop() дожидается задач; drop без stop() хотя бы не оставляет
        // слушатели жить detached. Query-задачи abort-ит сам JoinSet.
        self.shutdown.store(true, Ordering::Release);
        for listener in &self.listeners {
            listener.task.abort();
        }
    }
}

/// Один TCP DNS-клиент: запросы с двухбайтовым префиксом длины.
async fn handle_tcp_query(
    mut stream: tokio::net::TcpStream,
    client: reqwest::Client,
    provider: Arc<Mutex<DohProvider>>,
    gateway: Arc<Mutex<Option<IpAddr>>>,
    forwarding_health: ProxyForwardingHealth,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    // Одно соединение не должно бесконечно держать permit: лимит запросов
    // и общий дедлайн соединения.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    for _ in 0..16 {
        if tokio::time::Instant::now() >= deadline {
            return;
        }
        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 {
            return;
        }
        let mut query = vec![0u8; len];
        match tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut query)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let provider = provider.lock().await.clone();
        let gateway = *gateway.lock().await;
        let Some(response) =
            forward_query(&client, &provider, &query, gateway, &forwarding_health).await
        else {
            return;
        };
        if response.len() > u16::MAX as usize {
            return;
        }
        let response_len = (response.len() as u16).to_be_bytes();
        let write = async {
            stream.write_all(&response_len).await?;
            stream.write_all(&response).await?;
            stream.flush().await
        };
        if tokio::time::timeout(Duration::from_secs(5), write)
            .await
            .is_err()
        {
            return;
        }
    }
}

/// Ответ upstream засчитывается только как DNS-ответ именно на этот запрос:
/// HTTP 200, чужой UDP-пакет или мусор не доказывают forwarding.
fn dns_response_is_valid(query: &[u8], response: &[u8]) -> bool {
    query.len() >= 12
        && response.len() >= 12
        && query[..2] == response[..2]
        && response[2] & 0x80 != 0
        && response[2] & 0x78 == query[2] & 0x78
}

/// Probe требует не просто ответ, а успешный A-ответ контрольного домена.
fn dns_probe_response_is_valid(query: &[u8], response: &[u8]) -> bool {
    dns_response_is_valid(query, response)
        && response[3] & 0x0f == 0
        && !parse_dns_a_answers(response).is_empty()
}

/// Переслать сырой DNS-запрос: локальные домены -> роутер, остальное -> DoH.
/// Фактический результат обновляет наблюдаемое здоровье forwarding.
async fn forward_query(
    client: &reqwest::Client,
    provider: &DohProvider,
    query: &[u8],
    gateway: Option<IpAddr>,
    forwarding_health: &ProxyForwardingHealth,
) -> Option<Vec<u8>> {
    let name = parse_dns_question_name(query).unwrap_or_default();
    if is_local_domain(&name)
        && let Some(gw) = gateway
    {
        let response = forward_to_gateway(query, gw).await;
        forwarding_health.record_gateway(response.is_some());
        return response;
    }
    let response = forward_to_doh(client, provider, query).await;
    forwarding_health.record_doh(response.is_some());
    response
}

/// Переслать сырой запрос на локальный роутер (UDP/53).
async fn forward_to_gateway(query: &[u8], gateway: IpAddr) -> Option<Vec<u8>> {
    let target = SocketAddr::new(gateway, 53);
    let bind = match gateway {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let sock = TokioUdpSocket::bind(bind).await.ok()?;
    sock.send_to(query, target).await.ok()?;
    let mut buf = vec![0u8; 65535];
    let (n, peer) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    if peer.ip() != gateway || !dns_response_is_valid(query, &buf[..n]) {
        return None;
    }
    Some(buf[..n].to_vec())
}

/// Переслать сырой запрос через DoH RFC8484 (`application/dns-message`, POST).
async fn forward_to_doh(
    client: &reqwest::Client,
    provider: &DohProvider,
    query: &[u8],
) -> Option<Vec<u8>> {
    let mut endpoints = vec![provider.endpoint()];
    if let Some(fallback) = provider.fallback()
        && !endpoints.contains(&fallback)
    {
        endpoints.push(fallback);
    }
    for endpoint in &endpoints {
        let resp = client
            .post(endpoint)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .timeout(Duration::from_secs(3))
            .body(query.to_vec())
            .send()
            .await;
        if let Ok(resp) = resp
            && resp.status().is_success()
            && let Ok(bytes) = resp.bytes().await
            && dns_response_is_valid(query, &bytes)
        {
            return Some(bytes.to_vec());
        }
    }
    None
}

/// Доказать forwarding до изменения адаптера или при периодическом наблюдении.
async fn probe_proxy_upstream(
    client: &reqwest::Client,
    provider: &DohProvider,
    gateway: Option<IpAddr>,
) -> UpstreamProbe {
    let Some(query) = build_dns_query("www.google.com", 0x4f44) else {
        return UpstreamProbe {
            doh_ok: false,
            gateway_ok: gateway.is_none(),
        };
    };
    let doh = async {
        forward_to_doh(client, provider, &query)
            .await
            .is_some_and(|response| dns_probe_response_is_valid(&query, &response))
    };
    let gateway_probe = async {
        match gateway {
            Some(gateway) => forward_to_gateway(&query, gateway)
                .await
                .is_some_and(|response| dns_probe_response_is_valid(&query, &response)),
            None => true,
        }
    };
    let (doh_ok, gateway_ok) = tokio::join!(doh, gateway_probe);
    UpstreamProbe { doh_ok, gateway_ok }
}

// ---------------------------------------------------------------------------
// Состояние Smart DNS Guard (оркестрация)
// ---------------------------------------------------------------------------

/// Наблюдаемое здоровье DoH-прокси. `Unknown` не приравнивается к здоровому:
/// адаптер может смотреть на loopback, а фактическое состояние ещё не
/// подтверждено успешным перечислением.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsProxyHealth {
    Healthy,
    /// Listener-ы живы, но forwarding через DoH или gateway не подтверждён
    /// либо фактически завершается ошибкой: это не healthy и не мёртвый proxy.
    Degraded,
    Unhealthy,
    Unknown,
    NotRunning,
}

impl DnsProxyHealth {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
            Self::Unknown => "unknown",
            Self::NotRunning => "not_running",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyHealthTransition {
    Unchanged,
    BecameHealthy,
    BecameDegraded,
    BecameUnhealthy,
    BecameUnknown,
    BecameNotRunning,
}

fn proxy_health_transition(
    previous: DnsProxyHealth,
    current: DnsProxyHealth,
) -> ProxyHealthTransition {
    if previous == current {
        return ProxyHealthTransition::Unchanged;
    }
    match current {
        DnsProxyHealth::Healthy => ProxyHealthTransition::BecameHealthy,
        DnsProxyHealth::Degraded => ProxyHealthTransition::BecameDegraded,
        DnsProxyHealth::Unhealthy => ProxyHealthTransition::BecameUnhealthy,
        DnsProxyHealth::Unknown => ProxyHealthTransition::BecameUnknown,
        DnsProxyHealth::NotRunning => ProxyHealthTransition::BecameNotRunning,
    }
}

/// Ограниченный backoff ремонта proxy и повторного чтения unknown-state:
/// первая попытка немедленная, дальше 2/4/8/16/32 и не чаще раза в минуту.
fn proxy_repair_backoff(failures: u32) -> Duration {
    Duration::from_secs(match failures {
        0 => 0,
        1 => 2,
        2 => 4,
        3 => 8,
        4 => 16,
        5 => 32,
        _ => 60,
    })
}

fn maintenance_due(needed: bool, next_at: Option<Instant>, now: Instant) -> bool {
    needed && next_at.is_none_or(|next| next <= now)
}

/// Запущенный Smart DNS Guard.
pub struct DnsGuard {
    proxy: Option<DohProxy>,
    /// Были ли изменены системные DNS (нужен откат).
    applied: bool,
    /// Стабильная идентичность адаптера, на котором применён guard.
    identity: Option<AdapterIdentity>,
    /// Исходный бэкап отсутствует или повреждён, хотя адаптер на loopback.
    backup_unknown: bool,
    /// Состояние адаптера не подтверждено успешным перечислением либо
    /// происхождение loopback неизвестно; `applied` при этом fail-closed.
    state_unknown: bool,
    /// Валидный бэкап говорит `applied_by_us=false`, но адаптер на loopback.
    loopback_origin_unknown: bool,
    /// Провайдер, на котором реально работает текущий прокси.
    applied_provider: Option<DohProvider>,
    /// Клиент для повторного подъёма прокси, если откат DNS не удался.
    client: Option<reqwest::Client>,
    /// Последний результат диагностики: `None` — ещё не было или сброшен
    /// успешным restore, `Some(false)` — чистая диагностика.
    last_spoofed: Option<bool>,
    last_recommend_doh: Option<bool>,
    /// Последнее здоровье proxy, о котором daemon уже сообщил UI.
    reported_proxy_health: DnsProxyHealth,
    proxy_repair_failures: u32,
    proxy_next_repair_at: Option<Instant>,
    proxy_next_probe_at: Option<Instant>,
    state_refresh_failures: u32,
    state_next_refresh_at: Option<Instant>,
    /// Файл настроек повреждён или недоступен: намерение неизвестно.
    settings_unknown: bool,
    /// Файл настроек не описывает живое состояние guard.
    settings_diverged: bool,
    /// Откат файла после неудачной транзакции не удался; расхождение нельзя
    /// потерять только потому, что эвристика по провайдеру его не видит.
    settings_rollback_failed: bool,
    backup_path: PathBuf,
    settings_path: PathBuf,
}

/// Owned-план применения: после этой фазы ссылки на список адаптеров не нужны,
/// через `.await` и `spawn_blocking` проходят только значения.
struct PreparedApply {
    identity: AdapterIdentity,
    gateway: Option<IpAddr>,
    ipv6_enabled: bool,
    target: DnsTarget,
    backup_to_write: Option<DnsBackup>,
    already_applied: bool,
    target_already_matches: bool,
    suspicious_loopback: bool,
    backup_unknown: bool,
    ipv6_dns_loopback: bool,
}

/// Owned-план восстановления с тем же разделением чтения, плана и применения.
struct PreparedRestore {
    identity: AdapterIdentity,
    backup: DnsBackup,
    target: DnsTarget,
    gateway: Option<IpAddr>,
    ipv6_enabled: bool,
    backup_unknown: bool,
    suspicious_loopback: bool,
    ipv6_dns_loopback: bool,
}

/// Owned-подсказка для перезапуска proxy после ошибки. `ipv6_dns_loopback`
/// равен `None`, когда фактическое состояние IPv6 DNS неизвестно.
struct ProxyHint {
    gateway: Option<IpAddr>,
    ipv6_enabled: bool,
    ipv6_dns_loopback: Option<bool>,
}

/// Ошибка подготовки плана: перечисление адаптеров недоступно отдельно от
/// остальных ошибок, чтобы unknown-состояние не терялось.
enum DnsPrepareError {
    Unknown(DaemonError),
    /// План строился для уже применённого guard: ошибка не должна сбрасывать
    /// состояние в достоверное `applied=false`.
    Applied(DaemonError),
    Failed(DaemonError),
}

impl From<DaemonError> for DnsPrepareError {
    fn from(error: DaemonError) -> Self {
        Self::Failed(error)
    }
}

fn suspicious_loopback_error(action: &str) -> DaemonError {
    DaemonError::Windows(format!(
        "DNS Guard: релевантный адаптер уже использует loopback DNS, но его происхождение или идентичность неизвестны; исходный backup сохранён, {action} запрещён до ручной проверки или исправления DNS"
    ))
}

fn write_backup_file(path: &Path, backup: &DnsBackup) -> Result<()> {
    validate_backup(backup).map_err(DaemonError::Windows)?;
    let raw = serde_json::to_vec_pretty(backup)?;
    crate::atomic_write::write(path, &raw)?;
    // Успех записи доказывается перечитыванием и семантической валидацией,
    // а не только возвратом atomic rename.
    match load_backup_file(path) {
        BackupLoad::Loaded(actual) if actual == *backup => Ok(()),
        BackupLoad::Loaded(_) => Err(DaemonError::Windows(
            "dns_backup.json readback does not match the written backup".into(),
        )),
        BackupLoad::Missing => Err(DaemonError::Windows(
            "dns_backup.json disappeared after writing".into(),
        )),
        BackupLoad::Corrupt(error) => Err(DaemonError::Windows(format!(
            "dns_backup.json readback is corrupt: {error}"
        ))),
    }
}

fn identities_conflict(left: &AdapterIdentity, right: &AdapterIdentity) -> bool {
    let guid_conflict = match (
        left.guid.as_deref().and_then(normalize_guid),
        right.guid.as_deref().and_then(normalize_guid),
    ) {
        (Some(left), Some(right)) => left != right,
        _ => false,
    };
    let luid_conflict = match (
        left.luid.as_deref().and_then(normalize_luid),
        right.luid.as_deref().and_then(normalize_luid),
    ) {
        (Some(left), Some(right)) => left != right,
        _ => false,
    };
    guid_conflict || luid_conflict
}

fn merged_identity(snapshot: &AdapterSnapshot, hint: Option<&AdapterIdentity>) -> AdapterIdentity {
    AdapterIdentity {
        name: snapshot.name.clone(),
        guid: snapshot
            .guid
            .clone()
            .or_else(|| hint.and_then(|identity| identity.guid.clone())),
        luid: snapshot
            .luid
            .clone()
            .or_else(|| hint.and_then(|identity| identity.luid.clone())),
    }
}

fn snapshot_for_identity(
    snapshots: &[AdapterSnapshot],
    identity: &AdapterIdentity,
) -> Result<AdapterSnapshot> {
    let index = find_adapter_index(snapshots, identity, false).ok_or_else(|| {
        DaemonError::Windows(format!(
            "сетевой адаптер DNS Guard не найден по стабильному идентификатору: name={:?} guid={:?} luid={:?}",
            identity.name, identity.guid, identity.luid
        ))
    })?;
    snapshots
        .get(index)
        .cloned()
        .ok_or_else(|| DaemonError::Windows("adapter snapshot disappeared during selection".into()))
}

/// Фаза чтения и плана для apply. Бэкап здесь только вычисляется: запись
/// выполняется после успешного старта прокси, но до изменения адаптера.
fn prepare_apply(
    backup_path: &Path,
    confirmed_applied: bool,
    identity: Option<&AdapterIdentity>,
) -> std::result::Result<PreparedApply, DnsPrepareError> {
    let backup_load = load_backup_file(backup_path);
    let snapshots = adapter_snapshots().map_err(DnsPrepareError::Unknown)?;
    let assessment = assess_relevant_loopback(&snapshots, &backup_load, identity);
    let relevant_snapshot = assessment
        .relevant_index
        .and_then(|index| snapshots.get(index));
    let decision = apply_loopback_decision(
        &backup_load,
        relevant_snapshot.is_some(),
        assessment.ambiguous,
        confirmed_applied,
    );
    if decision == ApplyLoopbackDecision::SuspiciousLoopback {
        let snapshot = relevant_snapshot.cloned().ok_or_else(|| {
            DnsPrepareError::Failed(DaemonError::Windows(
                "подозрительный loopback DNS исчез во время подготовки apply".into(),
            ))
        })?;
        let target = apply_target_for_snapshot(&snapshot);
        return Ok(PreparedApply {
            identity: merged_identity(&snapshot, identity),
            gateway: snapshot.gateway,
            ipv6_enabled: snapshot.ipv6_enabled,
            target_already_matches: dns_target_matches(&snapshot, &target),
            target,
            backup_to_write: None,
            already_applied: false,
            suspicious_loopback: true,
            backup_unknown: false,
            ipv6_dns_loopback: snapshot.dns_v6.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)),
        });
    }
    let already_applied = decision == ApplyLoopbackDecision::AlreadyApplied;

    let (snapshot, backup_to_write) = if already_applied {
        let backup_identity = match &backup_load {
            BackupLoad::Loaded(backup) => Some(backup.identity()),
            BackupLoad::Missing | BackupLoad::Corrupt(_) => None,
        };
        if let (Some(current), Some(saved)) = (identity, backup_identity.as_ref())
            && identities_conflict(current, saved)
        {
            return Err(DnsPrepareError::Applied(DaemonError::Windows(
                "идентичность адаптера DNS Guard конфликтует с dns_backup.json".into(),
            )));
        }
        let hint = identity
            .cloned()
            .filter(|identity| !identity.is_empty())
            .or_else(|| backup_identity.filter(|identity| !identity.is_empty()))
            .or_else(|| relevant_snapshot.map(AdapterSnapshot::identity));
        let snapshot = match hint.as_ref() {
            Some(hint) => {
                snapshot_for_identity(&snapshots, hint).map_err(DnsPrepareError::Applied)?
            }
            None => relevant_snapshot.cloned().ok_or_else(|| {
                DnsPrepareError::Applied(DaemonError::Windows(
                    "DNS Guard помечен применённым, но адаптер на loopback не найден".into(),
                ))
            })?,
        };
        let backup_to_write = match &backup_load {
            BackupLoad::Loaded(backup) if backup.applied_by_us => None,
            BackupLoad::Loaded(backup) => {
                // Guard уже применён в памяти, а флаг в файле потерян:
                // сохраняем исходные серверы и только восстанавливаем флаг,
                // а не заменяем бэкап repair-планом на автоматический DNS.
                let mut backup = backup.clone();
                backup.applied_by_us = true;
                if backup.adapter.trim().is_empty() {
                    backup.adapter = snapshot.name.clone();
                }
                if backup.guid.is_none() {
                    backup.guid = snapshot.guid.clone();
                }
                if backup.luid.is_none() {
                    backup.luid = snapshot.luid.clone();
                }
                Some(backup)
            }
            BackupLoad::Missing | BackupLoad::Corrupt(_) => {
                Some(repair_backup_from_snapshot(&snapshot))
            }
        };
        (snapshot, backup_to_write)
    } else {
        let active_candidates = active_candidate_indices(&snapshots);
        let snapshot = match active_candidates.as_slice() {
            [index] => snapshots.get(*index).cloned().ok_or_else(|| {
                DnsPrepareError::Failed(DaemonError::Windows(
                    "активный адаптер DNS Guard исчез во время выбора".into(),
                ))
            })?,
            [] => {
                return Err(DnsPrepareError::Failed(DaemonError::Windows(
                    "активный сетевой адаптер для DNS Guard не найден".into(),
                )));
            }
            _ => {
                return Err(DnsPrepareError::Failed(DaemonError::Windows(
                    "несколько активных адаптеров одного уровня: DNS Guard не может доказать, какой из них основной; состояние unsupported до отключения лишнего адаптера или ручной настройки".into(),
                )));
            }
        };
        let mut backup = backup_from_snapshot(&snapshot)
            .map_err(DaemonError::Windows)
            .map_err(DnsPrepareError::Failed)?;
        backup.applied_by_us = true;
        (snapshot, Some(backup))
    };

    let backup_unknown =
        already_applied && matches!(backup_load, BackupLoad::Missing | BackupLoad::Corrupt(_));
    let target = apply_target_for_snapshot(&snapshot);
    Ok(PreparedApply {
        identity: merged_identity(&snapshot, identity),
        gateway: snapshot.gateway,
        ipv6_enabled: snapshot.ipv6_enabled,
        target_already_matches: dns_target_matches(&snapshot, &target),
        target,
        backup_to_write,
        already_applied,
        suspicious_loopback: false,
        backup_unknown,
        ipv6_dns_loopback: snapshot.dns_v6.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)),
    })
}

/// Фаза чтения и плана для restore. При отсутствующем или повреждённом
/// бэкапе восстановительный план строится для того же адаптера на loopback
/// и ведёт на автоматический DNS, а не на другой активный адаптер.
fn prepare_restore(
    backup_path: &Path,
    confirmed_applied: bool,
    identity: Option<&AdapterIdentity>,
) -> std::result::Result<PreparedRestore, DnsPrepareError> {
    let backup_load = load_backup_file(backup_path);
    let snapshots = adapter_snapshots().map_err(DnsPrepareError::Unknown)?;
    let assessment = assess_relevant_loopback(&snapshots, &backup_load, identity);
    let relevant_snapshot = assessment
        .relevant_index
        .and_then(|index| snapshots.get(index));
    if apply_loopback_decision(
        &backup_load,
        relevant_snapshot.is_some(),
        assessment.ambiguous,
        confirmed_applied,
    ) == ApplyLoopbackDecision::SuspiciousLoopback
    {
        let snapshot = relevant_snapshot.cloned().ok_or_else(|| {
            DnsPrepareError::Failed(DaemonError::Windows(
                "подозрительный loopback DNS исчез во время подготовки restore".into(),
            ))
        })?;
        let backup = match backup_load {
            BackupLoad::Loaded(backup) => backup,
            BackupLoad::Missing | BackupLoad::Corrupt(_) => {
                return Err(DnsPrepareError::Failed(DaemonError::Windows(
                    "подозрительный loopback DNS без валидного dns_backup.json".into(),
                )));
            }
        };
        let target = restore_target_for_backup(&backup, &snapshot);
        return Ok(PreparedRestore {
            identity: merged_identity(&snapshot, identity),
            backup,
            target,
            gateway: snapshot.gateway,
            ipv6_enabled: snapshot.ipv6_enabled,
            backup_unknown: false,
            suspicious_loopback: true,
            ipv6_dns_loopback: snapshot.dns_v6.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)),
        });
    }
    let (snapshot, backup, backup_unknown) = match backup_load {
        BackupLoad::Loaded(backup) => {
            let backup_identity = backup.identity();
            if let Some(current) = identity
                && identities_conflict(current, &backup_identity)
            {
                return Err(DaemonError::Windows(
                    "идентичность адаптера DNS Guard конфликтует с dns_backup.json".into(),
                )
                .into());
            }
            let hint = identity
                .filter(|identity| identity.has_stable_id())
                .cloned()
                .or_else(|| {
                    backup_identity
                        .has_stable_id()
                        .then_some(backup_identity.clone())
                })
                .or_else(|| identity.cloned().filter(|identity| !identity.is_empty()))
                .or_else(|| (!backup_identity.is_empty()).then_some(backup_identity));
            let snapshot = match hint.as_ref() {
                Some(hint) => {
                    snapshot_for_identity(&snapshots, hint).map_err(DnsPrepareError::Failed)?
                }
                None => relevant_snapshot.cloned().ok_or_else(|| {
                    DnsPrepareError::Failed(DaemonError::Windows(
                        "DNS Guard помечен применённым, но адаптер на loopback не найден".into(),
                    ))
                })?,
            };
            (snapshot, backup, false)
        }
        BackupLoad::Missing | BackupLoad::Corrupt(_) => {
            let snapshot = match identity.filter(|identity| !identity.is_empty()) {
                Some(hint) => {
                    snapshot_for_identity(&snapshots, hint).map_err(DnsPrepareError::Failed)?
                }
                None => relevant_snapshot.cloned().ok_or_else(|| {
                    DnsPrepareError::Failed(DaemonError::Windows(
                        "dns_backup.json отсутствует или повреждён, а адаптер на loopback не найден"
                            .into(),
                    ))
                })?,
            };
            let backup = repair_backup_from_snapshot(&snapshot);
            (snapshot, backup, true)
        }
    };
    let target = restore_target_for_backup(&backup, &snapshot);
    Ok(PreparedRestore {
        identity: merged_identity(&snapshot, identity),
        backup,
        target,
        gateway: snapshot.gateway,
        ipv6_enabled: snapshot.ipv6_enabled,
        backup_unknown,
        suspicious_loopback: false,
        ipv6_dns_loopback: snapshot.dns_v6.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)),
    })
}

impl DnsGuard {
    /// Создать, не запуская.
    ///
    /// Стартовое состояние определяется не только файлом. Ошибка
    /// перечисления адаптеров и валидный `applied_by_us=false` при loopback
    /// дают fail-closed unknown, а не достоверное `applied=false`.
    pub fn new() -> Result<Self> {
        let dir = paths::data_dir()?;
        let backup_path = dir.join("dns_backup.json");
        let backup_load = load_backup_file(&backup_path);
        let snapshots = match adapter_snapshots() {
            Ok(snapshots) => Some(snapshots),
            Err(error) => {
                tracing::warn!(error = %error, "Smart DNS Guard: adapter enumeration failed at startup; DNS state remains unknown");
                None
            }
        };
        let startup = startup_dns_state(&backup_load, snapshots.as_deref(), None);
        let settings_path = dir.join("dns_guard.json");
        let settings_unknown = matches!(
            load_settings_file(&settings_path),
            DnsGuardSettingsLoad::Corrupt(_)
        );
        Ok(Self {
            proxy: None,
            applied: startup.applied,
            identity: startup.identity,
            backup_unknown: startup.backup_unknown,
            state_unknown: startup.state_unknown,
            loopback_origin_unknown: startup.loopback_origin_unknown,
            applied_provider: None,
            client: None,
            last_spoofed: None,
            last_recommend_doh: None,
            reported_proxy_health: DnsProxyHealth::NotRunning,
            proxy_repair_failures: 0,
            proxy_next_repair_at: None,
            proxy_next_probe_at: None,
            state_refresh_failures: 0,
            state_next_refresh_at: None,
            settings_unknown,
            settings_diverged: settings_unknown,
            settings_rollback_failed: false,
            backup_path,
            settings_path,
        })
    }

    pub fn load_settings_state(&self) -> DnsGuardSettingsLoad {
        load_settings_file(&self.settings_path)
    }

    /// Загрузить настройки: отсутствующий файл — первый запуск, повреждённый
    /// файл — ошибка unknown, а не значения по умолчанию.
    pub fn load_settings(&self) -> Result<DnsGuardSettings> {
        match self.load_settings_state() {
            DnsGuardSettingsLoad::Missing => Ok(DnsGuardSettings::default()),
            DnsGuardSettingsLoad::Loaded(settings) => Ok(settings),
            DnsGuardSettingsLoad::Corrupt(error) => Err(DaemonError::Windows(format!(
                "DNS Guard settings are corrupt or unreadable: {error}"
            ))),
        }
    }

    /// Сохранить настройки и доказать запись перечитыванием файла.
    pub fn save_settings(&self, settings: &DnsGuardSettings) -> Result<()> {
        settings.validate().map_err(DaemonError::Windows)?;
        let raw = serde_json::to_vec_pretty(settings)?;
        crate::atomic_write::write(&self.settings_path, &raw)?;
        match load_settings_file(&self.settings_path) {
            DnsGuardSettingsLoad::Loaded(actual)
                if serde_json::to_value(&actual)? == serde_json::to_value(settings)? =>
            {
                Ok(())
            }
            DnsGuardSettingsLoad::Loaded(_) => Err(DaemonError::Windows(
                "dns_guard.json readback does not match the written settings".into(),
            )),
            DnsGuardSettingsLoad::Missing => Err(DaemonError::Windows(
                "dns_guard.json disappeared after writing".into(),
            )),
            DnsGuardSettingsLoad::Corrupt(error) => Err(DaemonError::Windows(format!(
                "dns_guard.json readback is corrupt: {error}"
            ))),
        }
    }

    /// Вернуть прежнее состояние файла настроек после неудачной транзакции.
    /// Повреждённый прежний файл не перезаписываем default-значениями.
    pub fn restore_settings_state(&self, state: &DnsGuardSettingsLoad) -> Result<()> {
        match state {
            DnsGuardSettingsLoad::Missing => match std::fs::remove_file(&self.settings_path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error.into()),
            },
            DnsGuardSettingsLoad::Loaded(settings) => self.save_settings(settings),
            DnsGuardSettingsLoad::Corrupt(_) => Ok(()),
        }
    }

    /// Диагностика + (по режиму) включение защиты. Перед запуском winws2 /
    /// автотестом стратегий вызывать [`flush_cache`].
    pub async fn diagnose_and_maybe_apply(
        &mut self,
        client: &reqwest::Client,
    ) -> Result<(DnsDiagnosis, bool)> {
        // Сначала фактические адаптеры, backup и файл настроек, только потом
        // намерение из файла: кэш не доказывает, что DNS всё ещё наш или
        // всё ещё чистый, а corrupt settings не должны прятаться за прежним
        // healthy/applied состоянием.
        if let Err(error) = self.reconcile_state().await {
            self.restart_proxy_with_hint(None).await;
            return Err(error);
        }
        let settings = self.load_settings()?;
        // Выключенный режим обязан снять уже применённую защиту до диагностики:
        // иначе системный lookup пойдёт через наш прокси и покажет ложную картину.
        if settings.mode == DnsGuardMode::Off && (self.applied || self.state_unknown) {
            self.restore().await?;
        }
        // Чистим кэш перед любым запуском.
        flush_cache();
        // Диагностика через собственный proxy или suspicious loopback не
        // измеряет провайдера и не должна затирать прежний verdict clean.
        let measurement_valid =
            !self.applied && !self.state_unknown && !self.loopback_origin_unknown;
        let mut diagnosis = diagnose(client, &settings.provider).await;
        if measurement_valid {
            self.record_diagnosis(&diagnosis);
        } else {
            diagnosis.spoofed = None;
            diagnosis.recommend_doh = None;
        }

        let should_apply = match settings.mode {
            DnsGuardMode::Off => false,
            DnsGuardMode::Always => true,
            DnsGuardMode::Auto => diagnosis.spoofed == Some(true) && settings.user_consent,
        };

        if should_apply
            || ((self.applied || self.state_unknown) && settings.mode != DnsGuardMode::Off)
        {
            // Уже применённая защита обновляется даже если диагностика через
            // собственный прокси подмены больше не видит. Но если unknown
            // после повторного перечисления окажется неприменённым guard,
            // это не даёт права на первое включение без режима/согласия.
            if should_apply {
                self.apply_doh(client, &settings.provider).await?;
            } else {
                self.apply_existing_doh(client, &settings.provider).await?;
            }
            Ok((diagnosis, self.is_applied()))
        } else {
            Ok((diagnosis, false))
        }
    }

    /// Включена ли защита сейчас или её состояние ещё fail-closed unknown.
    pub fn is_applied(&self) -> bool {
        self.applied || self.state_unknown
    }

    /// Не подтверждено ли фактическое состояние адаптера.
    pub fn is_state_unknown(&self) -> bool {
        self.state_unknown
    }

    /// Использует ли адаптер loopback при валидном `applied_by_us=false`.
    pub fn loopback_origin_unknown(&self) -> bool {
        self.loopback_origin_unknown
    }

    /// Исходный backup отсутствует или повреждён: repair/restore ведёт на
    /// автоматический DNS/DHCP, а не на прежние статические серверы.
    pub fn backup_unknown(&self) -> bool {
        self.backup_unknown
    }

    pub fn settings_unknown(&self) -> bool {
        self.settings_unknown
    }

    /// Файл настроек и живое состояние разошлись: UI не должен показывать
    /// форму как описание реально работающей защиты.
    pub fn settings_diverged(&self) -> bool {
        self.settings_diverged || self.settings_rollback_failed
    }

    pub fn mark_settings_rollback_failed(&mut self) {
        self.settings_rollback_failed = true;
    }

    /// Успешная запись файла сама по себе не доказывает, что файл описывает
    /// живое состояние: расхождение пересчитывается из фактической загрузки
    /// и текущего applied/provider, а не стирается вручную.
    pub fn note_settings_transaction_succeeded(&mut self, load: &DnsGuardSettingsLoad) {
        self.settings_rollback_failed = false;
        self.update_settings_divergence(load);
    }

    pub(crate) fn update_settings_divergence(&mut self, load: &DnsGuardSettingsLoad) {
        let (unknown, diverged) = settings_state_divergence(
            load,
            self.is_applied(),
            self.applied,
            self.applied_provider.as_ref(),
        );
        self.settings_unknown = unknown;
        self.settings_diverged = diverged;
    }

    pub fn last_spoofed(&self) -> Option<bool> {
        self.last_spoofed
    }

    pub fn last_recommend_doh(&self) -> Option<bool> {
        self.last_recommend_doh
    }

    pub fn record_diagnosis(&mut self, diagnosis: &DnsDiagnosis) {
        // Unknown-диагностика не является чистой и не затирает прежний
        // доказанный вердикт; его снимают только Some(false) или фактический
        // restore применённого guard.
        if diagnosis.spoofed.is_some() {
            self.last_spoofed = diagnosis.spoofed;
            self.last_recommend_doh = diagnosis.recommend_doh;
        }
    }

    pub fn clear_diagnosis(&mut self) {
        self.last_spoofed = None;
        self.last_recommend_doh = None;
    }

    /// Фактическое здоровье proxy прямо сейчас, без кэша reported-state.
    /// Живые listener-ы без доказанного forwarding — degraded, не healthy.
    pub fn proxy_health(&self) -> DnsProxyHealth {
        if !self.applied && !self.state_unknown {
            return DnsProxyHealth::NotRunning;
        }
        match self.proxy.as_ref() {
            Some(proxy) if proxy.is_alive() && proxy.forwarding_healthy() => {
                DnsProxyHealth::Healthy
            }
            Some(proxy) if proxy.is_alive() => DnsProxyHealth::Degraded,
            Some(_) => DnsProxyHealth::Unhealthy,
            None if self.state_unknown => DnsProxyHealth::Unknown,
            None => DnsProxyHealth::Unhealthy,
        }
    }

    pub fn note_proxy_health_reported(&mut self) {
        self.reported_proxy_health = self.proxy_health();
    }

    /// Установить новый proxy или обновить существующий уже доказанным
    /// provider/gateway, не перепривязывая порт 53.
    async fn install_or_update_proxy(
        &mut self,
        started_proxy: Option<DohProxy>,
        provider: &DohProvider,
        gateway: Option<IpAddr>,
        probe: UpstreamProbe,
    ) {
        if let Some(proxy) = started_proxy {
            proxy.mark_upstream_probe(probe);
            self.proxy = Some(proxy);
        } else if let Some(proxy) = &self.proxy {
            proxy.set_provider(provider.clone()).await;
            proxy.set_gateway(gateway).await;
            proxy.mark_upstream_probe(probe);
        }
        self.proxy_next_probe_at = Some(Instant::now() + Duration::from_secs(60));
    }

    /// Сверить кэш с адаптерами, backup и настройками по запросу UI/daemon.
    ///
    /// Сверка идёт и для достоверного состояния: иначе ручная смена DNS,
    /// исчезновение адаптера или подмена файлов навсегда остались бы за
    /// прежним healthy/applied=false. Достоверное состояние maintain
    /// перепроверяет раз в 15 секунд, unknown — с ограниченным backoff.
    pub async fn refresh_state_for_query(&mut self) -> bool {
        // Событие отправляем только при материальном изменении: иначе
        // GetDnsGuard -> event -> UI refresh -> GetDnsGuard зациклился бы
        // на неизменном suspicious/unknown состоянии. Диагностику здесь не
        // сбрасываем: разрешение unknown в not-applied после spoofed-
        // диагностики должно сохранить рекомендацию включить DoH.
        let before = (
            self.applied,
            self.state_unknown,
            self.loopback_origin_unknown,
            self.backup_unknown,
            self.identity.clone(),
            self.proxy_health(),
            self.settings_unknown,
            self.settings_diverged(),
        );
        match self.reconcile_state().await {
            Ok(()) if self.state_unknown => {
                self.state_refresh_failures = self.state_refresh_failures.saturating_add(1);
                self.state_next_refresh_at =
                    Some(Instant::now() + proxy_repair_backoff(self.state_refresh_failures));
            }
            Ok(()) => {
                self.state_refresh_failures = 0;
                self.state_next_refresh_at = Some(Instant::now() + Duration::from_secs(15));
            }
            // Ошибка reconciliation сама перевела состояние в unknown и
            // запланировала повтор с backoff; второй раз счётчик не двигаем.
            Err(_) => {}
        }
        let after = (
            self.applied,
            self.state_unknown,
            self.loopback_origin_unknown,
            self.backup_unknown,
            self.identity.clone(),
            self.proxy_health(),
            self.settings_unknown,
            self.settings_diverged(),
        );
        before != after
    }

    /// Периодическое наблюдение после apply: здоровый proxy не трогаем,
    /// unhealthy/unknown ремонтируем через существующий `ensure_listeners`
    /// внутри restart-пути с backoff, unknown-state перечитываем отдельно.
    /// Возвращает `true`, если daemon должен отправить UI новое состояние.
    pub async fn maintain_proxy_health(&mut self) -> bool {
        let initial_health = self.proxy_health();
        let mut changed = proxy_health_transition(self.reported_proxy_health, initial_health)
            != ProxyHealthTransition::Unchanged;
        // Сначала фактические адаптеры и файлы, только потом решения по кэшу:
        // выключенный guard тоже может оказаться на ручном loopback, а
        // включённый — без адаптера, backup или прежнего DNS.
        if maintenance_due(true, self.state_next_refresh_at, Instant::now()) {
            changed |= self.refresh_state_for_query().await;
        }
        if !self.is_applied() {
            let had_proxy = self.proxy.is_some();
            if let Some(proxy) = self.proxy.take() {
                proxy.stop().await;
            }
            self.reported_proxy_health = DnsProxyHealth::NotRunning;
            self.proxy_repair_failures = 0;
            self.proxy_next_repair_at = None;
            self.proxy_next_probe_at = None;
            return changed || had_proxy;
        }

        if maintenance_due(
            self.state_unknown,
            self.state_next_refresh_at,
            Instant::now(),
        ) {
            changed |= self.refresh_state_for_query().await;
            if !self.is_applied() {
                self.reported_proxy_health = DnsProxyHealth::NotRunning;
                self.proxy_repair_failures = 0;
                self.proxy_next_repair_at = None;
                self.proxy_next_probe_at = None;
                self.state_refresh_failures = 0;
                self.state_next_refresh_at = None;
                return true;
            }
            if self.state_unknown {
                self.state_refresh_failures = self.state_refresh_failures.saturating_add(1);
                self.state_next_refresh_at =
                    Some(Instant::now() + proxy_repair_backoff(self.state_refresh_failures));
            } else {
                self.state_refresh_failures = 0;
                self.state_next_refresh_at = None;
            }
        }

        let current_health = self.proxy_health();
        let now = Instant::now();
        let repair_attempted = maintenance_due(
            matches!(
                current_health,
                DnsProxyHealth::Degraded | DnsProxyHealth::Unhealthy | DnsProxyHealth::Unknown
            ) && may_start_new_proxy(self.loopback_origin_unknown, self.proxy.is_some()),
            self.proxy_next_repair_at,
            now,
        );
        // Degraded/unhealthy/unknown ремонтируются restart-путём с probe;
        // healthy периодически доказывается заново, а не считается вечным.
        let probe_attempted = if repair_attempted {
            self.restart_proxy_with_hint(None).await;
            true
        } else if current_health == DnsProxyHealth::Healthy
            && maintenance_due(true, self.proxy_next_probe_at, now)
        {
            if let Some(proxy) = self.proxy.as_ref() {
                proxy.probe_upstream().await;
            }
            true
        } else {
            false
        };
        let after_health = self.proxy_health();
        if after_health == DnsProxyHealth::Healthy {
            self.proxy_repair_failures = 0;
            self.proxy_next_repair_at = None;
            if probe_attempted || self.proxy_next_probe_at.is_none() {
                self.proxy_next_probe_at = Some(Instant::now() + Duration::from_secs(60));
            }
        } else if probe_attempted {
            self.proxy_repair_failures = self.proxy_repair_failures.saturating_add(1);
            let next = Instant::now() + proxy_repair_backoff(self.proxy_repair_failures);
            self.proxy_next_repair_at = Some(next);
            self.proxy_next_probe_at = Some(next);
        }
        changed |= after_health != self.reported_proxy_health;
        self.reported_proxy_health = after_health;
        changed
    }

    fn adopt_startup_state(&mut self, state: StartupDnsState) {
        self.applied = state.applied;
        self.identity = state.identity;
        self.backup_unknown = state.backup_unknown;
        self.state_unknown = state.state_unknown;
        self.loopback_origin_unknown = state.loopback_origin_unknown;
    }

    /// Единственный механизм сверки кэша с фактическими адаптерами, backup
    /// и настройками. Ошибка перечисления всегда оставляет fail-closed
    /// unknown и возвращается вызывающему; достоверный not-applied
    /// останавливает proxy, но не стирает диагностику и не прячет
    /// повреждённый backup.
    async fn reconcile_state(&mut self) -> Result<()> {
        let backup_path = self.backup_path.clone();
        let settings_path = self.settings_path.clone();
        let refreshed = tokio::task::spawn_blocking(move || {
            let backup_load = load_backup_file(&backup_path);
            let settings_load = load_settings_file(&settings_path);
            let snapshots = adapter_snapshots().map_err(|error| error.to_string());
            (backup_load, settings_load, snapshots)
        })
        .await;
        let (backup_load, settings_load, snapshots) = match refreshed {
            Ok(refreshed) => refreshed,
            Err(error) => {
                // JoinError не оставляет прежний applied/healthy/settings
                // кэш достоверным: фактическое состояние не прочитано,
                // поэтому guard fail-closed unknown, настройки unknown/
                // diverged, а повтор запланирован с ограниченным backoff.
                self.applied = true;
                self.state_unknown = true;
                self.settings_unknown = true;
                self.settings_diverged = true;
                self.state_refresh_failures = self.state_refresh_failures.saturating_add(1);
                self.state_next_refresh_at =
                    Some(Instant::now() + proxy_repair_backoff(self.state_refresh_failures));
                return Err(DaemonError::Windows(format!(
                    "DNS guard state refresh task: {error}"
                )));
            }
        };
        let current_identity = self.identity.clone();
        let was_confirmed_applied =
            self.applied && !self.state_unknown && !self.loopback_origin_unknown;
        let was_loopback_origin_unknown = self.loopback_origin_unknown;
        match snapshots {
            Ok(snapshots) => {
                let state = reconciled_dns_state(
                    &backup_load,
                    Some(&snapshots),
                    current_identity.as_ref(),
                    was_confirmed_applied,
                    was_loopback_origin_unknown,
                );
                self.adopt_startup_state(state);
                self.update_settings_divergence(&settings_load);
                if !self.applied {
                    if let Some(proxy) = self.proxy.take() {
                        proxy.stop().await;
                    }
                    self.applied_provider = None;
                }
                Ok(())
            }
            Err(error) => {
                let state = reconciled_dns_state(
                    &backup_load,
                    None,
                    current_identity.as_ref(),
                    was_confirmed_applied,
                    was_loopback_origin_unknown,
                );
                self.adopt_startup_state(state);
                self.update_settings_divergence(&settings_load);
                self.state_refresh_failures = self.state_refresh_failures.saturating_add(1);
                self.state_next_refresh_at =
                    Some(Instant::now() + proxy_repair_backoff(self.state_refresh_failures));
                Err(DaemonError::Windows(error))
            }
        }
    }

    /// Включить DoH-прокси и перевести адаптер на loopback.
    ///
    /// Фазы разделены по владению: сначала owned-снимок и чистый план,
    /// затем старт прокси, запись бэкапа, применение плана и readback.
    /// Ссылки на список адаптеров через `.await` не удерживаются.
    pub async fn apply_doh(
        &mut self,
        client: &reqwest::Client,
        provider: &DohProvider,
    ) -> Result<()> {
        self.apply_doh_inner(client, provider, true).await
    }

    /// Обновить уже применённый или fail-closed unknown guard, не выполняя
    /// первое включение, если повторная проверка покажет `applied=false`.
    pub async fn apply_existing_doh(
        &mut self,
        client: &reqwest::Client,
        provider: &DohProvider,
    ) -> Result<()> {
        self.apply_doh_inner(client, provider, false).await
    }

    async fn apply_doh_inner(
        &mut self,
        client: &reqwest::Client,
        provider: &DohProvider,
        allow_first_apply: bool,
    ) -> Result<()> {
        self.client = Some(client.clone());
        if let Err(error) = self.reconcile_state().await {
            self.applied_provider = Some(provider.clone());
            self.restart_proxy_with_hint(None).await;
            return Err(error);
        }
        if self.loopback_origin_unknown {
            self.restart_proxy_with_hint(None).await;
            return Err(suspicious_loopback_error("обычный apply"));
        }
        if !self.applied && !self.state_unknown {
            // Unknown разрешился в неприменённый guard: proxy от прежнего
            // fail-closed состояния не должен оставаться занятым портом 53
            // при достоверном `applied=false`.
            if let Some(proxy) = self.proxy.take() {
                proxy.stop().await;
            }
            self.identity = None;
            self.applied_provider = None;
            // Разрешение unknown в not-applied не является чистой
            // диагностикой и не снимает прежнюю рекомендацию.
            if !allow_first_apply {
                return Ok(());
            }
        }
        let was_confirmed_applied =
            self.applied && !self.state_unknown && !self.loopback_origin_unknown;
        let backup_path = self.backup_path.clone();
        let identity = self.identity.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            prepare_apply(&backup_path, was_confirmed_applied, identity.as_ref())
        })
        .await;
        let mut prepared = match prepared {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(DnsPrepareError::Unknown(error))) => {
                self.applied = true;
                self.state_unknown = true;
                if was_confirmed_applied {
                    self.restart_proxy_after_failed_restore().await;
                }
                return Err(error);
            }
            Ok(Err(DnsPrepareError::Applied(error))) => {
                self.applied = true;
                self.state_unknown = true;
                self.loopback_origin_unknown = false;
                self.applied_provider = Some(provider.clone());
                self.restart_proxy_after_failed_restore().await;
                return Err(error);
            }
            Ok(Err(DnsPrepareError::Failed(error))) => {
                if was_confirmed_applied {
                    self.state_unknown = true;
                    self.restart_proxy_after_failed_restore().await;
                }
                return Err(error);
            }
            Err(error) => {
                self.applied = true;
                self.state_unknown = true;
                if was_confirmed_applied {
                    self.restart_proxy_after_failed_restore().await;
                }
                return Err(DaemonError::Windows(format!(
                    "DNS guard prepare task: {error}"
                )));
            }
        };
        if prepared.suspicious_loopback {
            self.applied = true;
            self.identity = Some(prepared.identity.clone());
            self.backup_unknown = prepared.backup_unknown;
            self.state_unknown = true;
            self.loopback_origin_unknown = true;
            self.restart_proxy_with_hint(Some(ProxyHint {
                gateway: prepared.gateway,
                ipv6_enabled: prepared.ipv6_enabled,
                ipv6_dns_loopback: Some(prepared.ipv6_dns_loopback),
            }))
            .await;
            return Err(suspicious_loopback_error("обычный apply"));
        }
        if prepared.already_applied {
            self.applied = true;
            self.identity = Some(prepared.identity.clone());
            self.backup_unknown = prepared.backup_unknown;
            self.state_unknown = false;
            self.loopback_origin_unknown = false;
        }
        if !allow_first_apply && !prepared.already_applied {
            // Unknown разрешился в неприменённый guard: вызывающий код не
            // разрешал первое включение, поэтому адаптер и backup не трогаем.
            if let Some(proxy) = self.proxy.take() {
                proxy.stop().await;
            }
            self.applied = false;
            self.identity = None;
            self.backup_unknown = false;
            self.state_unknown = false;
            self.loopback_origin_unknown = false;
            self.applied_provider = None;
            return Ok(());
        }

        let require_ipv6 = prepared.ipv6_enabled || prepared.ipv6_dns_loopback;

        // Существующий proxy никогда не останавливается ради нового bind:
        // недостающие listener-ы добавляются или ремонтируются на месте, а
        // при ошибке прежние рабочие listener-ы остаются обслуживать DNS.
        let mut started_proxy = None;
        if let Some(proxy) = self.proxy.as_mut() {
            if let Err(error) = proxy.ensure_listeners(require_ipv6).await {
                if prepared.already_applied {
                    self.applied = true;
                    self.identity = Some(prepared.identity);
                    self.backup_unknown = prepared.backup_unknown;
                    self.state_unknown = false;
                    self.loopback_origin_unknown = false;
                }
                return Err(error);
            }
        } else {
            // Прокси поднимается до изменения адаптера. При включённом IPv6
            // обязателен и [::1]:53, иначе IPv6 DNS обошёл бы guard или умер.
            match DohProxy::start(
                client.clone(),
                provider.clone(),
                prepared.gateway,
                require_ipv6,
            )
            .await
            {
                Ok(proxy) => started_proxy = Some(proxy),
                Err(error) => {
                    if prepared.already_applied {
                        let hint = ProxyHint {
                            gateway: prepared.gateway,
                            ipv6_enabled: require_ipv6,
                            ipv6_dns_loopback: Some(prepared.ipv6_dns_loopback),
                        };
                        self.applied = true;
                        self.identity = Some(prepared.identity);
                        self.backup_unknown = prepared.backup_unknown;
                        self.state_unknown = false;
                        self.loopback_origin_unknown = false;
                        self.applied_provider = Some(provider.clone());
                        self.restart_proxy_with_hint(Some(hint)).await;
                    }
                    return Err(error);
                }
            }
        }

        // Forwarding доказывается до записи backup и изменения адаптера:
        // живой bind без работающего DoH/gateway не является защитой.
        let probe = probe_proxy_upstream(client, provider, prepared.gateway).await;
        if !probe.is_healthy() {
            let error = DaemonError::Windows(
                "DoH proxy upstream probe failed: forwarding through the selected DoH provider or gateway was not confirmed"
                    .into(),
            );
            if prepared.already_applied {
                if started_proxy.is_some() {
                    // Адаптер уже на loopback: degraded proxy лучше отсутствующего.
                    self.install_or_update_proxy(started_proxy, provider, prepared.gateway, probe)
                        .await;
                    self.applied_provider = Some(provider.clone());
                }
                // Существующий proxy не переключаем на недоказанный provider:
                // прежний forwarding продолжает обслуживать loopback.
                self.applied = true;
                self.identity = Some(prepared.identity);
                self.backup_unknown = prepared.backup_unknown;
                self.state_unknown = false;
                self.loopback_origin_unknown = false;
            } else {
                if let Some(proxy) = started_proxy {
                    proxy.stop().await;
                }
                if let Some(proxy) = self.proxy.take() {
                    proxy.stop().await;
                }
                self.applied = false;
                self.identity = None;
                self.backup_unknown = false;
                self.state_unknown = false;
                self.loopback_origin_unknown = false;
                self.applied_provider = None;
            }
            return Err(error);
        }

        // Уже применённая защита с подтверждённым планом обновляется сменой
        // провайдера без перепривязки порта 53.
        if prepared.already_applied
            && prepared.target_already_matches
            && prepared.backup_to_write.is_none()
        {
            self.install_or_update_proxy(started_proxy, provider, prepared.gateway, probe)
                .await;
            self.applied = true;
            self.identity = Some(prepared.identity);
            self.backup_unknown = prepared.backup_unknown;
            self.state_unknown = false;
            self.loopback_origin_unknown = false;
            self.applied_provider = Some(provider.clone());
            return Ok(());
        }

        // Бэкап пишется после старта прокси, но до изменения адаптера.
        // Уже применённый guard не перезаписывает исходный бэкап loopback;
        // отсутствующий или повреждённый бэкап заменяется repair-бэкапом.
        if let Some(backup) = prepared.backup_to_write.take() {
            let backup_path = self.backup_path.clone();
            let written =
                tokio::task::spawn_blocking(move || write_backup_file(&backup_path, &backup)).await;
            let write_error = match written {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(error),
                Err(error) => Some(DaemonError::Windows(format!(
                    "DNS guard backup task: {error}"
                ))),
            };
            if let Some(error) = write_error {
                if prepared.already_applied {
                    if let Some(proxy) = started_proxy {
                        self.proxy = Some(proxy);
                    } else if let Some(proxy) = &self.proxy {
                        proxy.set_provider(provider.clone()).await;
                    }
                    self.applied = true;
                    self.identity = Some(prepared.identity);
                    self.backup_unknown = prepared.backup_unknown;
                    self.state_unknown = false;
                    self.loopback_origin_unknown = false;
                    self.applied_provider = Some(provider.clone());
                } else {
                    if let Some(proxy) = started_proxy {
                        proxy.stop().await;
                    }
                    if let Some(proxy) = self.proxy.take() {
                        proxy.stop().await;
                    }
                    self.applied = false;
                    self.identity = None;
                    self.backup_unknown = false;
                    self.state_unknown = false;
                    self.loopback_origin_unknown = false;
                    self.applied_provider = None;
                }
                return Err(error);
            }
        }

        // С этого момента guard считается применённым до подтверждённого
        // readback обратного состояния: неизвестный результат применения
        // нельзя превращать в applied=false.
        self.applied = true;
        self.identity = Some(prepared.identity.clone());
        self.backup_unknown = prepared.backup_unknown;
        self.state_unknown = false;
        self.loopback_origin_unknown = false;
        let apply_identity = prepared.identity.clone();
        let apply_target = prepared.target.clone();
        let target_already_matches = prepared.target_already_matches;
        let apply_result = tokio::task::spawn_blocking(move || -> Result<AdapterSnapshot> {
            if target_already_matches {
                let snapshot = read_adapter_snapshot(&apply_identity)?;
                if dns_target_matches(&snapshot, &apply_target) {
                    return Ok(snapshot);
                }
            }
            set_adapter_dns_target(&apply_identity, &apply_target)
        })
        .await;
        let apply_error = match apply_result {
            Ok(Ok(_snapshot)) => None,
            Ok(Err(error)) => Some(error),
            Err(error) => Some(DaemonError::Windows(format!(
                "DNS guard apply task: {error}"
            ))),
        };
        if let Some(error) = apply_error {
            tracing::error!(error = %error, "Smart DNS Guard: DNS apply was not confirmed by readback");
            let actual_identity = prepared.identity.clone();
            let actual = tokio::task::spawn_blocking(move || {
                read_adapter_snapshot(&actual_identity)
                    .map(|snapshot| snapshot.contains_localhost_dns())
            })
            .await;
            let (actual_contains_localhost, actual_unknown) = match actual {
                Ok(Ok(contains_localhost)) => (Some(contains_localhost), false),
                Ok(Err(_)) | Err(_) => (None, true),
            };
            match apply_failure_disposition(prepared.already_applied, actual_contains_localhost) {
                ApplyFailureDisposition::KeepProxyApplied => {
                    self.install_or_update_proxy(started_proxy, provider, prepared.gateway, probe)
                        .await;
                    self.applied = true;
                    self.backup_unknown = prepared.backup_unknown;
                    self.identity = Some(prepared.identity);
                    self.state_unknown = actual_unknown;
                    self.loopback_origin_unknown = false;
                    self.applied_provider = Some(provider.clone());
                }
                ApplyFailureDisposition::StopProxyClearApplied => {
                    if let Some(proxy) = started_proxy {
                        proxy.stop().await;
                    }
                    if let Some(proxy) = self.proxy.take() {
                        proxy.stop().await;
                    }
                    if self.clear_backup_applied_flag().await {
                        self.applied = false;
                        self.identity = None;
                        self.backup_unknown = false;
                        self.state_unknown = false;
                        self.loopback_origin_unknown = false;
                        self.applied_provider = None;
                    } else {
                        self.applied = true;
                        self.backup_unknown = prepared.backup_unknown;
                        self.identity = Some(prepared.identity);
                        self.state_unknown = false;
                        self.loopback_origin_unknown = false;
                    }
                }
            }
            return Err(error);
        }

        let _ = tokio::task::spawn_blocking(flush_cache).await;
        self.install_or_update_proxy(started_proxy, provider, prepared.gateway, probe)
            .await;
        self.applied = true;
        self.identity = Some(prepared.identity);
        self.backup_unknown = prepared.backup_unknown;
        self.state_unknown = false;
        self.loopback_origin_unknown = false;
        self.applied_provider = Some(provider.clone());
        Ok(())
    }

    /// Откат: вернуть DNS из бэкапа, затем выключить прокси.
    ///
    /// Фазы разделены по владению: owned-снимок и план восстановления,
    /// применение плана с readback, запись снятого флага бэкапа и только
    /// после этого остановка прокси. Флаг `applied` снимается лишь после
    /// подтверждённого фактического состояния адаптера: иначе адаптер
    /// остался бы на loopback при остановленном прокси, а повторный откат
    /// уже ничего не делал бы. При неудаче прокси поднимается обратно,
    /// чтобы DNS не умер до повторной попытки.
    pub async fn restore(&mut self) -> Result<()> {
        // No-op возможен только после сверки: прежний applied=false не
        // доказывает, что адаптер не перевели на loopback или backup не
        // подменили, пока daemon работал.
        if let Err(error) = self.reconcile_state().await {
            self.restart_proxy_with_hint(None).await;
            return Err(error);
        }
        if self.loopback_origin_unknown {
            self.restart_proxy_with_hint(None).await;
            return Err(suspicious_loopback_error("restore"));
        }
        if !self.applied {
            if self.backup_unknown {
                // Guard не применён, но backup повреждён: обычный restore
                // ничего не откатывал и не переводил DNS на DHCP, поэтому
                // Ok здесь был бы ложным успехом. Нужен явный repair.
                return Err(DaemonError::Windows(
                    "dns_backup.json повреждён, исходные статические DNS неизвестны; DNS не изменён и автоматический DHCP не выполнялся. Используйте явный сброс повреждённого backup".into(),
                ));
            }
            // Сверка уже остановила proxy. Фактического restore не было,
            // поэтому диагностику не стираем без доказательства.
            return Ok(());
        }
        let was_confirmed_applied = !self.state_unknown && !self.loopback_origin_unknown;
        // Адаптер возвращаем, пока прокси ещё обслуживает loopback: иначе
        // между остановкой прокси и откатом DNS был бы мёртв, а при неудаче
        // отката пришлось бы заново занимать порт 53. Чтение бэкапа, снимок
        // адаптера и применение плана блокирующие, поэтому уходят в
        // spawn_blocking только owned-значениями.
        let backup_path = self.backup_path.clone();
        let identity = self.identity.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            prepare_restore(&backup_path, was_confirmed_applied, identity.as_ref())
        })
        .await;
        let prepared = match prepared {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(DnsPrepareError::Unknown(error))) => {
                tracing::error!(error = %error, "Smart DNS Guard: adapter enumeration failed during DNS restore plan, keeping guard unknown/applied");
                self.applied = true;
                self.state_unknown = true;
                self.restart_proxy_after_failed_restore().await;
                return Err(error);
            }
            Ok(Err(DnsPrepareError::Failed(error) | DnsPrepareError::Applied(error))) => {
                tracing::error!(error = %error, "Smart DNS Guard: DNS restore plan failed, keeping guard applied");
                self.applied = true;
                self.state_unknown = true;
                self.restart_proxy_after_failed_restore().await;
                return Err(error);
            }
            Err(error) => {
                tracing::error!(error = %error, "Smart DNS Guard: DNS restore prepare task failed, keeping guard applied");
                self.applied = true;
                self.state_unknown = true;
                self.restart_proxy_after_failed_restore().await;
                return Err(DaemonError::Windows(format!(
                    "DNS restore prepare task: {error}"
                )));
            }
        };
        if prepared.suspicious_loopback {
            self.applied = true;
            self.identity = Some(prepared.identity.clone());
            self.backup_unknown = prepared.backup_unknown;
            self.state_unknown = true;
            self.loopback_origin_unknown = true;
            self.restart_proxy_with_hint(Some(ProxyHint {
                gateway: prepared.gateway,
                ipv6_enabled: prepared.ipv6_enabled,
                ipv6_dns_loopback: Some(prepared.ipv6_dns_loopback),
            }))
            .await;
            return Err(suspicious_loopback_error("restore"));
        }
        self.identity = Some(prepared.identity.clone());
        self.backup_unknown = prepared.backup_unknown;
        if self.backup_unknown {
            tracing::warn!(
                "Smart DNS Guard: исходный dns_backup.json отсутствует или повреждён; восстановление ведёт на автоматический DNS того же адаптера"
            );
        }
        let PreparedRestore {
            identity,
            mut backup,
            target,
            gateway,
            ipv6_enabled,
            backup_unknown: _,
            suspicious_loopback: _,
            ipv6_dns_loopback,
        } = prepared;
        let restore_path = self.backup_path.clone();
        let restored = tokio::task::spawn_blocking(move || -> Result<()> {
            // Успех здесь означает readback фактического состояния, а не
            // только успешный возврат API, registry или netsh.
            set_adapter_dns_target(&identity, &target)?;
            backup.applied_by_us = false;
            write_backup_file(&restore_path, &backup)?;
            flush_cache();
            Ok(())
        })
        .await;
        match restored {
            Ok(Ok(())) => {
                if let Some(proxy) = self.proxy.take() {
                    proxy.stop().await;
                }
                self.applied = false;
                self.identity = None;
                self.backup_unknown = false;
                self.state_unknown = false;
                self.loopback_origin_unknown = false;
                self.applied_provider = None;
                self.clear_diagnosis();
                Ok(())
            }
            Ok(Err(error)) => {
                tracing::error!(error = %error, "Smart DNS Guard: DNS restore failed, keeping guard applied");
                self.applied = true;
                self.state_unknown = true;
                self.restart_proxy_with_hint(Some(ProxyHint {
                    gateway,
                    ipv6_enabled,
                    ipv6_dns_loopback: Some(ipv6_dns_loopback),
                }))
                .await;
                Err(error)
            }
            Err(error) => {
                tracing::error!(error = %error, "Smart DNS Guard: DNS restore task failed, keeping guard applied");
                self.applied = true;
                self.state_unknown = true;
                self.restart_proxy_with_hint(Some(ProxyHint {
                    gateway,
                    ipv6_enabled,
                    ipv6_dns_loopback: Some(ipv6_dns_loopback),
                }))
                .await;
                Err(DaemonError::Windows(format!("DNS restore task: {error}")))
            }
        }
    }

    /// Явный ремонт повреждённого backup при доказанно неприменённом guard.
    ///
    /// Это не restore: DNS адаптера не меняется, автоматический DHCP не
    /// выполняется, а исходные статические серверы остаются неизвестными.
    /// Удаляется только файл, который при повторной проверке всё ещё
    /// повреждён, и только после подтверждения отсутствия релевантного
    /// loopback на фактических снимках адаптеров.
    pub async fn repair_corrupt_backup(&mut self) -> Result<()> {
        if let Err(error) = self.reconcile_state().await {
            self.restart_proxy_with_hint(None).await;
            return Err(error);
        }
        if self.loopback_origin_unknown {
            self.restart_proxy_with_hint(None).await;
            return Err(suspicious_loopback_error("ремонт повреждённого backup"));
        }
        if self.applied || self.state_unknown {
            return Err(DaemonError::Windows(
                "DNS Guard применён или его состояние неизвестно; сброс повреждённого backup запрещён, используйте откат DNS на автоматический".into(),
            ));
        }
        if !self.backup_unknown {
            return Err(DaemonError::Windows(
                "dns_backup.json не повреждён; ничего не изменено".into(),
            ));
        }
        let backup_path = self.backup_path.clone();
        let identity = self.identity.clone();
        let repaired = tokio::task::spawn_blocking(move || -> Result<()> {
            let backup_load = load_backup_file(&backup_path);
            let snapshots = adapter_snapshots()?;
            let assessment =
                assess_relevant_loopback(&snapshots, &backup_load, identity.as_ref());
            if !corrupt_backup_dismissal_allowed(&backup_load, assessment) {
                return Err(DaemonError::Windows(
                    "фактический DNS или backup изменились при проверке; повреждённый backup не сброшен и DNS не изменён".into(),
                ));
            }
            std::fs::remove_file(&backup_path)?;
            match load_backup_file(&backup_path) {
                BackupLoad::Missing => Ok(()),
                BackupLoad::Loaded(_) => Err(DaemonError::Windows(
                    "dns_backup.json появился заново после сброса; состояние требует повторной проверки".into(),
                )),
                BackupLoad::Corrupt(error) => Err(DaemonError::Windows(format!(
                    "dns_backup.json всё ещё повреждён после сброса: {error}"
                ))),
            }
        })
        .await;
        match repaired {
            Ok(Ok(())) => {
                if let Some(proxy) = self.proxy.take() {
                    proxy.stop().await;
                }
                self.applied = false;
                self.identity = None;
                self.backup_unknown = false;
                self.state_unknown = false;
                self.loopback_origin_unknown = false;
                self.applied_provider = None;
                Ok(())
            }
            Ok(Err(error)) => Err(error),
            Err(error) => Err(DaemonError::Windows(format!(
                "DNS guard backup repair task: {error}"
            ))),
        }
    }

    /// Снимает `applied_by_us` в бэкапе; `false` — флаг остался и guard
    /// по-прежнему считается применённым. Повреждённый файл не
    /// перезаписывается пустым бэкапом: это уничтожило бы следы исходного
    /// состояния и превратило неизвестность в ложное `applied=false`.
    async fn clear_backup_applied_flag(&self) -> bool {
        let backup_path = self.backup_path.clone();
        let identity = self.identity.clone();
        let cleared = tokio::task::spawn_blocking(move || -> Result<()> {
            match load_backup_file(&backup_path) {
                BackupLoad::Missing => Ok(()),
                BackupLoad::Corrupt(error) => Err(DaemonError::Windows(format!(
                    "dns_backup.json is corrupt, refusing to overwrite it: {error}"
                ))),
                BackupLoad::Loaded(mut backup) => {
                    if !backup.applied_by_us {
                        return Ok(());
                    }
                    if let Some(identity) = identity.as_ref()
                        && identities_conflict(identity, &backup.identity())
                    {
                        return Err(DaemonError::Windows(
                            "идентичность адаптера DNS Guard конфликтует с dns_backup.json".into(),
                        ));
                    }
                    backup.applied_by_us = false;
                    write_backup_file(&backup_path, &backup)
                }
            }
        })
        .await;
        match cleared {
            Ok(Ok(())) => true,
            Ok(Err(e)) => {
                tracing::error!(error = %e, "Smart DNS Guard: clearing backup flag failed");
                false
            }
            Err(e) => {
                tracing::error!(error = %e, "Smart DNS Guard: clearing backup flag task failed");
                false
            }
        }
    }

    /// Поднять или отремонтировать прокси после неудачного отката/apply.
    ///
    /// Существующий proxy не останавливается ради нового bind: недостающие
    /// listener-ы добавляются на месте. IPv4-only fallback при отсутствии
    /// proxy разрешён только при подтверждённом отсутствии `::1` в IPv6 DNS.
    async fn restart_proxy_after_failed_restore(&mut self) {
        self.restart_proxy_with_hint(None).await;
    }

    async fn restart_proxy_with_hint(&mut self, hint: Option<ProxyHint>) {
        let hint_gateway = hint.as_ref().and_then(|hint| hint.gateway);
        let hint_ipv6_enabled = hint.as_ref().is_some_and(|hint| hint.ipv6_enabled);
        let hint_ipv6_dns_loopback = hint.as_ref().and_then(|hint| hint.ipv6_dns_loopback);
        let identity = self.identity.clone();
        let snapshot_info = tokio::task::spawn_blocking(move || {
            let snapshots = adapter_snapshots().ok()?;
            let snapshot = match identity.as_ref() {
                Some(identity) => snapshot_for_identity(&snapshots, identity).ok()?,
                // Без identity активный адаптер даёт только gateway/IPv6-подсказку;
                // его identity принимаем ниже лишь при фактическом loopback.
                None => select_active_snapshot(&snapshots).cloned()?,
            };
            Some((
                snapshot.gateway,
                snapshot.ipv6_enabled,
                snapshot.dns_v6.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)),
                snapshot.identity(),
                snapshot.contains_localhost_dns(),
            ))
        })
        .await
        .ok()
        .flatten();
        let (gateway, ipv6_enabled, ipv6_dns_loopback) = match snapshot_info {
            Some((gateway, ipv6_enabled, ipv6_dns_loopback, identity, contains_localhost)) => {
                if self.identity.is_none() && contains_localhost {
                    self.identity = Some(identity);
                }
                (gateway, ipv6_enabled, Some(ipv6_dns_loopback))
            }
            None => {
                self.applied = true;
                self.state_unknown = true;
                (
                    hint_gateway,
                    hint_ipv6_enabled || hint.is_none(),
                    hint_ipv6_dns_loopback,
                )
            }
        };
        let require_ipv6 = ipv6_enabled || ipv6_dns_loopback == Some(true);
        if self.loopback_origin_unknown {
            // Loopback неизвестного происхождения не захватываем: новый proxy
            // на порту 53 не запускается и чужой трафик не перехватывается.
            // Сохраняется только уже существующий proxy, который был нашим до
            // появления неизвестности; его provider при этом не переключаем.
            if may_start_new_proxy(true, self.proxy.is_some())
                && let Some(proxy) = self.proxy.as_mut()
            {
                if let Err(error) = proxy.ensure_listeners(require_ipv6).await {
                    tracing::error!(error = %error, "Smart DNS Guard: existing proxy listener repair failed; existing listeners were kept");
                }
                proxy.set_gateway(gateway).await;
                proxy.probe_upstream().await;
            } else {
                tracing::warn!(
                    "Smart DNS Guard: suspicious loopback is not served; refusing to capture port 53 until its origin is proved"
                );
            }
            return;
        }
        let provider = match self.applied_provider.clone() {
            Some(provider) => provider,
            None => match self.load_settings() {
                Ok(settings) => settings.provider,
                Err(error) => {
                    tracing::error!(error = %error, "Smart DNS Guard: settings unknown, proxy provider cannot be guessed");
                    self.applied = true;
                    self.state_unknown = true;
                    return;
                }
            },
        };
        self.applied_provider = Some(provider.clone());
        if let Some(proxy) = self.proxy.as_mut() {
            match proxy.ensure_listeners(require_ipv6).await {
                Ok(()) => proxy.set_provider(provider).await,
                Err(error) => {
                    tracing::error!(error = %error, "Smart DNS Guard: proxy listener repair failed; existing listeners were kept");
                    proxy.set_provider(provider).await;
                }
            }
            proxy.set_gateway(gateway).await;
            proxy.probe_upstream().await;
            return;
        }
        // После падения daemon клиент мог не сохраниться в памяти, а
        // адаптер уже стоит на loopback: прокси всё равно надо поднять,
        // иначе DNS останется мёртвым до ручного вмешательства.
        let client = match self.client.clone() {
            Some(client) => client,
            None => match reqwest::Client::builder().https_only(true).build() {
                Ok(client) => {
                    self.client = Some(client.clone());
                    client
                }
                Err(error) => {
                    tracing::error!(error = %error, "Smart DNS Guard: http client for proxy restart failed");
                    return;
                }
            },
        };
        match DohProxy::start(client.clone(), provider.clone(), gateway, require_ipv6).await {
            Ok(proxy) => {
                proxy.probe_upstream().await;
                self.proxy = Some(proxy);
            }
            Err(error) => {
                tracing::error!(error = %error, "Smart DNS Guard: proxy restart after failed restore failed");
                if ipv4_proxy_fallback_allowed(require_ipv6, ipv6_dns_loopback) {
                    match DohProxy::start(client, provider, gateway, false).await {
                        Ok(proxy) => {
                            tracing::warn!(
                                "Smart DNS Guard: IPv4-only proxy restarted because IPv6 DNS is confirmed not to use ::1"
                            );
                            proxy.probe_upstream().await;
                            self.proxy = Some(proxy);
                        }
                        Err(error) => {
                            tracing::error!(error = %error, "Smart DNS Guard: IPv4-only proxy restart after failed restore failed")
                        }
                    }
                } else {
                    tracing::error!(
                        "Smart DNS Guard: IPv4-only proxy fallback refused because IPv6 DNS may use ::1"
                    );
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Windows API: DNS cache flush + адаптер
// ---------------------------------------------------------------------------

/// Сбросить кэш DNS-резолвера Windows (`DnsFlushResolverCache`).
pub fn flush_cache() {
    #[cfg(windows)]
    // SAFETY: DnsFlushResolverCache не принимает указателей и только сбрасывает
    // системный кэш DNS-резолвера текущего процесса/службы.
    unsafe {
        windows::core::link!("dnsapi.dll" "system" fn DnsFlushResolverCache() -> i32);
        let _ = DnsFlushResolverCache();
    }
}

/// Owned-снимки всех адаптеров. Системные указатели и ссылки на буфер
/// `GetAdaptersAddresses` за пределы FFI-модуля не выходят. Ошибка
/// перечисления отличима от успешно полученного пустого списка.
#[cfg(windows)]
fn adapter_snapshots() -> Result<Vec<AdapterSnapshot>> {
    win_adapters::adapter_snapshots()
}

/// Не-Windows заглушка: перечисление недоступно, поэтому состояние DNS
/// Guard остаётся unknown, а не превращается в пустой список адаптеров.
#[cfg(not(windows))]
fn adapter_snapshots() -> Result<Vec<AdapterSnapshot>> {
    Err(DaemonError::Windows(
        "доступ к сетевым адаптерам Smart DNS Guard доступен только в Windows".into(),
    ))
}

/// Снимок строго того же адаптера по GUID/LUID, без fallback на другой
/// активный адаптер.
#[cfg(windows)]
fn read_adapter_snapshot(identity: &AdapterIdentity) -> Result<AdapterSnapshot> {
    win_adapters::read_adapter_snapshot(identity)
}

/// Не-Windows заглушка.
#[cfg(not(windows))]
fn read_adapter_snapshot(_identity: &AdapterIdentity) -> Result<AdapterSnapshot> {
    Err(DaemonError::Windows(
        "доступ к сетевым адаптерам Smart DNS Guard доступен только в Windows".into(),
    ))
}

/// Применить чистый план DNS и подтвердить его readback фактического
/// состояния того же адаптера.
#[cfg(windows)]
fn set_adapter_dns_target(
    identity: &AdapterIdentity,
    target: &DnsTarget,
) -> Result<AdapterSnapshot> {
    win_adapters::set_adapter_dns_target(identity, target)
}

/// Не-Windows заглушка.
#[cfg(not(windows))]
fn set_adapter_dns_target(
    _identity: &AdapterIdentity,
    _target: &DnsTarget,
) -> Result<AdapterSnapshot> {
    Err(DaemonError::Windows(
        "доступ к сетевым адаптерам Smart DNS Guard доступен только в Windows".into(),
    ))
}

// Подключается `win_adapters` (WinAPI), см. `win_adapters.rs`.
#[cfg(windows)]
#[path = "dns_guard_win_adapters.rs"]
mod win_adapters;

// ---------------------------------------------------------------------------
// Тесты чистой логики
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_domains_detected() {
        assert!(is_local_domain("router"));
        assert!(is_local_domain("printer.local"));
        assert!(is_local_domain("keenetic.net"));
        assert!(is_local_domain("host.lan"));
        assert!(is_local_domain("fritz.box"));
        assert!(is_local_domain("host.local."));
        assert!(!is_local_domain("youtube.com"));
        assert!(!is_local_domain("www.google.com"));
    }

    #[test]
    fn spoofing_logic() {
        let d = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Системный упал, DoH ок -> подмена доказана.
        assert_eq!(is_spoofed(true, &[], true, &d(&["1.2.3.4"])), Some(true));
        // Нет эталона -> вердикт неизвестен, а не clean.
        assert_eq!(is_spoofed(true, &[], false, &[]), None);
        // IP не пересекаются -> подмена доказана.
        assert_eq!(
            is_spoofed(false, &d(&["10.0.0.1"]), true, &d(&["162.159.1.1"])),
            Some(true)
        );
        // IP пересекаются -> чистота доказана.
        assert_eq!(
            is_spoofed(
                false,
                &d(&["162.159.1.1", "10.0.0.1"]),
                true,
                &d(&["162.159.1.1"])
            ),
            Some(false)
        );
    }

    #[test]
    fn parse_dns_query_name() {
        // Минимальный запрос A example.com
        let mut pkt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.push(7);
        pkt.extend_from_slice(b"example");
        pkt.push(3);
        pkt.extend_from_slice(b"com");
        pkt.push(0);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE A, QCLASS IN
        assert_eq!(
            parse_dns_question_name(&pkt).as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn provider_endpoints() {
        assert_eq!(
            DohProvider::Google.endpoint(),
            "https://dns.google/dns-query"
        );
        assert_eq!(DohProvider::Google.fallback(), None);
        assert!(
            DohProvider::Custom {
                url: "https://x/dns-query".into()
            }
            .endpoint()
            .contains("https://x")
        );
    }

    #[test]
    fn dns_wire_query_and_answers() {
        let query = build_dns_query("example.com", 0x1234).unwrap();
        assert_eq!(&query[..2], &[0x12, 0x34]);
        let mut response = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        response.extend_from_slice(&query[12..]);
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert_eq!(parse_dns_a_answers(&response), vec!["1.2.3.4".to_string()]);
    }

    const TEST_GUID_A: &str = "{11111111-2222-3333-4444-555555555555}";
    const TEST_GUID_B: &str = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}";
    const TEST_GUID_C: &str = "{12345678-1234-1234-1234-123456789abc}";

    fn test_ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn test_snapshot() -> AdapterSnapshot {
        AdapterSnapshot {
            name: "Ethernet".to_string(),
            guid: Some(TEST_GUID_A.to_string()),
            luid: Some("a1".to_string()),
            gateway: Some(test_ip("192.168.1.1")),
            dns_v4: vec![test_ip("1.1.1.1")],
            dns_v6: vec![test_ip("2606:4700:4700::1111")],
            dhcp_v4: Some(false),
            dhcp_v6: Some(false),
            ipv6_enabled: true,
            up: true,
        }
    }

    #[test]
    fn registry_automatic_state_is_not_inferred_from_server_list() {
        assert!(registry_name_server_is_automatic(None));
        assert!(registry_name_server_is_automatic(Some("")));
        assert!(registry_name_server_is_automatic(Some(" , ; ")));
        assert!(!registry_name_server_is_automatic(Some("1.1.1.1")));

        let mut snapshot = test_snapshot();
        snapshot.dns_v4.clear();
        snapshot.dhcp_v4 = Some(false);
        snapshot.ipv6_enabled = false;
        snapshot.dhcp_v6 = None;
        let backup = backup_from_snapshot(&snapshot).unwrap();
        assert_eq!(backup.dhcp_v4, Some(false));
        assert!(!backup.dhcp);

        snapshot.dns_v4 = vec![test_ip("192.168.1.1")];
        snapshot.dhcp_v4 = Some(true);
        let backup = backup_from_snapshot(&snapshot).unwrap();
        assert_eq!(backup.servers_v4, vec!["192.168.1.1".to_string()]);
        assert_eq!(
            restore_target_for_backup(&backup, &snapshot).v4,
            DnsFamilyTarget::Automatic
        );

        snapshot.dhcp_v4 = None;
        assert!(backup_from_snapshot(&snapshot).is_err());
        snapshot.dhcp_v4 = Some(false);
        snapshot.ipv6_enabled = true;
        snapshot.dhcp_v6 = None;
        assert!(backup_from_snapshot(&snapshot).is_err());
    }

    #[test]
    fn backup_preserves_identity_and_both_families() {
        let mut snapshot = test_snapshot();
        snapshot.dns_v4 = vec![test_ip("1.1.1.1"), test_ip("8.8.8.8")];
        snapshot.dns_v6 = vec![
            test_ip("2606:4700:4700::1111"),
            test_ip("2001:4860:4860::8888"),
        ];
        snapshot.dhcp_v4 = Some(false);
        snapshot.dhcp_v6 = Some(true);

        let backup = backup_from_snapshot(&snapshot).unwrap();
        assert_eq!(backup.adapter, "Ethernet");
        assert_eq!(backup.guid, Some(TEST_GUID_A.to_string()));
        assert_eq!(backup.luid, Some("a1".to_string()));
        assert_eq!(
            backup.servers_v4,
            vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
        );
        assert_eq!(
            backup.servers_v6,
            vec![
                "2606:4700:4700::1111".to_string(),
                "2001:4860:4860::8888".to_string()
            ]
        );
        assert_eq!(backup.servers.len(), 4);
        assert_eq!(backup.dhcp_v6, Some(true));
        assert!(backup.ipv6_enabled);
    }

    #[test]
    fn stable_identity_survives_rename_and_never_falls_back_to_name() {
        let mut renamed = test_snapshot();
        renamed.name = "Ethernet 2".to_string();
        let mut other = test_snapshot();
        other.guid = Some(TEST_GUID_B.to_string());
        other.luid = Some("b2".to_string());
        let snapshots = vec![renamed, other];

        let identity = AdapterIdentity {
            name: "Ethernet".to_string(),
            guid: Some("11111111-2222-3333-4444-555555555555".to_string()),
            luid: Some("0x00A1".to_string()),
        };
        assert_eq!(find_adapter_index(&snapshots, &identity, false), Some(0));

        let identity = AdapterIdentity {
            name: "Ethernet".to_string(),
            guid: None,
            luid: Some("0xa1".to_string()),
        };
        assert_eq!(find_adapter_index(&snapshots, &identity, false), Some(0));

        let identity = AdapterIdentity {
            name: "Ethernet".to_string(),
            guid: Some(TEST_GUID_C.to_string()),
            luid: None,
        };
        assert_eq!(find_adapter_index(&snapshots, &identity, false), None);

        let identity = AdapterIdentity {
            name: "Ethernet".to_string(),
            guid: Some(TEST_GUID_A.to_string()),
            luid: Some("b2".to_string()),
        };
        assert_eq!(find_adapter_index(&snapshots, &identity, false), None);

        let identity = AdapterIdentity {
            name: "Ethernet".to_string(),
            guid: None,
            luid: None,
        };
        assert_eq!(find_adapter_index(&snapshots, &identity, false), Some(1));

        let mut duplicate = snapshots[1].clone();
        duplicate.guid = None;
        duplicate.luid = None;
        let duplicates = vec![snapshots[1].clone(), duplicate];
        assert_eq!(find_adapter_index(&duplicates, &identity, false), None);

        // Дубли стабильных ID тоже неоднозначны: первый адаптер не выбирается.
        let mut duplicate_guid = snapshots[0].clone();
        duplicate_guid.name = "Duplicate GUID".to_string();
        duplicate_guid.luid = Some("c3".to_string());
        let duplicates = vec![snapshots[0].clone(), duplicate_guid];
        let identity = AdapterIdentity {
            name: "Ethernet".to_string(),
            guid: Some(TEST_GUID_A.to_string()),
            luid: None,
        };
        assert_eq!(find_adapter_index(&duplicates, &identity, false), None);

        let mut duplicate_luid = snapshots[1].clone();
        duplicate_luid.name = "Duplicate LUID".to_string();
        duplicate_luid.guid = Some(TEST_GUID_C.to_string());
        duplicate_luid.luid = Some("a1".to_string());
        let duplicates = vec![snapshots[0].clone(), duplicate_luid];
        let identity = AdapterIdentity {
            name: "Ethernet".to_string(),
            guid: None,
            luid: Some("a1".to_string()),
        };
        assert_eq!(find_adapter_index(&duplicates, &identity, false), None);
    }

    #[test]
    fn readback_matching_is_strict() {
        let mut snapshot = test_snapshot();
        snapshot.dns_v4 = vec![test_ip("127.0.0.1")];
        snapshot.dns_v6 = vec![test_ip("::1")];
        assert!(dns_target_matches(
            &snapshot,
            &apply_target_for_snapshot(&snapshot)
        ));

        let static_target = DnsFamilyTarget::Static(vec![test_ip("1.1.1.1"), test_ip("8.8.8.8")]);
        assert!(dns_family_target_matches(
            &[test_ip("1.1.1.1"), test_ip("8.8.8.8")],
            Some(false),
            &static_target
        ));
        assert!(!dns_family_target_matches(
            &[test_ip("8.8.8.8"), test_ip("1.1.1.1")],
            Some(false),
            &static_target
        ));
        assert!(!dns_family_target_matches(
            &[test_ip("1.1.1.1"), test_ip("8.8.8.8")],
            None,
            &static_target
        ));

        assert!(dns_family_target_matches(
            &[test_ip("192.168.1.1")],
            Some(true),
            &DnsFamilyTarget::Automatic
        ));
        assert!(!dns_family_target_matches(
            &[test_ip("127.0.0.1")],
            Some(true),
            &DnsFamilyTarget::Automatic
        ));
        assert!(!dns_family_target_matches(
            &[],
            None,
            &DnsFamilyTarget::Automatic
        ));
        assert!(!dns_family_target_matches(
            &[],
            Some(false),
            &DnsFamilyTarget::Automatic
        ));
        assert!(dns_family_target_matches(
            &[test_ip("127.0.0.1")],
            None,
            &DnsFamilyTarget::Unchanged
        ));
    }

    #[test]
    fn netsh_secondary_servers_use_separate_add_commands() {
        let target = DnsTarget {
            v4: DnsFamilyTarget::Static(vec![
                test_ip("1.1.1.1"),
                test_ip("8.8.8.8"),
                test_ip("9.9.9.9"),
            ]),
            v6: DnsFamilyTarget::Automatic,
        };
        let commands = netsh_dns_commands("Ethernet 2", &target);
        assert_eq!(commands.len(), 4);
        assert!(commands[0].contains(&"name=Ethernet 2".to_string()));
        assert!(commands[0].contains(&"address=1.1.1.1".to_string()));
        assert_eq!(commands[1][2], "add");
        assert!(commands[1].contains(&"address=8.8.8.8".to_string()));
        assert!(commands[1].contains(&"index=2".to_string()));
        assert_eq!(commands[2][2], "add");
        assert!(commands[2].contains(&"address=9.9.9.9".to_string()));
        assert!(commands[2].contains(&"index=3".to_string()));
        assert_eq!(commands[3][1], "ipv6");
        assert!(commands[3].contains(&"source=dhcp".to_string()));
        assert!(
            commands
                .iter()
                .filter(|command| command.iter().any(|arg| arg == "set"))
                .all(|command| command.iter().all(|arg| !arg.starts_with("index=")))
        );
        assert!(
            netsh_dns_commands(
                "Ethernet",
                &DnsTarget {
                    v4: DnsFamilyTarget::Unchanged,
                    v6: DnsFamilyTarget::Unchanged,
                }
            )
            .is_empty()
        );
    }

    #[test]
    fn startup_state_handles_missing_and_corrupt_backup_on_loopback() {
        let mut localhost = test_snapshot();
        localhost.dns_v4 = vec![test_ip("127.0.0.1")];
        localhost.dns_v6 = vec![test_ip("::1")];

        let corrupt = parse_backup_bytes(Some(b"{not json"));
        assert!(matches!(corrupt, BackupLoad::Corrupt(_)));
        let state = startup_dns_state(&corrupt, Some(&[localhost.clone()]), None);
        assert!(state.applied);
        assert!(state.backup_unknown);
        assert_eq!(
            state
                .identity
                .as_ref()
                .and_then(|identity| identity.guid.as_deref()),
            Some(TEST_GUID_A)
        );

        let missing = parse_backup_bytes(None);
        let state = startup_dns_state(&missing, Some(&[localhost.clone()]), None);
        assert!(state.applied);
        assert!(state.backup_unknown);

        let normal = test_snapshot();
        let state = startup_dns_state(&missing, Some(std::slice::from_ref(&normal)), None);
        assert!(!state.applied);
        assert!(!state.backup_unknown);
        assert_eq!(state.identity, None);

        let state = startup_dns_state(&corrupt, Some(&[normal]), None);
        assert!(!state.applied);
        assert!(state.backup_unknown);

        let loaded = BackupLoad::Loaded(DnsBackup {
            adapter: "Old name".to_string(),
            guid: Some(TEST_GUID_A.to_string()),
            applied_by_us: true,
            ..Default::default()
        });
        let state = startup_dns_state(&loaded, Some(&[test_snapshot()]), None);
        assert!(state.applied);
        assert!(!state.backup_unknown);
        // Валидный applied_by_us не доказывает фактический DNS: ручное
        // изменение того же адаптера оставляет guard applied, но unknown.
        assert!(state.state_unknown);
        assert_eq!(
            state
                .identity
                .as_ref()
                .map(|identity| identity.name.as_str()),
            Some("Old name")
        );

        let state = startup_dns_state(&loaded, Some(&[localhost.clone()]), None);
        assert!(state.applied);
        assert!(!state.state_unknown);
        assert!(!state.backup_unknown);

        let state = startup_dns_state(&loaded, None, None);
        assert!(state.applied);
        assert!(state.state_unknown);

        let repair = repair_backup_from_snapshot(&localhost);
        assert!(repair.applied_by_us);
        assert!(repair.dhcp);
        assert_eq!(repair.dhcp_v4, Some(true));
        assert_eq!(repair.dhcp_v6, Some(true));
        assert!(repair.servers.is_empty());
        assert_eq!(repair.guid, Some(TEST_GUID_A.to_string()));
        let target = restore_target_for_backup(&repair, &localhost);
        assert_eq!(target.v4, DnsFamilyTarget::Automatic);
        assert_eq!(target.v6, DnsFamilyTarget::Automatic);
    }

    #[test]
    fn startup_state_is_fail_closed_for_suspicious_loopback_and_enumeration_error() {
        let mut localhost = test_snapshot();
        localhost.dns_v4 = vec![test_ip("127.0.0.1")];
        localhost.dns_v6 = vec![test_ip("::1")];
        let valid_false = BackupLoad::Loaded(DnsBackup {
            adapter: "Ethernet".to_string(),
            guid: Some(TEST_GUID_A.to_string()),
            servers: vec!["192.168.1.1".to_string()],
            applied_by_us: false,
            ..Default::default()
        });

        let state = startup_dns_state(&valid_false, Some(std::slice::from_ref(&localhost)), None);
        assert!(state.applied);
        assert!(state.state_unknown);
        assert!(state.loopback_origin_unknown);
        assert!(!state.backup_unknown);
        assert_eq!(
            apply_loopback_decision(&valid_false, true, false, false),
            ApplyLoopbackDecision::SuspiciousLoopback
        );
        assert_eq!(
            apply_loopback_decision(&valid_false, true, false, true),
            ApplyLoopbackDecision::AlreadyApplied
        );
        assert_eq!(
            apply_loopback_decision(&valid_false, true, true, true),
            ApplyLoopbackDecision::SuspiciousLoopback
        );
        assert_eq!(
            apply_loopback_decision(&valid_false, false, false, false),
            ApplyLoopbackDecision::Normal
        );

        let state = startup_dns_state(&valid_false, None, None);
        assert!(state.applied);
        assert!(state.state_unknown);
        assert!(!state.loopback_origin_unknown);

        let state = startup_dns_state(&valid_false, Some(&[]), None);
        assert!(!state.applied);
        assert!(!state.state_unknown);

        for backup in [
            parse_backup_bytes(None),
            parse_backup_bytes(Some(b"{not json")),
        ] {
            let state = startup_dns_state(&backup, None, None);
            assert!(state.applied);
            assert!(state.state_unknown);
            assert!(state.backup_unknown);
            let state = startup_dns_state(&backup, Some(&[]), None);
            assert!(!state.applied);
            assert!(!state.state_unknown);
        }

        let loaded_true = BackupLoad::Loaded(DnsBackup {
            applied_by_us: true,
            ..Default::default()
        });
        let state = startup_dns_state(&loaded_true, None, None);
        assert!(state.applied);
        // Ошибка перечисления не доказывает фактический DNS даже при
        // валидном applied_by_us=true.
        assert!(state.state_unknown);
    }

    #[test]
    fn active_adapter_ambiguity_is_not_resolved_by_first_match() {
        let mut first = test_snapshot();
        first.dns_v4 = vec![test_ip("127.0.0.1")];
        first.dns_v6 = vec![test_ip("::1")];
        let mut second = test_snapshot();
        second.name = "Wi-Fi".to_string();
        second.guid = Some(TEST_GUID_B.to_string());
        second.luid = Some("b2".to_string());

        let snapshots = vec![first.clone(), second.clone()];
        assert_eq!(active_candidate_indices(&snapshots), vec![0, 1]);
        assert_eq!(select_active_snapshot_index(&snapshots), None);

        let missing = parse_backup_bytes(None);
        let assessment = assess_relevant_loopback(&snapshots, &missing, None);
        assert_eq!(assessment.relevant_index, Some(0));
        assert!(assessment.ambiguous);
        let state = startup_dns_state(&missing, Some(&snapshots), None);
        assert!(state.applied);
        assert!(state.state_unknown);
        assert!(state.backup_unknown);

        // Стабильная идентичность именно loopback-адаптера снимает
        // неоднозначность активного выбора.
        let backup_first = BackupLoad::Loaded(DnsBackup {
            adapter: "Ethernet".to_string(),
            guid: Some(TEST_GUID_A.to_string()),
            luid: Some("a1".to_string()),
            servers: vec!["192.168.1.1".to_string()],
            applied_by_us: false,
            ..Default::default()
        });
        let assessment = assess_relevant_loopback(&snapshots, &backup_first, None);
        assert_eq!(assessment.relevant_index, Some(0));
        assert!(!assessment.ambiguous);

        // Идентичность другого активного адаптера, наоборот, делает
        // loopback неоднозначным.
        let backup_second = BackupLoad::Loaded(DnsBackup {
            adapter: "Wi-Fi".to_string(),
            guid: Some(TEST_GUID_B.to_string()),
            luid: Some("b2".to_string()),
            servers: vec!["192.168.1.1".to_string()],
            applied_by_us: false,
            ..Default::default()
        });
        let assessment = assess_relevant_loopback(&snapshots, &backup_second, None);
        assert_eq!(assessment.relevant_index, Some(0));
        assert!(assessment.ambiguous);

        // Более слабый уровень активности не конкурирует с единственным
        // сильным кандидатом.
        second.gateway = None;
        let snapshots = vec![first, second];
        assert_eq!(active_candidate_indices(&snapshots), vec![0]);
        assert_eq!(select_active_snapshot_index(&snapshots), Some(0));
    }

    #[test]
    fn suspicious_loopback_scope_is_active_and_backup_identity_only() {
        let active = test_snapshot();
        let backup_false_a = BackupLoad::Loaded(DnsBackup {
            adapter: "Ethernet".to_string(),
            guid: Some(TEST_GUID_A.to_string()),
            luid: Some("a1".to_string()),
            servers: vec!["192.168.1.1".to_string()],
            applied_by_us: false,
            ..Default::default()
        });

        // Несвязанный down/virtual/VPN-адаптер с ручным loopback не блокирует
        // основной адаптер и не становится идентичностью guard.
        let mut unrelated = test_snapshot();
        unrelated.name = "VPN Tunnel".to_string();
        unrelated.guid = Some(TEST_GUID_B.to_string());
        unrelated.luid = Some("b2".to_string());
        unrelated.gateway = None;
        unrelated.up = false;
        unrelated.dns_v4 = vec![test_ip("127.0.0.1")];
        unrelated.dns_v6 = vec![test_ip("::1")];
        for up in [false, true] {
            unrelated.up = up;
            let snapshots = vec![active.clone(), unrelated.clone()];
            let assessment = assess_relevant_loopback(&snapshots, &backup_false_a, None);
            assert_eq!(assessment.relevant_index, None);
            assert!(!assessment.ambiguous);
            let state = startup_dns_state(&backup_false_a, Some(&snapshots), None);
            assert!(!state.applied);
            assert!(!state.state_unknown);
            assert_eq!(state.identity, None);
        }

        // Loopback именно на активном выбранном адаптере — suspicious.
        let mut active_loopback = active.clone();
        active_loopback.dns_v4 = vec![test_ip("127.0.0.1")];
        let snapshots = vec![active_loopback, unrelated.clone()];
        let assessment = assess_relevant_loopback(&snapshots, &backup_false_a, None);
        assert_eq!(assessment.relevant_index, Some(0));
        assert!(!assessment.ambiguous);
        let state = startup_dns_state(&backup_false_a, Some(&snapshots), None);
        assert!(state.applied);
        assert!(state.loopback_origin_unknown);

        // Адаптер из backup остаётся релевантным, даже временно выключенный.
        let backup_false_b = BackupLoad::Loaded(DnsBackup {
            adapter: "VPN Tunnel".to_string(),
            guid: Some(TEST_GUID_B.to_string()),
            luid: Some("b2".to_string()),
            servers: vec!["192.168.1.1".to_string()],
            applied_by_us: false,
            ..Default::default()
        });
        unrelated.up = false;
        let snapshots = vec![active.clone(), unrelated.clone()];
        let assessment = assess_relevant_loopback(&snapshots, &backup_false_b, None);
        assert_eq!(assessment.relevant_index, Some(1));
        assert!(!assessment.ambiguous);
        let state = startup_dns_state(&backup_false_b, Some(&snapshots), None);
        assert!(state.applied);
        assert!(state.loopback_origin_unknown);
        assert_eq!(
            state
                .identity
                .as_ref()
                .and_then(|identity| identity.guid.as_deref()),
            Some(TEST_GUID_B)
        );

        // Loopback сразу на активном и backup-адаптерах неоднозначен и
        // остаётся fail-closed даже при подтверждённом в памяти applied.
        let mut active_loopback = active;
        active_loopback.dns_v4 = vec![test_ip("127.0.0.1")];
        let snapshots = vec![active_loopback, unrelated];
        let assessment = assess_relevant_loopback(&snapshots, &backup_false_b, None);
        assert!(assessment.relevant_index.is_some());
        assert!(assessment.ambiguous);
        assert_eq!(
            apply_loopback_decision(&backup_false_b, true, assessment.ambiguous, true),
            ApplyLoopbackDecision::SuspiciousLoopback
        );
        // Тот же набор при валидном applied_by_us=false: loopback есть и на
        // активном, и на backup-адаптере, поэтому состояние unknown.
        let state = startup_dns_state(&backup_false_b, Some(&snapshots), None);
        assert!(state.applied);
        assert!(state.state_unknown);
        assert!(state.loopback_origin_unknown);

        // А при отсутствующем backup выключенный VPN-адаптер уже
        // несвязанный: релевантен только активный loopback. Но активный
        // адаптер переведён на loopback лишь частично (IPv6 DNS остался
        // статическим), поэтому фактическое состояние unknown, а исходные
        // серверы дополнительно неизвестны (backup_unknown).
        let missing = parse_backup_bytes(None);
        let state = startup_dns_state(&missing, Some(&snapshots), None);
        assert!(state.applied);
        assert!(state.state_unknown);
        assert!(!state.loopback_origin_unknown);
        assert!(state.backup_unknown);
    }

    #[test]
    fn proxy_health_transitions_and_repair_backoff_are_bounded() {
        assert_eq!(
            proxy_health_transition(DnsProxyHealth::Healthy, DnsProxyHealth::Healthy),
            ProxyHealthTransition::Unchanged
        );
        assert_eq!(
            proxy_health_transition(DnsProxyHealth::Healthy, DnsProxyHealth::Degraded),
            ProxyHealthTransition::BecameDegraded
        );
        assert_eq!(
            proxy_health_transition(DnsProxyHealth::Degraded, DnsProxyHealth::Healthy),
            ProxyHealthTransition::BecameHealthy
        );
        assert_eq!(
            proxy_health_transition(DnsProxyHealth::Healthy, DnsProxyHealth::Unhealthy),
            ProxyHealthTransition::BecameUnhealthy
        );
        assert_eq!(
            proxy_health_transition(DnsProxyHealth::Unhealthy, DnsProxyHealth::Healthy),
            ProxyHealthTransition::BecameHealthy
        );
        assert_eq!(
            proxy_health_transition(DnsProxyHealth::NotRunning, DnsProxyHealth::Unknown),
            ProxyHealthTransition::BecameUnknown
        );
        assert_eq!(
            proxy_health_transition(DnsProxyHealth::Healthy, DnsProxyHealth::NotRunning),
            ProxyHealthTransition::BecameNotRunning
        );
        assert_eq!(DnsProxyHealth::Healthy.as_str(), "healthy");
        assert_eq!(DnsProxyHealth::Degraded.as_str(), "degraded");
        assert_eq!(DnsProxyHealth::Unhealthy.as_str(), "unhealthy");
        assert_eq!(DnsProxyHealth::Unknown.as_str(), "unknown");
        assert_eq!(DnsProxyHealth::NotRunning.as_str(), "not_running");

        let backoff: Vec<u64> = (0..=7)
            .map(|failures| proxy_repair_backoff(failures).as_secs())
            .collect();
        assert_eq!(backoff, vec![0, 2, 4, 8, 16, 32, 60, 60]);

        let now = Instant::now();
        assert!(maintenance_due(true, None, now));
        assert!(!maintenance_due(false, None, now));
        assert!(maintenance_due(true, Some(now), now));
        assert!(!maintenance_due(
            true,
            Some(now + Duration::from_secs(2)),
            now
        ));
    }

    #[test]
    fn dns_response_validation_and_forwarding_health_are_fail_closed() {
        let query = build_dns_query("www.google.com", 0x1234).unwrap();
        let mut response = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        response.extend_from_slice(&query[12..]);
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert!(dns_response_is_valid(&query, &response));
        assert!(dns_probe_response_is_valid(&query, &response));

        let mut wrong_id = response.clone();
        wrong_id[1] = 0x35;
        assert!(!dns_response_is_valid(&query, &wrong_id));
        let mut not_response = response.clone();
        not_response[2] = 0x01;
        assert!(!dns_response_is_valid(&query, &not_response));
        assert!(!dns_response_is_valid(&query, &response[..11]));

        // SERVFAIL доказывает живой upstream для обычного запроса, но не
        // успешный probe контрольного домена.
        let mut servfail = response.clone();
        servfail[3] = 0x82;
        assert!(dns_response_is_valid(&query, &servfail));
        assert!(!dns_probe_response_is_valid(&query, &servfail));

        let health = ProxyForwardingHealth::new(true);
        assert!(!health.is_healthy());
        health.record_doh(true);
        assert!(!health.is_healthy());
        health.record_gateway(false);
        assert!(!health.is_healthy());
        health.record_gateway(true);
        assert!(health.is_healthy());
        health.record_doh(false);
        assert!(!health.is_healthy());

        let no_gateway = ProxyForwardingHealth::new(false);
        no_gateway.record_doh(true);
        assert!(no_gateway.is_healthy());
    }

    #[test]
    fn diagnosis_verdict_is_three_valued() {
        let d = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(is_spoofed(false, &d(&["1.2.3.4"]), false, &[]), None);
        assert_eq!(
            is_spoofed(false, &d(&["1.2.3.4"]), true, &d(&["1.2.3.4"])),
            Some(false)
        );
        assert_eq!(
            is_spoofed(false, &d(&["5.6.7.8"]), true, &d(&["1.2.3.4"])),
            Some(true)
        );

        let domain = |spoofed: Option<bool>| DomainDiagnosis {
            domain: "example.com".to_string(),
            system_ips: Vec::new(),
            doh_ips: Vec::new(),
            system_failed: false,
            doh_ok: spoofed.is_some(),
            spoofed,
        };
        assert_eq!(
            diagnosis_verdict(&[domain(Some(false)), domain(Some(false))], 2),
            Some(false)
        );
        assert_eq!(diagnosis_verdict(&[domain(Some(false))], 2), None);
        assert_eq!(
            diagnosis_verdict(&[domain(Some(false)), domain(None)], 2),
            None
        );
        assert_eq!(
            diagnosis_verdict(&[domain(None), domain(Some(true))], 2),
            Some(true)
        );
    }

    #[test]
    fn settings_load_distinguishes_missing_loaded_and_corrupt() {
        assert!(matches!(
            parse_settings_bytes(None),
            DnsGuardSettingsLoad::Missing
        ));
        assert!(matches!(
            parse_settings_bytes(Some(
                br#"{"mode":"off","provider":{"kind":"google"},"user_consent":true}"#
            )),
            DnsGuardSettingsLoad::Loaded(settings)
                if settings.mode == DnsGuardMode::Off && settings.user_consent
        ));
        assert!(matches!(
            parse_settings_bytes(Some(b"{not json")),
            DnsGuardSettingsLoad::Corrupt(_)
        ));
        assert!(matches!(
            parse_settings_bytes(Some(
                br#"{"mode":"auto","provider":{"kind":"custom","url":"http://example.com/dns-query"},"user_consent":false}"#
            )),
            DnsGuardSettingsLoad::Corrupt(_)
        ));
    }

    #[test]
    fn settings_schema_and_custom_doh_url_are_strict() {
        for bytes in [
            &b"{}"[..],
            &br#"{"provider":{"kind":"google"},"user_consent":false}"#[..],
            &br#"{"mode":"auto","user_consent":false}"#[..],
            &br#"{"mode":"auto","provider":{"kind":"google"}}"#[..],
            &br#"{"mode":"auto","provider":{"kind":"google"},"user_consent":false,"extra":true}"#[..],
            &br#"{"mode":"auto","provider":{"kind":"google","url":"https://dns.example/dns-query"},"user_consent":false}"#[..],
            &br#"{"mode":"auto","provider":{"kind":"custom"},"user_consent":false}"#[..],
            &br#"{"mode":"auto","provider":{"kind":"custom","url":"https://dns.example/dns-query","extra":true},"user_consent":false}"#[..],
            &br#"{"mode":"auto","provider":{"kind":"unknown"},"user_consent":false}"#[..],
            &br#"{"mode":"auto","provider":{"kind":"google"},"user_consent":"yes"}"#[..],
        ] {
            assert!(
                matches!(
                    parse_settings_bytes(Some(bytes)),
                    DnsGuardSettingsLoad::Corrupt(_)
                ),
                "{}",
                String::from_utf8_lossy(bytes)
            );
        }

        assert!(matches!(
            parse_settings_bytes(Some(
                br#"{"mode":"always","provider":{"kind":"custom","url":"https://dns.example:8443/dns-query"},"user_consent":true}"#
            )),
            DnsGuardSettingsLoad::Loaded(_)
        ));

        for url in [
            "http://dns.example/dns-query",
            "https:///dns-query",
            "https://user:pass@dns.example/dns-query",
            "https://dns.example/dns-query#fragment",
            "https://dns.example\\dns-query",
            "https://dns.example/dns query",
            "https://:443/dns-query",
            "https://dns.example:99999/dns-query",
        ] {
            let bytes = format!(
                "{{\"mode\":\"auto\",\"provider\":{{\"kind\":\"custom\",\"url\":{:?}}},\"user_consent\":false}}",
                url
            );
            assert!(
                matches!(
                    parse_settings_bytes(Some(bytes.as_bytes())),
                    DnsGuardSettingsLoad::Corrupt(_)
                ),
                "{url}"
            );
        }
    }

    #[test]
    fn settings_revision_is_cas_snapshot_not_event_counter() {
        let loaded = parse_settings_bytes(Some(
            br#"{"mode":"auto","provider":{"kind":"google"},"user_consent":false}"#,
        ));
        let reformatted = parse_settings_bytes(Some(
            br#"{ "user_consent" : false, "provider" : { "kind" : "google" }, "mode" : "auto" }"#,
        ));
        let manually_changed = parse_settings_bytes(Some(
            br#"{"mode":"auto","provider":{"kind":"google"},"user_consent":true}"#,
        ));
        let corrupt = parse_settings_bytes(Some(b"{}"));
        let missing = parse_settings_bytes(None);
        let revision = settings_revision(&loaded);
        assert!(settings_revision_matches(Some(&revision), &reformatted));
        assert!(!settings_revision_matches(
            Some(&revision),
            &manually_changed
        ));
        assert!(!settings_revision_matches(Some(&revision), &corrupt));
        assert!(!settings_revision_matches(Some(&revision), &missing));
        assert!(!settings_revision_matches(None, &loaded));
    }

    #[test]
    fn corrupt_backup_dismissal_and_suspicious_proxy_capture_are_fail_closed() {
        let no_loopback = LoopbackAssessment {
            relevant_index: None,
            ambiguous: false,
        };
        let relevant_loopback = LoopbackAssessment {
            relevant_index: Some(0),
            ambiguous: false,
        };
        let ambiguous_loopback = LoopbackAssessment {
            relevant_index: Some(0),
            ambiguous: true,
        };
        assert!(corrupt_backup_dismissal_allowed(
            &BackupLoad::Corrupt("bad".into()),
            no_loopback
        ));
        assert!(!corrupt_backup_dismissal_allowed(
            &BackupLoad::Corrupt("bad".into()),
            relevant_loopback
        ));
        assert!(!corrupt_backup_dismissal_allowed(
            &BackupLoad::Corrupt("bad".into()),
            ambiguous_loopback
        ));
        assert!(!corrupt_backup_dismissal_allowed(
            &BackupLoad::Missing,
            no_loopback
        ));
        assert!(!corrupt_backup_dismissal_allowed(
            &BackupLoad::Loaded(DnsBackup::default()),
            no_loopback
        ));
        assert!(!may_start_new_proxy(true, false));
        assert!(may_start_new_proxy(true, true));
        assert!(may_start_new_proxy(false, false));
    }

    #[test]
    fn reconciled_state_covers_manual_changes_and_lost_backup_flag() {
        let identity = AdapterIdentity {
            name: "Ethernet".to_string(),
            guid: Some(TEST_GUID_A.to_string()),
            luid: Some("a1".to_string()),
        };
        let mut localhost = test_snapshot();
        localhost.dns_v4 = vec![test_ip("127.0.0.1")];
        localhost.dns_v6 = vec![test_ip("::1")];
        let valid_false = BackupLoad::Loaded(DnsBackup {
            adapter: "Ethernet".to_string(),
            guid: Some(TEST_GUID_A.to_string()),
            luid: Some("a1".to_string()),
            servers: vec!["192.168.1.1".to_string()],
            applied_by_us: false,
            ..Default::default()
        });

        // Потерянный флаг собственного guard не делает loopback чужим, но
        // без доказанного в памяти применения тот же снимок suspicious.
        let state = reconciled_dns_state(
            &valid_false,
            Some(std::slice::from_ref(&localhost)),
            Some(&identity),
            true,
            false,
        );
        assert!(state.applied);
        assert!(!state.state_unknown);
        assert!(!state.loopback_origin_unknown);
        let state = reconciled_dns_state(
            &valid_false,
            Some(std::slice::from_ref(&localhost)),
            Some(&identity),
            false,
            false,
        );
        assert!(state.applied);
        assert!(state.state_unknown);
        assert!(state.loopback_origin_unknown);

        let applied_true = BackupLoad::Loaded(DnsBackup {
            adapter: "Ethernet".to_string(),
            guid: Some(TEST_GUID_A.to_string()),
            luid: Some("a1".to_string()),
            servers: vec!["192.168.1.1".to_string()],
            applied_by_us: true,
            ..Default::default()
        });
        // Ручная смена DNS и исчезновение адаптера не остаются за прежним
        // достоверным applied: guard применён, но состояние unknown.
        let state = reconciled_dns_state(
            &applied_true,
            Some(&[test_snapshot()]),
            Some(&identity),
            true,
            false,
        );
        assert!(state.applied);
        assert!(state.state_unknown);
        let state = reconciled_dns_state(&applied_true, Some(&[]), Some(&identity), true, false);
        assert!(state.applied);
        assert!(state.state_unknown);
        assert_eq!(state.identity, Some(identity.clone()));

        // Переименование и временное выключение того же GUID/LUID не теряют
        // подтверждённый loopback.
        let mut renamed = localhost.clone();
        renamed.name = "Ethernet 2".to_string();
        let state = reconciled_dns_state(
            &applied_true,
            Some(&[renamed]),
            Some(&identity),
            true,
            false,
        );
        assert!(state.applied);
        assert!(!state.state_unknown);
        let mut down = localhost.clone();
        down.up = false;
        down.gateway = None;
        let state =
            reconciled_dns_state(&applied_true, Some(&[down]), Some(&identity), true, false);
        assert!(state.applied);
        assert!(!state.state_unknown);

        // Выключенный IPv6 не требует ::1, включённый с чужим IPv6 DNS —
        // частичный loopback и unknown.
        let mut ipv6_off = localhost.clone();
        ipv6_off.ipv6_enabled = false;
        ipv6_off.dns_v6 = vec![test_ip("2606:4700:4700::1111")];
        ipv6_off.dhcp_v6 = None;
        let state = reconciled_dns_state(
            &applied_true,
            Some(&[ipv6_off]),
            Some(&identity),
            true,
            false,
        );
        assert!(state.applied);
        assert!(!state.state_unknown);
        let mut ipv6_partial = localhost;
        ipv6_partial.dns_v6 = vec![test_ip("2606:4700:4700::1111")];
        let state = reconciled_dns_state(
            &applied_true,
            Some(&[ipv6_partial]),
            Some(&identity),
            true,
            false,
        );
        assert!(state.applied);
        assert!(state.state_unknown);

        // Ошибка перечисления не снимает suspicious loopback.
        let state = reconciled_dns_state(&valid_false, None, Some(&identity), false, true);
        assert!(state.applied);
        assert!(state.state_unknown);
        assert!(state.loopback_origin_unknown);

        // Повреждённый backup при обычном DNS не прячется за applied=false,
        // отсутствующий backup в той же ситуации проблемой не является.
        let corrupt = parse_backup_bytes(Some(b"{not json"));
        let state = reconciled_dns_state(&corrupt, Some(&[test_snapshot()]), None, false, false);
        assert!(!state.applied);
        assert!(state.backup_unknown);
        let missing = parse_backup_bytes(None);
        let state = reconciled_dns_state(&missing, Some(&[test_snapshot()]), None, false, false);
        assert!(!state.applied);
        assert!(!state.backup_unknown);

        // Подтверждённое применение на адаптере A не захватывает loopback
        // другого адаптера B из backup.
        let mut other = test_snapshot();
        other.name = "Wi-Fi".to_string();
        other.guid = Some(TEST_GUID_B.to_string());
        other.luid = Some("b2".to_string());
        other.gateway = None;
        other.up = false;
        other.dns_v4 = vec![test_ip("127.0.0.1")];
        other.dns_v6 = vec![test_ip("::1")];
        let backup_false_b = BackupLoad::Loaded(DnsBackup {
            adapter: "Wi-Fi".to_string(),
            guid: Some(TEST_GUID_B.to_string()),
            luid: Some("b2".to_string()),
            servers: vec!["192.168.1.1".to_string()],
            applied_by_us: false,
            ..Default::default()
        });
        let state = reconciled_dns_state(
            &backup_false_b,
            Some(&[test_snapshot(), other]),
            Some(&identity),
            true,
            false,
        );
        assert!(state.applied);
        assert!(state.state_unknown);
        assert!(state.loopback_origin_unknown);
        assert_eq!(
            state
                .identity
                .as_ref()
                .and_then(|identity| identity.guid.as_deref()),
            Some(TEST_GUID_B)
        );
    }

    #[test]
    fn settings_divergence_distinguishes_unknown_file_and_live_state() {
        let corrupt = DnsGuardSettingsLoad::Corrupt("bad json".to_string());
        assert_eq!(
            settings_state_divergence(&corrupt, true, true, Some(&DohProvider::Google)),
            (true, true)
        );
        assert_eq!(
            settings_state_divergence(
                &DnsGuardSettingsLoad::Missing,
                true,
                true,
                Some(&DohProvider::Google)
            ),
            (false, true)
        );
        assert_eq!(
            settings_state_divergence(&DnsGuardSettingsLoad::Missing, false, false, None),
            (false, false)
        );

        let off = DnsGuardSettingsLoad::Loaded(DnsGuardSettings {
            mode: DnsGuardMode::Off,
            provider: DohProvider::Google,
            user_consent: false,
        });
        assert_eq!(
            settings_state_divergence(&off, true, true, Some(&DohProvider::Google)),
            (false, true)
        );
        assert_eq!(
            settings_state_divergence(&off, false, false, None),
            (false, false)
        );

        let always_yandex = DnsGuardSettingsLoad::Loaded(DnsGuardSettings {
            mode: DnsGuardMode::Always,
            provider: DohProvider::Yandex,
            user_consent: true,
        });
        assert_eq!(
            settings_state_divergence(&always_yandex, true, true, Some(&DohProvider::Google)),
            (false, true)
        );
        assert_eq!(
            settings_state_divergence(&always_yandex, true, true, Some(&DohProvider::Yandex)),
            (false, false)
        );
        // Применённый guard без доказанного провайдера не описывается файлом
        // только потому, что сравнивать пока не с чем.
        assert_eq!(
            settings_state_divergence(&always_yandex, true, true, None),
            (false, true)
        );
        let auto_without_consent = DnsGuardSettingsLoad::Loaded(DnsGuardSettings {
            mode: DnsGuardMode::Auto,
            provider: DohProvider::Google,
            user_consent: false,
        });
        assert_eq!(
            settings_state_divergence(
                &auto_without_consent,
                true,
                true,
                Some(&DohProvider::Google)
            ),
            (false, true)
        );
        // Always при выключенном обходе — обычное ожидание, не расхождение.
        assert_eq!(
            settings_state_divergence(&always_yandex, false, false, None),
            (false, false)
        );
    }

    #[test]
    fn backup_semantic_validation_and_write_readback_are_fail_closed() {
        let valid = DnsBackup {
            adapter: "Ethernet".to_string(),
            guid: Some(TEST_GUID_A.to_string()),
            luid: Some("a1".to_string()),
            servers: vec!["192.168.1.1".to_string()],
            servers_v4: vec!["192.168.1.1".to_string()],
            servers_v6: Vec::new(),
            dhcp: false,
            dhcp_v4: Some(false),
            dhcp_v6: Some(true),
            ipv6_enabled: true,
            applied_by_us: true,
        };
        let bytes = serde_json::to_vec(&valid).unwrap();
        assert_eq!(
            parse_backup_bytes(Some(&bytes)),
            BackupLoad::Loaded(valid.clone())
        );

        let assert_corrupt = |backup: &DnsBackup| {
            let bytes = serde_json::to_vec(backup).unwrap();
            assert!(matches!(
                parse_backup_bytes(Some(&bytes)),
                BackupLoad::Corrupt(_)
            ));
        };
        let mut invalid = valid.clone();
        invalid.guid = Some("not-a-guid".to_string());
        assert_corrupt(&invalid);
        invalid = valid.clone();
        invalid.servers = vec!["127.0.0.1".to_string()];
        invalid.servers_v4 = vec!["127.0.0.1".to_string()];
        assert_corrupt(&invalid);
        invalid = valid.clone();
        invalid.servers = vec!["8.8.8.8".to_string()];
        assert_corrupt(&invalid);
        invalid = valid.clone();
        invalid.servers.clear();
        invalid.servers_v4.clear();
        assert_corrupt(&invalid);
        invalid = valid.clone();
        invalid.dhcp = true;
        assert_corrupt(&invalid);

        let path = std::env::temp_dir().join(format!(
            "otd-dns-backup-readback-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        write_backup_file(&path, &valid).unwrap();
        let loaded = load_backup_file(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(loaded, BackupLoad::Loaded(valid));
    }

    #[test]
    fn proxy_fallback_and_listener_errors_are_fail_closed() {
        assert!(ipv4_proxy_fallback_allowed(true, Some(false)));
        assert!(!ipv4_proxy_fallback_allowed(true, Some(true)));
        assert!(!ipv4_proxy_fallback_allowed(true, None));
        assert!(ipv4_proxy_fallback_allowed(false, None));

        for kind in [
            std::io::ErrorKind::Interrupted,
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted,
        ] {
            assert!(!listener_error_is_fatal(kind));
        }
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::AddrNotAvailable,
            std::io::ErrorKind::InvalidInput,
        ] {
            assert!(listener_error_is_fatal(kind));
        }
    }

    #[test]
    fn failed_reapply_keeps_proxy_unless_adapter_is_confirmed_off_loopback() {
        assert_eq!(
            apply_failure_disposition(true, Some(false)),
            ApplyFailureDisposition::KeepProxyApplied
        );
        assert_eq!(
            apply_failure_disposition(false, None),
            ApplyFailureDisposition::KeepProxyApplied
        );
        assert_eq!(
            apply_failure_disposition(false, Some(true)),
            ApplyFailureDisposition::KeepProxyApplied
        );
        assert_eq!(
            apply_failure_disposition(false, Some(false)),
            ApplyFailureDisposition::StopProxyClearApplied
        );
    }

    #[test]
    fn sockaddr_parser_requires_full_minimum_structures() {
        let mut v4 = vec![0u8; 15];
        v4[0] = 2;
        v4[4..8].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(parse_sockaddr_ip(2, &v4), None);
        v4.push(0);
        assert_eq!(parse_sockaddr_ip(2, &v4), Some(test_ip("127.0.0.1")));

        let mut v6 = vec![0u8; 27];
        v6[0] = 23;
        v6[23] = 1;
        assert_eq!(parse_sockaddr_ip(23, &v6), None);
        v6.push(0);
        assert_eq!(parse_sockaddr_ip(23, &v6), Some(test_ip("::1")));
        assert_eq!(parse_sockaddr_ip(1, &v6), None);
    }

    #[test]
    fn restore_target_preserves_ipv4_and_ipv6_independently() {
        let current = test_snapshot();
        let backup = DnsBackup {
            servers_v4: vec!["192.168.1.1".to_string()],
            servers_v6: vec![
                "2606:4700:4700::1111".to_string(),
                "2001:4860:4860::8888".to_string(),
            ],
            dhcp_v4: Some(true),
            dhcp_v6: Some(false),
            ipv6_enabled: true,
            ..Default::default()
        };
        let target = restore_target_for_backup(&backup, &current);
        assert_eq!(target.v4, DnsFamilyTarget::Automatic);
        assert_eq!(
            target.v6,
            DnsFamilyTarget::Static(vec![
                test_ip("2606:4700:4700::1111"),
                test_ip("2001:4860:4860::8888")
            ])
        );

        let backup = DnsBackup {
            servers_v4: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            servers_v6: vec!["fe80::1".to_string()],
            dhcp_v4: Some(false),
            dhcp_v6: Some(true),
            ipv6_enabled: true,
            ..Default::default()
        };
        let target = restore_target_for_backup(&backup, &current);
        assert_eq!(
            target.v4,
            DnsFamilyTarget::Static(vec![test_ip("1.1.1.1"), test_ip("8.8.8.8")])
        );
        assert_eq!(target.v6, DnsFamilyTarget::Automatic);

        let legacy = DnsBackup {
            servers: vec!["1.1.1.1".to_string(), "2606:4700:4700::1111".to_string()],
            dhcp: false,
            dhcp_v4: None,
            dhcp_v6: None,
            ipv6_enabled: true,
            ..Default::default()
        };
        let target = restore_target_for_backup(&legacy, &current);
        assert_eq!(target.v4, DnsFamilyTarget::Static(vec![test_ip("1.1.1.1")]));
        assert_eq!(
            target.v6,
            DnsFamilyTarget::Static(vec![test_ip("2606:4700:4700::1111")])
        );

        let mut snapshot = test_snapshot();
        snapshot.ipv6_enabled = false;
        assert_eq!(
            apply_target_for_snapshot(&snapshot).v6,
            DnsFamilyTarget::Unchanged
        );
        snapshot.ipv6_enabled = true;
        assert_eq!(
            apply_target_for_snapshot(&snapshot).v6,
            DnsFamilyTarget::Static(vec![test_ip("::1")])
        );
    }

    #[test]
    fn settings_roundtrip() {
        let s = DnsGuardSettings {
            mode: DnsGuardMode::Always,
            provider: DohProvider::Yandex,
            user_consent: true,
        };
        let raw = serde_json::to_vec(&s).unwrap();
        let back: DnsGuardSettings = serde_json::from_slice(&raw).unwrap();
        assert_eq!(back.mode, DnsGuardMode::Always);
    }
}
