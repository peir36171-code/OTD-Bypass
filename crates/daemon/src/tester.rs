//! Сетевые пробы для проверки стратегий.
//!
//! Тестер не запускает `winws2.exe` сам: он проверяет доступность целей через
//! уже работающий обход (watchdog) или через временный экземпляр winws2,
//! который поднимает тестер стратегий.
//!
//! Проба — настоящий TLS 1.2/1.3 handshake (rustls + Mozilla roots) с SNI,
//! затем HTTP/1.1 GET. Для медиа-целей читается ровно 32 КБ: замирание после
//! 16 КБ — характерный признак ТСПУ. Пустой список целей — fail-closed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shared::{HostProbe, TestOutcome};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::error::{DaemonError, Result};

/// Целевой размер тестового медиа-чанка (32 КБ).
pub const TEST_CHUNK_BYTES: u64 = 32 * 1024;
/// Порог замирания потока после 16 КБ.
pub const STALL_THRESHOLD_BYTES: u64 = 16 * 1024;
/// Таймаут всего теста одной цели.
pub const TEST_TIMEOUT: Duration = Duration::from_secs(7);
/// Таймаут подключения и TLS handshake.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Таймаут прогресса чтения (замирание потока).
pub const READ_PROGRESS_TIMEOUT: Duration = Duration::from_millis(900);
/// Таймауты быстрой проверки watchdog: реакция за единицы секунд.
pub const WATCHDOG_CONNECT_TIMEOUT: Duration = Duration::from_millis(4000);
/// Бюджет DNS-резолва при проверке конкретного домена (DoH и системный).
pub const HOST_LOOKUP_TIMEOUT: Duration = Duration::from_millis(1500);
pub const WATCHDOG_TIMEOUT: Duration = Duration::from_millis(4000);
pub const WATCHDOG_PROGRESS_TIMEOUT: Duration = Duration::from_millis(1000);

/// Таймауты одной пробы: полный тест и фоновое самолечение различаются.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeLimits {
    /// Подключение и TLS-handshake.
    pub connect: Duration,
    /// Бюджет чтения ответа (после handshake).
    pub read: Duration,
    /// Максимальное ожидание следующего чанка.
    pub progress: Duration,
    /// Жёсткий бюджет всей пробы, включая handshake и запись запроса.
    pub overall: Duration,
}

impl ProbeLimits {
    /// Таймауты полноценного теста стратегий (замедленные сети).
    pub const fn full() -> Self {
        Self {
            connect: CONNECT_TIMEOUT,
            read: TEST_TIMEOUT,
            progress: READ_PROGRESS_TIMEOUT,
            // Полный тест сохраняет прежнее поведение: лимит чтения задаёт `read`.
            overall: Duration::from_secs(60),
        }
    }

    /// Короткие таймауты фоновой проверки: вся проба укладывается в 2 секунды.
    pub const fn quick() -> Self {
        Self {
            connect: WATCHDOG_CONNECT_TIMEOUT,
            read: WATCHDOG_TIMEOUT,
            progress: WATCHDOG_PROGRESS_TIMEOUT,
            overall: WATCHDOG_TIMEOUT,
        }
    }
}

/// Тестовая цель.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestTarget {
    /// Домен (например, `www.youtube.com`).
    pub host: String,
    /// Порт (443 для TLS).
    pub port: u16,
    /// HTTP-путь для GET.
    pub path: String,
    /// Требуется скачивание 32 КБ (медиа).
    pub media: bool,
}

impl TestTarget {
    fn new(host: &str, path: &str, media: bool) -> Self {
        Self {
            host: host.to_string(),
            port: 443,
            path: path.to_string(),
            media,
        }
    }

    /// Набор целей по мотивам Flowseal `utils/targets.txt`.
    pub fn default_targets() -> Vec<Self> {
        vec![
            Self::new("www.youtube.com", "/", false),
            Self::new("discord.com", "/", false),
            Self::new("redirector.googlevideo.com", "/", false),
            // Большая картинка: проверяем, что канал не замирает на 16-20 КБ.
            Self::new("www.gstatic.com", "/webp/gallery/1.jpg", true),
        ]
    }
}

/// Цель, уже разрешенная через DoH.
#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    /// IP-адрес цели.
    pub ip: IpAddr,
    /// Исходный домен (для SNI и Host).
    pub host: String,
    /// Порт.
    pub port: u16,
    /// HTTP-путь.
    pub path: String,
    /// Медиа-тест 32 КБ.
    pub media: bool,
}

/// Тестер стратегий: DoH-резолвер + TLS-клиент.
pub struct StrategyTester {
    resolver: hickory_resolver::TokioResolver,
    fallback_resolver: hickory_resolver::TokioResolver,
    tls: tokio_rustls::TlsConnector,
}

impl StrategyTester {
    /// Создает тестер с DoH-резолвером (Google DNS) и fallback на системный DNS.
    pub fn new() -> Result<Self> {
        // ring намеренно: post-quantum из aws-lc-rs нам не нужен, а зависимость уже есть.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let doh_config =
            hickory_resolver::config::ResolverConfig::https(&hickory_resolver::config::GOOGLE);
        let resolver = hickory_resolver::TokioResolver::builder_with_config(
            doh_config,
            hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
        )
        .build()
        .map_err(|e| DaemonError::Tester(format!("DoH resolver build: {e}")))?;

        let fallback_resolver = hickory_resolver::TokioResolver::builder_tokio()
            .map_err(|e| DaemonError::Tester(format!("system resolver builder: {e}")))?
            .build()
            .map_err(|e| DaemonError::Tester(format!("system resolver build: {e}")))?;

        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config));

        Ok(Self {
            resolver,
            fallback_resolver,
            tls,
        })
    }

    /// Резолвит все цели: сначала через DoH, при сбое — через системный DNS.
    /// Фейл DoH — инфраструктурная проблема (подменённый DNS), а не падение
    /// самой стратегии. Не должен вызывать переключение watchdog.
    pub async fn resolve_targets(&self, targets: &[TestTarget]) -> Result<Vec<ResolvedTarget>> {
        let mut resolved = Vec::with_capacity(targets.len());
        for target in targets {
            let ip = match self.lookup(&self.resolver, &target.host).await {
                Ok(ip) => ip,
                Err(doh_err) => {
                    // Fallback только для Google-DoH: если DoH фейлится,
                    // не подменяем цель системным DNS (он чужой, DPI искажает его).
                    tracing::warn!(host = %target.host, error = %doh_err,
                        "DoH lookup failed — this signals a provider DNS problem");
                    return Err(DaemonError::Tester(format!(
                        "DoH lookup {} failed: {doh_err}. Check DNS/possibly spoofed DNS (Smart DNS Guard).",
                        target.host
                    )));
                }
            };
            resolved.push(ResolvedTarget {
                ip,
                host: target.host.clone(),
                port: target.port,
                path: target.path.clone(),
                media: target.media,
            });
        }
        Ok(resolved)
    }

    async fn lookup(
        &self,
        resolver: &hickory_resolver::TokioResolver,
        host: &str,
    ) -> std::result::Result<IpAddr, String> {
        self.lookup_within(resolver, host, Duration::from_secs(5))
            .await
    }

    /// Резолв с явным бюджетом: для проверки домена нельзя ждать 10 секунд.
    async fn lookup_within(
        &self,
        resolver: &hickory_resolver::TokioResolver,
        host: &str,
        budget: Duration,
    ) -> std::result::Result<IpAddr, String> {
        let lookup = timeout(budget, resolver.lookup_ip(host))
            .await
            .map_err(|_| "lookup timeout".to_string())?
            .map_err(|e| e.to_string())?;
        // Предпочитаем IPv4: на части провайдеров IPv6 есть, но не работает.
        lookup
            .iter()
            .find(|ip| ip.is_ipv4())
            .or_else(|| lookup.iter().next())
            .ok_or_else(|| "no A/AAAA record".to_string())
    }

    /// Полный тест одной стратегии по уже работающему winws.
    ///
    /// Пустой список целей — ошибка (fail-closed), а не «все прошло».
    pub async fn test_strategy(
        &self,
        strategy_id: &str,
        targets: &[ResolvedTarget],
        src_port: Option<u16>,
        cancel: &tokio::sync::watch::Receiver<bool>,
    ) -> TestOutcome {
        self.run(strategy_id, targets, src_port, cancel, ProbeLimits::full())
            .await
    }

    /// Быстрая проверка активной стратегии для watchdog: реакция за единицы секунд.
    pub async fn quick_check(
        &self,
        strategy_id: &str,
        targets: &[ResolvedTarget],
        cancel: &tokio::sync::watch::Receiver<bool>,
    ) -> TestOutcome {
        self.run(strategy_id, targets, None, cancel, ProbeLimits::quick())
            .await
    }

    /// Проверяет один домен через работающий обход.
    ///
    /// Сначала DoH, затем системный DNS: результат `resolved = false` значит,
    /// что имя не разрешается даже через DoH, и обход тут не поможет.
    pub async fn probe_host(&self, host: &str) -> HostProbe {
        let started = Instant::now();
        let budget = HOST_LOOKUP_TIMEOUT;
        let doh = self.lookup_within(&self.resolver, host, budget).await;
        let (ip, via, dns_note) = match doh {
            Ok(ip) => (Some(ip), "doh", None),
            Err(doh_err) => match self
                .lookup_within(&self.fallback_resolver, host, budget)
                .await
            {
                Ok(ip) => (Some(ip), "system", None),
                Err(system_err) => (
                    None,
                    "none",
                    Some(format!("DNS: DoH {doh_err}; system {system_err}")),
                ),
            },
        };
        let Some(ip) = ip else {
            return HostProbe {
                host: host.to_string(),
                resolved: false,
                resolved_via: via.to_string(),
                timed_out: false,
                bypass_active: false,
                ok: false,
                latency_ms: started.elapsed().as_millis() as u64,
                note: dns_note.unwrap_or_default(),
            };
        };

        let target = ResolvedTarget {
            ip,
            host: host.to_string(),
            port: 443,
            path: "/".to_string(),
            media: false,
        };
        // `probe_tls` сам ограничивает чтение, но общий бюджет держим здесь:
        // проверка домена не должна длиться дольше пары секунд.
        let limits = ProbeLimits::quick();
        let verdict = timeout(
            limits.overall + limits.connect,
            probe_tls(&self.tls, &target, None, limits),
        )
        .await;
        let (ok, timed_out, note) = match verdict {
            Ok(Ok(bytes)) => (true, false, format!("получено {bytes} байт")),
            Ok(Err(note)) => (false, false, note),
            Err(_) => (
                false,
                true,
                "проба не уложилась в бюджет проверки".to_string(),
            ),
        };
        HostProbe {
            host: host.to_string(),
            resolved: true,
            resolved_via: via.to_string(),
            timed_out,
            bypass_active: false,
            ok,
            latency_ms: started.elapsed().as_millis() as u64,
            note,
        }
    }

    async fn run(
        &self,
        strategy_id: &str,
        targets: &[ResolvedTarget],
        src_port: Option<u16>,
        cancel: &tokio::sync::watch::Receiver<bool>,
        limits: ProbeLimits,
    ) -> TestOutcome {
        let start = Instant::now();
        let mut outcome = TestOutcome {
            strategy_id: strategy_id.to_string(),
            ok: false,
            latency_ms: 0,
            bytes_received: 0,
            http_ok: 0,
            http_total: 0,
            score: 0,
            quic_ok: None,
            note: None,
            invalid_reason: None,
            degraded_reason: None,
            groups: Vec::new(),
        };

        if targets.is_empty() {
            outcome.note = Some("no test targets resolved".to_string());
            return outcome;
        }

        for target in targets {
            if *cancel.borrow() {
                outcome.note = Some("test cancelled".to_string());
                return outcome;
            }
            let probe = tokio::select! {
                result = probe_tls(&self.tls, target, src_port, limits) => result,
                _ = tokio::time::sleep(limits.overall) => {
                    outcome.note = Some("probe timeout".to_string());
                    outcome.latency_ms = start.elapsed().as_millis() as u64;
                    return outcome;
                }
                _ = wait_cancel(cancel) => {
                    outcome.note = Some("test cancelled".to_string());
                    return outcome;
                }
            };
            match probe {
                Ok(bytes) => outcome.bytes_received += bytes,
                Err(note) => {
                    outcome.note = Some(note);
                    outcome.latency_ms = start.elapsed().as_millis() as u64;
                    return outcome;
                }
            }
        }

        outcome.ok = true;
        outcome.latency_ms = start.elapsed().as_millis() as u64;
        outcome
    }
}

async fn wait_cancel(cancel: &tokio::sync::watch::Receiver<bool>) {
    let mut cancel = cancel.clone();
    while cancel.changed().await.is_ok() {
        if *cancel.borrow() {
            return;
        }
    }
    // Отправитель исчез — считаем это отменой.
}

/// TLS + HTTP/1.1 проба одной цели.
async fn probe_tls(
    tls: &tokio_rustls::TlsConnector,
    target: &ResolvedTarget,
    src_port: Option<u16>,
    limits: ProbeLimits,
) -> std::result::Result<u64, String> {
    let addr = SocketAddr::new(target.ip, target.port);
    let host = target.host.clone();

    // Соединение асинхронное: отмена задачи реально закрывает сокет, а не
    // оставляет блокирующий connect жить до таймаута после остановки winws2.
    let stream = connect_async(addr, src_port, limits.connect).await?;

    let server_name = rustls::pki_types::ServerName::try_from(host.clone())
        .map_err(|e| format!("bad server name {host}: {e}"))?;
    let mut tls_stream = timeout(limits.connect, tls.connect(server_name, stream))
        .await
        .map_err(|_| "TLS handshake timeout".to_string())?
        .map_err(|e| format!("TLS handshake: {e}"))?;

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: otd-zapret-frame/{}\r\nAccept: */*\r\nRange: bytes=0-{}\r\nConnection: close\r\n\r\n",
        target.path,
        host,
        env!("CARGO_PKG_VERSION"),
        TEST_CHUNK_BYTES - 1
    );
    timeout(limits.connect, tls_stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| "write timeout".to_string())?
        .map_err(|e| format!("write request: {e}"))?;

    let need = if target.media { TEST_CHUNK_BYTES } else { 1 };
    let mut buf = vec![0u8; 16 * 1024];
    let mut total = 0u64;
    let deadline = Instant::now() + limits.read;
    loop {
        if total >= need {
            return Ok(total);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(stall_note(target.media, total));
        }
        match timeout(remaining.min(limits.progress), tls_stream.read(&mut buf)).await {
            Ok(Ok(0)) => {
                if total >= need {
                    return Ok(total);
                }
                return Err(format!("connection closed after {total} bytes"));
            }
            Ok(Ok(n)) => total += n as u64,
            Ok(Err(e)) => {
                if e.kind() == std::io::ErrorKind::ConnectionReset {
                    return Err("RST after ClientHello".to_string());
                }
                return Err(format!("read error: {e}"));
            }
            Err(_) => {
                if total >= need {
                    return Ok(total);
                }
                return Err(if target.media && total >= STALL_THRESHOLD_BYTES {
                    stall_note(true, total)
                } else if total > 0 {
                    format!("read timeout after {total} bytes")
                } else {
                    "read timeout".to_string()
                });
            }
        }
    }
}

fn stall_note(media: bool, total: u64) -> String {
    if media && total >= STALL_THRESHOLD_BYTES {
        format!("stream stalled after {total} bytes (TSPU)")
    } else {
        "test timeout".to_string()
    }
}

/// TCP-подключение к уже разрешённому `SocketAddr` с привязкой исходного порта.
///
/// Публичная обёртка над `connect` для параллельного тестера: резолв делает
/// вызывающий (DoH), здесь только bind + connect.
#[deprecated(
    note = "блокирующий connect нельзя использовать в тестере; используйте connect_addr_for_test_async"
)]
pub fn connect_addr_for_test(
    addr: SocketAddr,
    src_port: Option<u16>,
    connect_timeout: Duration,
) -> std::result::Result<std::net::TcpStream, String> {
    connect(addr, src_port, connect_timeout)
}

/// Асинхронное TCP-подключение к уже разрешённому адресу для тестера.
///
/// В отличие от блокирующего варианта, отмена Tokio-задачи закрывает сокет
/// сразу: проба не продолжает жить после остановки тестового winws2 и не
/// пересекается со следующей группой или последовательным перепровером.
pub async fn connect_addr_for_test_async(
    addr: SocketAddr,
    src_port: Option<u16>,
    connect_timeout: Duration,
) -> std::result::Result<tokio::net::TcpStream, String> {
    connect_async(addr, src_port, connect_timeout).await
}

async fn connect_async(
    addr: SocketAddr,
    src_port: Option<u16>,
    connect_timeout: Duration,
) -> std::result::Result<tokio::net::TcpStream, String> {
    use std::os::windows::io::AsRawSocket;

    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()
    } else {
        tokio::net::TcpSocket::new_v6()
    }
    .map_err(|e| format!("socket create: {e}"))?;

    if let Some(port) = src_port {
        // Как и в блокирующем варианте: без SO_REUSEADDR и с эксклюзивным
        // владением портом диапазона, иначе изоляция параллельного теста
        // может быть разделена с чужим сокетом.
        set_exclusive_address_use_raw(socket.as_raw_socket())?;
        let bind_addr = if addr.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
        };
        socket
            .bind(bind_addr)
            .map_err(|e| format!("bind {bind_addr}: {e}"))?;
    }

    match timeout(connect_timeout, socket.connect(addr)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => Err(match e.kind() {
            std::io::ErrorKind::ConnectionRefused => "connection refused (RST)".to_string(),
            std::io::ErrorKind::TimedOut => "connect timeout".to_string(),
            _ => format!("connect: {e}"),
        }),
        Err(_) => Err("connect timeout".to_string()),
    }
}

/// TCP-подключение к `host:port` с опциональной привязкой исходного порта.
///
/// `host` резолвится системным DNS. Для тестера стратегий используйте
/// `connect_addr_for_test` + DoH-резолв (системный DNS может быть подменён).
#[deprecated(
    note = "блокирующий connect нельзя использовать в тестере; используйте connect_addr_for_test_async"
)]
pub fn connect_for_test(
    host: &str,
    port: u16,
    src_port: Option<u16>,
    connect_timeout: Duration,
) -> std::result::Result<std::net::TcpStream, String> {
    use std::net::ToSocketAddrs;
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}: {e}"))?
        .find(|a| a.is_ipv4())
        .or_else(|| {
            (host, port)
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
        })
        .ok_or_else(|| format!("no address for {host}"))?;
    connect(addr, src_port, connect_timeout)
}

/// Блокирующее TCP-подключение с привязкой к исходному порту.
fn connect(
    addr: SocketAddr,
    src_port: Option<u16>,
    connect_timeout: Duration,
) -> std::result::Result<std::net::TcpStream, String> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .map_err(|e| format!("socket create: {e}"))?;

    if let Some(port) = src_port {
        // SO_REUSEADDR здесь запрещён: на Windows он позволяет разделить
        // локальный порт с чужим сокетом и ломает изоляцию диапазонов.
        // Каждая проба получает отдельный порт, занятый порт должен честно
        // дать bind-ошибку, чтобы вызывающий взял следующий. Дополнительно
        // ставим SO_EXCLUSIVEADDRUSE, чтобы чужой сокет с SO_REUSEADDR не
        // мог перехватить уже занятый нами порт диапазона.
        set_exclusive_address_use(&socket)?;
        let bind_addr = if addr.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
        };
        socket
            .bind(&bind_addr.into())
            .map_err(|e| format!("bind {bind_addr}: {e}"))?;
    }

    socket
        .connect_timeout(&addr.into(), connect_timeout)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::ConnectionRefused => "connection refused (RST)".to_string(),
            std::io::ErrorKind::TimedOut => "connect timeout".to_string(),
            _ => format!("connect: {e}"),
        })?;
    socket
        .set_nonblocking(true)
        .map_err(|e| format!("nonblocking: {e}"))?;
    Ok(std::net::TcpStream::from(socket))
}

/// Запрещает другим сокетам разделять локальный адрес/порт пробы.
///
/// Ошибка намеренно начинается с `bind `: для вызывающего это тот же класс
/// «порт диапазона непригоден, возьми следующий», а не сетевой провал
/// стратегии.
fn set_exclusive_address_use(socket: &socket2::Socket) -> std::result::Result<(), String> {
    use std::os::windows::io::AsRawSocket;

    set_exclusive_address_use_raw(socket.as_raw_socket())
}

fn set_exclusive_address_use_raw(
    raw_socket: std::os::windows::io::RawSocket,
) -> std::result::Result<(), String> {
    use windows::Win32::Networking::WinSock::{
        SO_EXCLUSIVEADDRUSE, SOCKET, SOL_SOCKET, setsockopt,
    };

    let value = 1_i32.to_ne_bytes();
    // SAFETY: сокет жив на время вызова, буфер значения жив на время вызова,
    // setsockopt не забирает владение ни сокетом, ни буфером.
    let result = unsafe {
        setsockopt(
            SOCKET(raw_socket as usize),
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            Some(&value),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(format!(
            "bind exclusive addr: {}",
            std::io::Error::last_os_error()
        ))
    }
}

/// Строит минимальный валидный TLS ClientHello с SNI (для тестов сниффера).
#[cfg(test)]
pub(crate) fn build_client_hello(host: &str) -> Vec<u8> {
    // SNI-расширение: type(2) + ext_len(2) + [list_len(2) + type(1) + name_len(2) + name].
    let name_len = host.len() as u16;
    let list_len = name_len + 3;
    let ext_body_len = list_len + 2;
    let mut sni = Vec::with_capacity(4 + ext_body_len as usize);
    sni.extend_from_slice(&0x0000u16.to_be_bytes());
    sni.extend_from_slice(&ext_body_len.to_be_bytes());
    sni.extend_from_slice(&list_len.to_be_bytes());
    sni.push(0x00);
    sni.extend_from_slice(&name_len.to_be_bytes());
    sni.extend_from_slice(host.as_bytes());

    let mut body = Vec::with_capacity(40 + sni.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0xAB; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02]);
    body.extend_from_slice(&[0x00, 0x2f]);
    body.push(0x01);
    body.push(0x00);
    body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    body.extend_from_slice(&sni);

    let mut hello = Vec::with_capacity(5 + 4 + body.len());
    hello.extend_from_slice(&[0x16, 0x03, 0x01]);
    hello.extend_from_slice(&[0x00, 0x00]);
    hello.push(0x01);
    hello.push(0x00);
    hello.push((body.len() >> 8) as u8);
    hello.push(body.len() as u8);
    hello.extend_from_slice(&body);

    let record_len = (hello.len() - 5) as u16;
    hello[3..5].copy_from_slice(&record_len.to_be_bytes());
    hello
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_lengths_consistent() {
        let hello = build_client_hello("www.youtube.com");
        assert_eq!(hello[0], 0x16);
        let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(record_len, hello.len() - 5);
        let hs_len = ((hello[6] as usize) << 16) | ((hello[7] as usize) << 8) | hello[8] as usize;
        assert_eq!(hs_len, hello.len() - 9);
    }

    #[test]
    fn empty_targets_fail_closed() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let tester = StrategyTester::new().unwrap();
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let outcome = rt.block_on(tester.test_strategy("s1", &[], None, &cancel_rx));
        assert!(!outcome.ok);
        assert!(outcome.note.unwrap().contains("no test targets"));
    }
}
