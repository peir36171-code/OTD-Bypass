//! Пассивный сниффер сбойных доменов: WinDivert в режиме SNIFF (копирует пакеты,
//! не мешая работающему `winws.exe`), разбор через etherparse, извлечение SNI,
//! отслеживание судьбы TCP-потока (RST / нет ответа за 2 с = домен заблокирован),
//! сворачивание поддоменов до корневых через psl.
//!
//! Остановка блокирующего `WinDivertRecv` сделана через `CancelSynchronousIo`
//! на дубликат хендла потока сниффера: у `windivert` 0.6 нет публичного доступа
//! к raw-хендлу, а `shutdown` требует `&mut self`, который занят `recv`.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tokio::sync::mpsc as tokio_mpsc;

use windows::Win32::Foundation::{CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE};
use windows::Win32::System::IO::CancelSynchronousIo;
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};

use crate::error::{DaemonError, Result};

/// Таймаут ожидания ответа на ClientHello.
pub const FLOW_TIMEOUT: Duration = Duration::from_secs(2);
/// Максимальный размер пакета WinDivert.
pub const MAX_PACKET: usize = 65_535;
/// Сколько ждать, пока поток сниффера откроет WinDivert.
const START_TIMEOUT: Duration = Duration::from_secs(5);

/// Событие сниффера для daemon.
#[derive(Debug)]
pub enum SnifferEvent {
    /// Домен помечен как сбойный.
    BlockedDomain(String),
    /// Ошибка сниффера.
    Error(String),
}

/// Ключ TCP-потока.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    /// Локальный адрес:порт.
    local: SocketAddr,
    /// Удаленный адрес:порт.
    remote: SocketAddr,
}

/// Состояние TCP-потока после ClientHello.
#[derive(Debug)]
struct FlowState {
    /// SNI из ClientHello.
    sni: Option<String>,
    /// Время последней активности.
    last_seen: Instant,
    /// Пришел ли ответ от сервера.
    answered: bool,
}

/// Дубликат хендла потока с единственным владельцем.
///
/// Хендл создается внутри потока сниффера, но нужен родителю для
/// `CancelSynchronousIo`. RAII гарантирует ровно одно `CloseHandle` независимо
/// от того, куда уйдет хендл: в `SnifferHandle`, в канал или в ошибку старта.
struct RawThreadHandle(isize);

// SAFETY: хендл не разделяется между потоками — он перемещается по каналу.
unsafe impl Send for RawThreadHandle {}

impl Drop for RawThreadHandle {
    fn drop(&mut self) {
        close_raw(self.0);
    }
}

/// Запущенный сниффер.
pub struct SnifferHandle {
    thread: Option<JoinHandle<()>>,
    /// Дубликат хендла потока сниффера.
    thread_handle: RawThreadHandle,
    cancelled: Arc<AtomicBool>,
}

impl Drop for SnifferHandle {
    fn drop(&mut self) {
        self.stop();
        // `thread_handle` закрывается своим Drop. Поток не join-им: Drop может
        // выполняться на async-рантайме, а CancelSynchronousIo уже разбудил его.
        self.thread.take();
    }
}

impl SnifferHandle {
    /// Просит поток сниффера остановиться: отменяет блокирующий `recv`.
    pub fn stop(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        // SAFETY: CancelSynchronousIo можно вызывать для чужого потока;
        // если поток не заблокирован, вернется ошибка — игнорируем.
        unsafe {
            let _ = CancelSynchronousIo(HANDLE(self.thread_handle.0 as *mut c_void));
        }
    }
}

/// Пассивный сниффер SNI.
pub struct Sniffer {
    /// Фильтр WinDivert.
    filter: String,
}

impl Sniffer {
    /// Создает сниффер с фильтром исходящих/входящих TCP 443.
    pub fn new() -> Self {
        Self {
            filter: "tcp.DstPort == 443 or tcp.SrcPort == 443".into(),
        }
    }

    /// Запускает сниффер: WinDivert открывается внутри отдельного потока
    /// (его хендл не является Send), события идут в mpsc.
    pub fn start(self, events: tokio_mpsc::Sender<SnifferEvent>) -> Result<SnifferHandle> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_thread = Arc::clone(&cancelled);
        let filter = self.filter;

        let (ready_tx, ready_rx) =
            mpsc::sync_channel::<std::result::Result<RawThreadHandle, String>>(1);
        let (go_tx, go_rx) = mpsc::sync_channel::<()>(1);

        let thread = std::thread::Builder::new()
            .name("otd-sniffer".into())
            .spawn(move || {
                let flags = windivert::prelude::WinDivertFlags::new().set_sniff();
                let wd = match windivert::WinDivert::network(filter.as_str(), 0, flags) {
                    Ok(wd) => wd,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("WinDivert open: {e}")));
                        return;
                    }
                };

                // Дублируем хендл текущего потока: pseudo-handle нельзя
                // использовать после завершения потока, а дубликат — можно.
                // После успешной отправки владельцем становится родитель.
                let thread_handle = match duplicate_current_thread() {
                    Ok(handle) => RawThreadHandle(handle),
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };

                if ready_tx.send(Ok(thread_handle)).is_err() {
                    return;
                }
                // Ждем разрешения от родителя (защита от утечки при таймауте старта).
                if go_rx.recv_timeout(START_TIMEOUT).is_err() {
                    return;
                }
                if cancelled_thread.load(Ordering::SeqCst) {
                    return;
                }

                if let Err(e) = sniff_loop(wd, &events, &cancelled_thread) {
                    let _ = events.try_send(SnifferEvent::Error(e.to_string()));
                }
            })
            .map_err(|e| DaemonError::Sniffer(format!("thread spawn: {e}")))?;

        match ready_rx.recv_timeout(START_TIMEOUT) {
            Ok(Ok(thread_handle)) => {
                let _ = go_tx.send(());
                Ok(SnifferHandle {
                    thread: Some(thread),
                    thread_handle,
                    cancelled,
                })
            }
            Ok(Err(e)) => {
                cancelled.store(true, Ordering::SeqCst);
                let _ = thread.join();
                Err(DaemonError::Sniffer(e))
            }
            Err(_) => {
                cancelled.store(true, Ordering::SeqCst);
                // go_tx уже уничтожен — поток выйдет после recv_timeout/Disconnected.
                drop(go_tx);
                Err(DaemonError::Sniffer("sniffer start timeout".into()))
            }
        }
    }
}

impl Default for Sniffer {
    fn default() -> Self {
        Self::new()
    }
}

fn duplicate_current_thread() -> std::result::Result<isize, String> {
    let mut duplicate = HANDLE::default();
    // SAFETY: GetCurrentProcess/GetCurrentThread возвращают валидные pseudo-хендлы,
    // DuplicateHandle заполняет duplicate реальным хендлом потока.
    unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            GetCurrentThread(),
            GetCurrentProcess(),
            &mut duplicate,
            0,
            false,
            DUPLICATE_SAME_ACCESS,
        )
        .map_err(|e| format!("DuplicateHandle: {e}"))?;
    }
    Ok(duplicate.0 as isize)
}

fn close_raw(raw: isize) {
    // SAFETY: raw — валидный дубликат хендла, закрывается один раз.
    unsafe {
        let _ = CloseHandle(HANDLE(raw as *mut c_void));
    }
}

fn sniff_loop(
    wd: windivert::WinDivert<windivert::layer::NetworkLayer>,
    events: &tokio_mpsc::Sender<SnifferEvent>,
    cancelled: &AtomicBool,
) -> Result<()> {
    let mut buffer = vec![0u8; MAX_PACKET];
    let mut flows: HashMap<FlowKey, FlowState> = HashMap::new();
    let mut last_cleanup = Instant::now();

    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Ok(());
        }

        let packet = match wd.recv(Some(buffer.as_mut_slice())) {
            Ok(packet) => packet,
            Err(e) => {
                // После CancelSynchronousIo recv возвращает ERROR_OPERATION_ABORTED —
                // это ожидаемое завершение.
                if cancelled.load(Ordering::SeqCst) || events.is_closed() {
                    return Ok(());
                }
                return Err(DaemonError::Sniffer(format!("recv: {e}")));
            }
        };

        process_packet(&packet.data, &mut flows, events);

        if last_cleanup.elapsed() > Duration::from_secs(1) {
            last_cleanup = Instant::now();
            cleanup_flows(&mut flows, events);
        }

        if events.is_closed() {
            return Ok(());
        }
    }
}

/// Разбирает один пакет: исходящий ClientHello -> запоминаем SNI, входящий
/// RST/данные -> отмечаем судьбу потока.
fn process_packet(
    data: &[u8],
    flows: &mut HashMap<FlowKey, FlowState>,
    events: &tokio_mpsc::Sender<SnifferEvent>,
) {
    let Ok(parsed) = etherparse::SlicedPacket::from_ip(data) else {
        return;
    };

    let Some(net) = parsed.net else {
        return;
    };
    let Some(etherparse::TransportSlice::Tcp(tcp)) = parsed.transport else {
        return;
    };

    let (src_ip, dst_ip) = match net {
        etherparse::NetSlice::Ipv4(ipv4) => (
            IpAddr::V4(ipv4.header().source_addr()),
            IpAddr::V4(ipv4.header().destination_addr()),
        ),
        etherparse::NetSlice::Ipv6(ipv6) => (
            IpAddr::V6(ipv6.header().source_addr()),
            IpAddr::V6(ipv6.header().destination_addr()),
        ),
        etherparse::NetSlice::Arp(_) => return,
    };

    let src_port = tcp.source_port();
    let dst_port = tcp.destination_port();
    let is_rst = tcp.rst();
    let payload = tcp.payload();

    // Исходящий ClientHello с SNI.
    if dst_port == 443
        && !payload.is_empty()
        && let Some(sni) = extract_sni_from_tls(payload)
    {
        let key = FlowKey {
            local: SocketAddr::new(src_ip, src_port),
            remote: SocketAddr::new(dst_ip, dst_port),
        };
        flows.insert(
            key,
            FlowState {
                sni: Some(sni),
                last_seen: Instant::now(),
                answered: false,
            },
        );
        // Ограничиваем размер таблицы, чтобы память не росла бесконечно.
        if flows.len() > 4096 {
            cleanup_flows(flows, events);
        }
    }

    // Входящий ответ (ServerHello) или RST.
    if src_port == 443 {
        let key = FlowKey {
            local: SocketAddr::new(dst_ip, dst_port),
            remote: SocketAddr::new(src_ip, src_port),
        };
        if let Some(state) = flows.get_mut(&key) {
            state.last_seen = Instant::now();
            if is_rst {
                if let Some(sni) = state.sni.clone() {
                    let _ = events.try_send(SnifferEvent::BlockedDomain(root_domain(&sni)));
                }
                flows.remove(&key);
            } else if !payload.is_empty() {
                // Любые данные от сервера — считаем ответом (ServerHello).
                state.answered = true;
            }
        }
    }
}

/// Чистка таблицы потоков: удаляет отвеченные и зависшие (посылает сбойные домены).
fn cleanup_flows(
    flows: &mut HashMap<FlowKey, FlowState>,
    events: &tokio_mpsc::Sender<SnifferEvent>,
) {
    flows.retain(|_, state| {
        if state.answered {
            return false;
        }
        if state.last_seen.elapsed() > FLOW_TIMEOUT {
            if let Some(sni) = &state.sni {
                let _ = events.try_send(SnifferEvent::BlockedDomain(root_domain(sni)));
            }
            return false;
        }
        true
    });
}

/// Извлекает SNI из TLS-записи ClientHello (минимальный разбор без tls-parser).
pub(crate) fn extract_sni_from_tls(payload: &[u8]) -> Option<String> {
    if payload.len() < 43 {
        return None;
    }
    if payload[0] != 0x16 {
        return None; // не handshake
    }
    let hs = &payload[5..];
    if hs.is_empty() || hs[0] != 0x01 {
        return None; // не ClientHello
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    let hs_body = &hs[4..(4 + hs_len).min(hs.len())];

    // ClientHello: version(2) random(32) session_id_len(1) session_id cipher_len(2) ...
    let mut i = 2 + 32;
    if hs_body.len() <= i {
        return None;
    }
    let session_id_len = hs_body[i] as usize;
    i += 1 + session_id_len;
    if hs_body.len() < i + 2 {
        return None;
    }
    let cipher_len = u16::from_be_bytes([hs_body[i], hs_body[i + 1]]) as usize;
    i += 2 + cipher_len;
    if hs_body.len() < i + 1 {
        return None;
    }
    let comp_len = hs_body[i] as usize;
    i += 1 + comp_len;
    if hs_body.len() < i + 2 {
        return None;
    }
    let ext_len = u16::from_be_bytes([hs_body[i], hs_body[i + 1]]) as usize;
    i += 2;
    let ext = &hs_body[i..(i + ext_len).min(hs_body.len())];

    // Ищем extension server_name (0x0000).
    let mut j = 0;
    while j + 4 <= ext.len() {
        let ext_type = u16::from_be_bytes([ext[j], ext[j + 1]]);
        let ext_body_len = u16::from_be_bytes([ext[j + 2], ext[j + 3]]) as usize;
        let body = &ext[j + 4..(j + 4 + ext_body_len).min(ext.len())];
        if ext_type == 0x0000 && body.len() >= 5 {
            // server_name: list_len(2) + type(1) + name_len(2) + name.
            let name_len = u16::from_be_bytes([body[3], body[4]]) as usize;
            let name = &body[5..(5 + name_len).min(body.len())];
            return String::from_utf8(name.to_vec()).ok();
        }
        j += 4 + ext_body_len;
    }
    None
}

/// Сворачивает поддомены до корневого домена через psl.
fn root_domain(sni: &str) -> String {
    psl::domain_str(sni)
        .map(str::to_owned)
        .unwrap_or_else(|| sni.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tester::build_client_hello;

    #[test]
    fn sni_extracted_from_valid_clienthello() {
        let hello = build_client_hello("www.youtube.com");
        let sni = extract_sni_from_tls(&hello);
        assert_eq!(sni.as_deref(), Some("www.youtube.com"));
    }

    #[test]
    fn rejects_non_handshake() {
        let mut pkt = vec![0x17, 0x03, 0x03, 0x00, 0x10];
        pkt.extend_from_slice(&[0u8; 16]);
        assert!(extract_sni_from_tls(&pkt).is_none());
    }

    #[test]
    fn root_domain_collapses_subdomains() {
        assert_eq!(
            root_domain("rr3---sn-abc.googlevideo.com"),
            "googlevideo.com"
        );
        assert_eq!(root_domain("cdn.discordapp.com"), "discordapp.com");
    }
}
