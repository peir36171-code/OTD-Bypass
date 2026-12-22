//! Сервер Windows Named Pipe: принимает команды gui (NDJSON: JSON + '\n'),
//! отвечает статусом. После команды `Subscribe` тот же pipe превращается в
//! поток событий daemon -> gui.
//!
//! Дескриптор безопасности задается явно: служба работает от SYSTEM в Session 0,
//! а GUI — под обычным интерактивным пользователем. По умолчанию DACL SYSTEM
//! не пустил бы GUI к pipe. `PIPE_REJECT_REMOTE_CLIENTS` (включен в tokio)
//! ограничивает подключение локальной машиной.

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::sync::Arc;

use shared::{DaemonEvent, GuiCommand, PipeResponse, ResponseData};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{Semaphore, broadcast, mpsc, oneshot, watch};

use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{Owned, PCWSTR, PWSTR};

use crate::error::{DaemonError, Result};

/// Максимальный размер строки команды.
const MAX_LINE: usize = 1024 * 1024;
/// Одновременно обслуживаем не больше клиентов: pipe — привилегированный канал.
const MAX_CLIENTS: usize = 8;
/// Одна сессия не может слать команды бесконечно.
const MAX_COMMANDS_PER_CLIENT: usize = 512;
/// Закрываем клиента, который не прислал строку за это время.
const CLIENT_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
/// Ожидание ответа ядра и записи в pipe тоже ограничено.
const COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// SYSTEM и администраторы — полный доступ; интерактивный пользователь —
/// чтение/запись (именно под ним работает GUI). `P` запрещает наследование DACL.
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

/// SECURITY_DESCRIPTOR, выделенный `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
struct OwnedDescriptor(*mut c_void);

/// Единственный владелец дескриптора и `SECURITY_ATTRIBUTES`, указывающего
/// на него. Отдельный `Send` для дескриптора не нужен: наружу выходит только
/// эта пара, а доступ к ней в `run_server` всегда эксклюзивный (`&mut`).
struct SecurityAttrs {
    // Поле только владеет дескриптором, на который указывает `attrs`;
    // напрямую оно не читается, но должно жить не меньше `attrs`.
    _descriptor: OwnedDescriptor,
    attrs: SECURITY_ATTRIBUTES,
}

// SAFETY: SecurityAttrs эксклюзивно владеет heap-дескриптором; указатель в
// attrs неизменен, дескриптор живёт не меньше attrs, разделяемого доступа
// нет (Sync не реализуется), а CreateNamedPipe не сохраняет указатель после
// вызова. Перемещение пары между потоками поэтому не создаёт гонок.
unsafe impl Send for SecurityAttrs {}

impl Drop for OwnedDescriptor {
    fn drop(&mut self) {
        // SAFETY: память выделена ConvertString... и освобождается через LocalFree.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0)));
        }
    }
}

fn create_descriptor() -> Result<OwnedDescriptor> {
    let sddl: Vec<u16> = PIPE_SDDL.encode_utf16().chain(std::iter::once(0)).collect();
    let mut descriptor = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // SAFETY: sddl — валидная null-terminated UTF-16 строка на время вызова;
    // descriptor — записываемый out-параметр, результат сразу забирает
    // OwnedDescriptor и освобождает через LocalFree в Drop.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            1,
            std::ptr::addr_of_mut!(descriptor),
            None,
        )
        .map_err(|e| DaemonError::Pipe(format!("SDDL: {e}")))?;
    }
    Ok(OwnedDescriptor(descriptor.0))
}

/// Создает инстанс pipe с общим дескриптором безопасности.
fn create_instance(
    pipe_name: &str,
    first: bool,
    attrs: &mut SECURITY_ATTRIBUTES,
) -> Result<NamedPipeServer> {
    let mut options = ServerOptions::new();
    options.first_pipe_instance(first);
    let kind = if first { "pipe" } else { "next instance" };
    // SAFETY: `attrs` валиден на время вызова; SECURITY_ATTRIBUTES не копируется API.
    unsafe {
        options
            .create_with_security_attributes_raw(pipe_name, attrs as *mut _ as *mut c_void)
            .map_err(|e| DaemonError::Pipe(format!("create {kind}: {e}")))
    }
}

/// Пути к доверенному GUI: только штатная установка; в debug — соседний exe.
fn trusted_gui_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    // Важно: это PROGRAMDATA\OTD Production\Zapret Frame, а не сам ProgramData.
    // Ошибка здесь означала отказ всех легитимных подключений GUI.
    if let Ok(dir) = crate::paths::data_dir() {
        paths.push(dir.join("app").join("gui.exe"));
    }
    #[cfg(debug_assertions)]
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        paths.push(parent.join("gui.exe"));
    }
    paths
}

/// Канонические пути доверенного GUI.
///
/// Пересчитываем на каждое подключение: лаунчер пересоздаёт `app\gui.exe` при
/// каждом запуске, а служба может быть уже запущена до распаковки payload.
/// Кэш, посчитанный один раз при старте сервера, в этом случае пуст и GUI
/// получает «сервер не запущен» при любом количестве попыток.
fn canonical_gui_paths() -> Vec<PathBuf> {
    let candidates = trusted_gui_paths();
    let canonical: Vec<PathBuf> = candidates
        .iter()
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .collect();
    if canonical.is_empty() {
        tracing::warn!(?candidates, "no trusted GUI binary exists yet");
    }
    canonical
}

/// Захватываем PID и дескриптор процесса сразу после `connect()`.
///
/// Откладывать это в blocking-задачу нельзя: клиент может завершиться, а его
/// PID — быть переиспользован другим процессом, и проверка пути пропустит
/// чужую программу. Держа открытый хендел, мы проверяем именно того клиента,
/// который подключился к pipe.
fn client_identity(pipe_handle: HANDLE) -> Result<(u32, u32, Owned<HANDLE>)> {
    let mut pid = 0u32;
    // SAFETY: валидный открытый pipe, указатель на pid живёт до конца вызова.
    unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut pid) }
        .map_err(|e| DaemonError::Pipe(format!("client pid: {e}")))?;

    let mut session = 0u32;
    // SAFETY: `pid` из Win32, указатель живёт до конца вызова.
    unsafe { ProcessIdToSessionId(pid, &mut session) }
        .map_err(|e| DaemonError::Pipe(format!("client session {pid}: {e}")))?;

    // SAFETY: `pid` получен от Win32; запрашиваем минимально необходимый доступ.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|e| DaemonError::Pipe(format!("client process {pid}: {e}")))?;
    // SAFETY: OpenProcess вернул новый хендел; Owned закроет его при drop.
    let process = unsafe { Owned::new(raw) };
    Ok((pid, session, process))
}

/// Проверяет, что клиент pipe — именно наш `gui.exe`, а не любой процесс
/// интерактивного пользователя. Иначе SERVICE (SYSTEM) был бы confused deputy
/// для записи списков, старта/стопа WinDivert и обновлений правил.
fn client_is_trusted_gui_raw(
    pid: u32,
    client_session: u32,
    process: Owned<HANDLE>,
    trusted: &[PathBuf],
) -> Result<bool> {
    if trusted.is_empty() {
        return Ok(false);
    }
    // Политика доверия: ANY интерактивная сессия (>0), где запущен наш GUI.
    // DACL пускает только интерактивных пользователей; сессию 0 (службы) отклоняем.
    // RDP-сессии разрешены намеренно — изоляция нескольких пользователей на одном
    // ПК не поддерживается: тот, кто может запустить наш GUI, управляет обходом.
    // SAFETY: функция без параметров, возвращает ID или u32::MAX.
    let active_session = unsafe { WTSGetActiveConsoleSessionId() };
    if client_session == 0 {
        return Ok(false);
    }
    if active_session != u32::MAX && client_session != active_session {
        tracing::debug!(
            client_session,
            active_session,
            "non-console GUI session accepted"
        );
    }

    let mut buffer = vec![0u16; 32 * 1024];
    let mut size = buffer.len() as u32;
    // SAFETY: buffer живёт до конца вызова, size равен ёмкости в UTF-16-юнитах.
    unsafe {
        QueryFullProcessImageNameW(
            *process,
            PROCESS_NAME_WIN32,
            PWSTR::from_raw(buffer.as_mut_ptr()),
            &mut size,
        )
    }
    .map_err(|e| DaemonError::Pipe(format!("client path {pid}: {e}")))?;

    let path = String::from_utf16_lossy(&buffer[..(size as usize).min(buffer.len())]);
    let path = path.trim_end_matches('\0');
    // Канонизация убирает junction/симлинки в пути клиента.
    let client = std::fs::canonicalize(path)
        .map_err(|e| DaemonError::Pipe(format!("canonical client path: {e}")))?;
    if !trusted.contains(&client) {
        tracing::warn!(
            pid,
            session = client_session,
            path = %path,
            ?trusted,
            "pipe client is not our gui.exe"
        );
    }
    Ok(trusted.contains(&client))
}

/// Событие pipe-сервера для daemon_app.
#[derive(Debug)]
pub enum PipeServerEvent {
    /// Команда от gui + канал для ответа.
    Command {
        /// Разобранная команда.
        cmd: GuiCommand,
        /// Отправитель ответа.
        respond: mpsc::Sender<PipeResponse>,
    },
}

/// Запускает сервер Named Pipe: цикл инстансов, каждое подключение — отдельная задача.
pub async fn run_server(
    pipe_name: &str,
    cmd_tx: mpsc::Sender<PipeServerEvent>,
    events: broadcast::Sender<DaemonEvent>,
    mut shutdown: watch::Receiver<bool>,
    ready: Option<oneshot::Sender<()>>,
) -> Result<()> {
    let descriptor = create_descriptor()?;
    let descriptor_ptr = descriptor.0;
    let mut attrs = SecurityAttrs {
        _descriptor: descriptor,
        attrs: SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor_ptr,
            bInheritHandle: false.into(),
        },
    };

    let mut server = create_instance(pipe_name, true, &mut attrs.attrs)?;
    // SCM должен видеть Running только после реального создания pipe:
    // ошибка дескриптора/инстанса не должна маскироваться как рабочая служба.
    if let Some(ready) = ready {
        let _ = ready.send(());
    }
    let clients = Arc::new(Semaphore::new(MAX_CLIENTS));

    loop {
        // Слот клиента захватываем до accept: лишние подключения не должны
        // даже создавать инстанс pipe и получать доступ к командам ядра.
        let permit = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
                continue;
            }
            permit = clients.clone().acquire_owned() => {
                permit.map_err(|e| DaemonError::Pipe(format!("client semaphore: {e}")))?
            }
        };
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            result = server.connect() => {
                result.map_err(|e| DaemonError::Pipe(format!("connect: {e}")))?;
            }
        }
        let next = create_instance(pipe_name, false, &mut attrs.attrs)?;
        let current = std::mem::replace(&mut server, next);

        let cmd_tx = cmd_tx.clone();
        let events = events.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_client(current, cmd_tx, events).await {
                tracing::debug!(error = %e, "pipe client session ended");
            }
        });
    }
}

/// Обрабатывает одного клиента: читает NDJSON-команды, шлет NDJSON-ответы.
async fn handle_client(
    pipe: NamedPipeServer,
    cmd_tx: mpsc::Sender<PipeServerEvent>,
    events: broadcast::Sender<DaemonEvent>,
) -> Result<()> {
    // PID и хендел процесса захватываем синхронно, пока клиент ещё жив.
    // Всё проверяем до первого await и закрываем хендел: Owned<HANDLE> не Send,
    // поэтому он не должен жить через точки ожидания async-функции.
    let verified = {
        let identity = match client_identity(HANDLE(pipe.as_raw_handle())) {
            Ok(identity) => identity,
            Err(e) => {
                tracing::warn!(error = %e, "failed to identify pipe client");
                return Ok(());
            }
        };
        let (pid, session, process) = identity;
        let trusted = canonical_gui_paths();
        match client_is_trusted_gui_raw(pid, session, process, &trusted) {
            Ok(verified) => verified,
            Err(e) => {
                tracing::warn!(error = %e, "failed to verify pipe client");
                return Ok(());
            }
        }
    };
    if !verified {
        tracing::warn!("rejected pipe connection from an untrusted process");
        return Ok(());
    }
    let (read_half, mut write_half) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read_half);
    let mut commands = 0usize;

    loop {
        let read = tokio::time::timeout(
            CLIENT_IDLE_TIMEOUT,
            read_line_limited(&mut reader, MAX_LINE),
        )
        .await;
        let line = match read {
            Ok(line) => line,
            Err(_) => {
                tracing::debug!("pipe client idle timeout");
                return Ok(());
            }
        };
        let line = match line {
            Ok(Some(line)) => line,
            Ok(None) => return Ok(()), // клиент отключился
            Err(ReadLineError::TooLarge) => {
                let resp = PipeResponse::Err {
                    message: "command too large".into(),
                };
                write_response(&mut write_half, &resp).await?;
                return Ok(());
            }
            Err(ReadLineError::Io(e)) => {
                return Err(DaemonError::Pipe(format!("read: {e}")));
            }
        };

        if line.is_empty() {
            continue;
        }
        commands += 1;
        if commands > MAX_COMMANDS_PER_CLIENT {
            let resp = PipeResponse::Err {
                message: "too many commands on one connection".into(),
            };
            write_response(&mut write_half, &resp).await?;
            return Ok(());
        }

        let cmd = match serde_json::from_slice::<GuiCommand>(&line) {
            Ok(cmd) => cmd,
            Err(e) => {
                let resp = PipeResponse::Err {
                    message: format!("invalid command: {e}"),
                };
                write_response(&mut write_half, &resp).await?;
                continue;
            }
        };

        // Подписка: подтверждаем и переходим в режим стриминга событий.
        if let GuiCommand::Subscribe { protocol_version } = cmd {
            let ack = PipeResponse::Ok {
                data: ResponseData::Ack,
            };
            write_response(&mut write_half, &ack).await?;
            return stream_events(
                write_half,
                events.subscribe(),
                protocol_version.unwrap_or(0),
            )
            .await;
        }

        // Канал ответа на эту конкретную команду.
        let (respond, mut resp_rx) = mpsc::channel::<PipeResponse>(4);
        if cmd_tx
            .send(PipeServerEvent::Command { cmd, respond })
            .await
            .is_err()
        {
            return Ok(()); // daemon остановлен
        }

        match tokio::time::timeout(COMMAND_TIMEOUT, resp_rx.recv()).await {
            Ok(Some(resp)) => write_response(&mut write_half, &resp).await?,
            Ok(None) => return Ok(()),
            Err(_) => {
                tracing::warn!("pipe command timed out");
                return Ok(());
            }
        }
    }
}

/// Ошибка чтения строки.
#[derive(Debug)]
enum ReadLineError {
    /// Строка длиннее лимита.
    TooLarge,
    /// Ошибка ввода-вывода.
    Io(std::io::Error),
}

/// Читает строку до '\n' с ограничением длины (без побайтового read).
async fn read_line_limited<R>(
    reader: &mut R,
    max: usize,
) -> std::result::Result<Option<Vec<u8>>, ReadLineError>
where
    R: AsyncBufRead + Unpin,
{
    let mut out = Vec::with_capacity(512);
    loop {
        let available = reader.fill_buf().await.map_err(ReadLineError::Io)?;
        if available.is_empty() {
            return Ok(if out.is_empty() { None } else { Some(out) });
        }

        let newline = available.iter().position(|b| *b == b'\n');
        let take = newline.unwrap_or(available.len());
        if out.len() + take > max {
            reader.consume(take + usize::from(newline.is_some()));
            return Err(ReadLineError::TooLarge);
        }
        out.extend_from_slice(&available[..take]);
        let consumed = take + usize::from(newline.is_some());
        reader.consume(consumed);

        if newline.is_some() {
            return Ok(Some(out));
        }
    }
}

/// Пишет NDJSON-ответ.
async fn write_response<W>(writer: &mut W, resp: &PipeResponse) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_json_line(writer, resp).await
}

/// Стримит события daemon в подписанный pipe.
///
/// Старый GUI не знает новые варианты событий (`test_cancelled`,
/// `telegram_proxy_state_changed`, `test_progress`): неизвестный вариант
/// оборвал бы его поток событий, поэтому таким подписчикам их не отправляем.
async fn stream_events<W>(
    mut writer: W,
    mut rx: broadcast::Receiver<DaemonEvent>,
    protocol_version: u32,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    loop {
        match rx.recv().await {
            Ok(event) => {
                if (protocol_version < 14 && matches!(event, DaemonEvent::TestCancelled { .. }))
                    || (protocol_version < 16
                        && matches!(event, DaemonEvent::TelegramProxyStateChanged { .. }))
                    || (protocol_version < 18 && matches!(event, DaemonEvent::TestProgress { .. }))
                {
                    continue;
                }
                write_json_line(&mut writer, &event).await?;
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                tracing::warn!(skipped, "gui event subscriber lagged");
            }
            Err(broadcast::error::RecvError::Closed) => return Ok(()),
        }
    }
}

/// Сериализует значение в одну NDJSON-строку и пишет в pipe.
async fn write_json_line<W, T>(writer: &mut W, value: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: serde::Serialize,
{
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    // Медленный клиент не должен блокировать поток раздачи событий.
    match tokio::time::timeout(WRITE_TIMEOUT, writer.write_all(&line)).await {
        Ok(result) => result.map_err(|e| DaemonError::Pipe(format!("write: {e}"))),
        Err(_) => Err(DaemonError::Pipe("write timeout".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_gui_path_is_inside_app_data_dir() {
        let data = crate::paths::data_dir().expect("data dir");
        let expected = data.join("app").join("gui.exe");
        assert!(trusted_gui_paths().contains(&expected));
    }

    #[tokio::test]
    async fn read_line_limited_handles_long_lines() {
        let data = vec![b'a'; MAX_LINE + 10];
        let mut reader = BufReader::new(std::io::Cursor::new(data));
        let result = read_line_limited(&mut reader, MAX_LINE).await;
        assert!(matches!(result, Err(ReadLineError::TooLarge)));
    }

    #[tokio::test]
    async fn read_line_limited_returns_lines() {
        let mut source = Vec::new();
        source.extend_from_slice(b"one\n");
        source.extend_from_slice(b"two");
        let mut reader = BufReader::new(std::io::Cursor::new(source));

        assert_eq!(
            read_line_limited(&mut reader, 16).await.unwrap().unwrap(),
            b"one"
        );
        assert_eq!(
            read_line_limited(&mut reader, 16).await.unwrap().unwrap(),
            b"two"
        );
        assert!(read_line_limited(&mut reader, 16).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn write_json_line_appends_newline() {
        let mut out = Vec::new();
        write_json_line(
            &mut out,
            &PipeResponse::Ok {
                data: ResponseData::Ack,
            },
        )
        .await
        .unwrap();
        assert_eq!(out.last(), Some(&b'\n'));
    }
}
