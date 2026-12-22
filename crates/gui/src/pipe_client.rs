//! Клиент Named Pipe: подключение к daemon, NDJSON-протокол, подписка на события.
//!
//! Чтение строк ограничено по размеру, чтобы поврежденный/враждебный процесс
//! не мог заставить gui выделить неограниченный буфер.

use std::time::Duration;

use shared::{DaemonEvent, GuiCommand, PROTOCOL_VERSION, PipeResponse, ResponseData};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader, ReadHalf};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};

use crate::error::GuiError;

/// Максимальный размер одной NDJSON-строки от daemon (4 МБ).
const MAX_LINE: usize = 4 * 1024 * 1024;

/// Win32 `ERROR_PIPE_BUSY`: все инстансы pipe уже подключены к клиентам.
const ERROR_PIPE_BUSY: i32 = 231;
/// Между `connect()` сервера и созданием следующего инстанса есть короткое
/// окно, в котором новый клиент получает `ERROR_PIPE_BUSY`. При параллельных
/// перечитках UI это ломало чтение списков, хотя служба была жива.
const CONNECT_ATTEMPTS: usize = 20;
const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(25);

/// Клиент daemon по Named Pipe.
#[derive(Clone)]
pub struct PipeClient {
    pipe_name: String,
}

impl PipeClient {
    /// Создает клиент для указанного pipe.
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
        }
    }

    /// Подключается к daemon.
    ///
    /// `ERROR_PIPE_BUSY` здесь не значит «служба недоступна»: сервер успел
    /// отдать текущий инстанс клиенту и ещё не создал следующий. Повторяем
    /// коротко и с задержкой, чтобы перечитывание списков не падало на гонке.
    pub async fn connect(&self) -> Result<NamedPipeClient, GuiError> {
        let mut busy = None;
        for attempt in 0..CONNECT_ATTEMPTS {
            match ClientOptions::new().open(&self.pipe_name) {
                Ok(pipe) => return Ok(pipe),
                Err(e) if is_pipe_busy(&e) => {
                    busy = Some(e);
                    if attempt + 1 < CONNECT_ATTEMPTS {
                        tokio::time::sleep(CONNECT_RETRY_DELAY).await;
                    }
                }
                Err(e) => return Err(GuiError::PipeNotRunning(e.to_string())),
            }
        }
        Err(GuiError::PipeBusy(busy.map_or_else(
            || format!("after {CONNECT_ATTEMPTS} attempts"),
            |e| format!("after {CONNECT_ATTEMPTS} attempts: {e}"),
        )))
    }

    /// Отправляет команду и ждет ответ.
    pub async fn send(&self, cmd: &GuiCommand) -> Result<PipeResponse, GuiError> {
        let pipe = self.connect().await?;
        let (read_half, mut write_half) = tokio::io::split(pipe);
        let mut reader = BufReader::new(read_half);

        write_command(&mut write_half, cmd).await?;
        let line = read_line_limited(&mut reader)
            .await?
            .ok_or(GuiError::PipeClosed)?;
        serde_json::from_slice(&line).map_err(|e| GuiError::Protocol(e.to_string()))
    }

    /// Подписывается на события daemon.
    ///
    /// Daemon подтверждает подписку `Ack`, после чего в этот же pipe идут
    /// NDJSON-события `DaemonEvent`.
    pub async fn subscribe(&self) -> Result<EventStream, GuiError> {
        let pipe = self.connect().await?;
        let (read_half, mut write_half) = tokio::io::split(pipe);
        let mut reader = BufReader::new(read_half);

        write_command(
            &mut write_half,
            &GuiCommand::Subscribe {
                protocol_version: Some(PROTOCOL_VERSION),
            },
        )
        .await?;
        let line = read_line_limited(&mut reader)
            .await?
            .ok_or(GuiError::PipeClosed)?;
        match serde_json::from_slice::<PipeResponse>(&line) {
            Ok(PipeResponse::Ok {
                data: ResponseData::Ack,
            }) => Ok(EventStream { reader }),
            Ok(PipeResponse::Err { message }) => Err(GuiError::Protocol(message)),
            Ok(_) => Err(GuiError::Protocol(
                "unexpected response to subscribe".into(),
            )),
            Err(e) => Err(GuiError::Protocol(e.to_string())),
        }
    }

    /// Проверяет, запущен ли daemon.
    pub async fn is_daemon_running(&self) -> bool {
        self.connect().await.is_ok()
    }

    /// Таймаут-обертка для send.
    pub async fn send_timeout(
        &self,
        cmd: &GuiCommand,
        timeout: Duration,
    ) -> Result<PipeResponse, GuiError> {
        match tokio::time::timeout(timeout, self.send(cmd)).await {
            Ok(result) => result,
            Err(_) => Err(GuiError::Timeout),
        }
    }
}

/// Отличает временную занятость pipe от реальной недоступности службы.
fn is_pipe_busy(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_PIPE_BUSY)
}

/// Поток событий daemon после успешной подписки.
pub struct EventStream {
    reader: BufReader<ReadHalf<NamedPipeClient>>,
}

impl EventStream {
    /// Ждет следующее событие.
    pub async fn next_event(&mut self) -> Result<DaemonEvent, GuiError> {
        loop {
            let line = read_line_limited(&mut self.reader)
                .await?
                .ok_or(GuiError::PipeClosed)?;
            if line.is_empty() {
                continue;
            }
            return serde_json::from_slice(&line)
                .map_err(|e| GuiError::Protocol(format!("bad event: {e}")));
        }
    }
}

/// Пишет команду одной NDJSON-строкой.
async fn write_command<W>(writer: &mut W, cmd: &GuiCommand) -> Result<(), GuiError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut line = serde_json::to_vec(cmd)?;
    line.push(b'\n');
    writer
        .write_all(&line)
        .await
        .map_err(|e| GuiError::PipeIo(e.to_string()))
}

/// Читает строку до '\n' с ограничением размера.
async fn read_line_limited<R>(reader: &mut R) -> Result<Option<Vec<u8>>, GuiError>
where
    R: AsyncBufRead + Unpin,
{
    let mut out = Vec::with_capacity(512);
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| GuiError::PipeIo(e.to_string()))?;
        if available.is_empty() {
            return Ok(if out.is_empty() { None } else { Some(out) });
        }

        let newline = available.iter().position(|b| *b == b'\n');
        let take = newline.unwrap_or(available.len());
        if out.len() + take > MAX_LINE {
            return Err(GuiError::Protocol("daemon response too large".into()));
        }
        out.extend_from_slice(&available[..take]);
        reader.consume(take + usize::from(newline.is_some()));

        if newline.is_some() {
            return Ok(Some(out));
        }
    }
}

/// Читает события daemon (пуш-уведомления) в фоновом режиме.
pub async fn listen_events<F>(pipe_name: &str, mut on_event: F) -> Result<(), GuiError>
where
    F: FnMut(DaemonEvent),
{
    let client = PipeClient::new(pipe_name);
    let mut stream = client.subscribe().await?;
    loop {
        let event = stream.next_event().await?;
        on_event(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_busy_is_distinguished_from_other_errors() {
        assert!(is_pipe_busy(&std::io::Error::from_raw_os_error(
            ERROR_PIPE_BUSY
        )));
        assert!(!is_pipe_busy(&std::io::Error::from_raw_os_error(2)));
    }

    #[tokio::test]
    async fn read_line_limited_rejects_huge_lines() {
        let data = vec![b'a'; MAX_LINE + 1];
        let mut reader = BufReader::new(std::io::Cursor::new(data));
        let result = read_line_limited(&mut reader).await;
        assert!(matches!(result, Err(GuiError::Protocol(_))));
    }

    #[tokio::test]
    async fn read_line_limited_reads_lines() {
        let mut reader = BufReader::new(std::io::Cursor::new(b"one\ntwo\n".to_vec()));
        assert_eq!(
            read_line_limited(&mut reader).await.unwrap().unwrap(),
            b"one"
        );
        assert_eq!(
            read_line_limited(&mut reader).await.unwrap().unwrap(),
            b"two"
        );
        assert!(read_line_limited(&mut reader).await.unwrap().is_none());
    }
}
