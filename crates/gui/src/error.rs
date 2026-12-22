//! Ошибки GUI.

/// Ошибка GUI/pipe-клиента.
#[derive(Debug, thiserror::Error)]
pub enum GuiError {
    /// Daemon не запущен.
    #[error("daemon not running: {0}")]
    PipeNotRunning(String),

    /// Все инстансы pipe заняты дольше ожидаемого.
    #[error("pipe busy: {0}")]
    PipeBusy(String),

    /// Pipe закрылся.
    #[error("pipe closed")]
    PipeClosed,

    /// Ошибка ввода-вывода pipe.
    #[error("pipe io: {0}")]
    PipeIo(String),

    /// Ошибка протокола (невалидный JSON).
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Таймаут.
    #[error("operation timed out")]
    Timeout,

    /// Ошибка ввода-вывода.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    /// Ошибка сериализации.
    #[error("serialization: {0}")]
    Serde(#[from] serde_json::Error),

    /// Ошибка Windows API (иконки процессов).
    #[error("windows api: {0}")]
    Windows(String),
}

/// Результат GUI.
pub type GuiResult<T> = Result<T, GuiError>;
