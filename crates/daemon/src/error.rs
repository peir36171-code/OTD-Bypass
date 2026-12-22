//! Ошибки daemon: единый enum на `thiserror`, никакого `unwrap` вне тестов.

use std::path::PathBuf;

/// Ошибка daemon.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// Ошибка инициализации tokio-рантайма.
    #[error("runtime init failed: {0}")]
    Runtime(String),

    /// Проблема с файлами/каталогами данных.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// `winws.exe` или файлы zapret не найдены.
    #[error("zapret binary not found: {0}")]
    ZapretMissing(PathBuf),

    /// Не удалось запустить/остановить `winws.exe`.
    #[error("winws process error: {0}")]
    Winws(String),

    /// Собственный `winws2` не подтверждённо остановлен: процесс ещё может жить,
    /// поэтому нельзя показывать Stopped/Paused и гасить сохранённую сессию.
    #[error("winws still running: {0}")]
    WinwsStillRunning(String),

    /// Запуск заблокирован уже запущенным (чужим или оставшимся) `winws2`,
    /// либо отсутствие такого процесса не удалось подтвердить сканированием.
    /// Собственный процесс при этом гарантированно не запущен.
    #[error("winws already running: {0}")]
    WinwsAlreadyRunning(String),

    /// Ошибка сетевого теста стратегий.
    #[error("tester error: {0}")]
    Tester(String),

    /// Ошибка сниффера WinDivert.
    #[error("sniffer error: {0}")]
    Sniffer(String),

    /// Ошибка Named Pipe.
    #[error("named pipe error: {0}")]
    Pipe(String),

    /// Ошибка определения провайдера (ASN).
    #[error("asn lookup error: {0}")]
    Asn(String),

    /// Ошибка загрузки/проверки обновлений.
    #[error("updater error: {0}")]
    Updater(String),

    /// Некорректный manifest.json.
    #[error("manifest error: {0}")]
    Manifest(String),

    /// Ошибка изменения пользовательских списков доменов.
    #[error("domain list error: {0}")]
    Domain(String),

    /// Ошибка Windows API.
    #[error("windows api error: {0}")]
    Windows(String),

    /// Ошибка сериализации.
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    /// Ошибка встроенного Telegram-прокси.
    #[error("telegram proxy error: {0}")]
    TelegramProxy(String),

    /// Внутренняя ошибка мьютекса/канала.
    #[error("internal sync error: {0}")]
    Sync(String),
}

/// Результат daemon.
pub type Result<T> = std::result::Result<T, DaemonError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display() {
        let e = DaemonError::Winws("boom".into());
        assert_eq!(e.to_string(), "winws process error: boom");
    }
}
