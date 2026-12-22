//! Инициализация tracing: логи на диск с ротацией по дням + env-фильтр.
//!
//! Используется `non_blocking` writer: запись в файл не блокирует async-рантайм.
//! Возвращаемый `WorkerGuard` нужно держать живым до завершения процесса,
//! иначе последние строки лога потеряются.

use tracing_appender::rolling::{Builder, Rotation};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::error::Result;
use crate::paths;

/// Инициализирует глобальный подписчик tracing.
///
/// Логи пишутся в `<data>/logs/daemon.log.YYYY-MM-DD` (ротация по дням),
/// при заданном `RUST_LOG` дополнительно фильтруются.
pub fn init() -> Result<tracing_appender::non_blocking::WorkerGuard> {
    let dir = paths::log_dir()?;
    // Ограничиваем не только ротацию по дням, но и число файлов: при trace-логе
    // каталог не должен расти бесконечно. Максимум ~7 файлов (n - 1 хранится,
    // ещё один активный).
    let file_appender = Builder::new()
        .rotation(Rotation::DAILY)
        .filename_prefix("daemon.log")
        .max_log_files(8)
        .build(dir)
        .map_err(|e| crate::error::DaemonError::Sync(format!("log appender: {e}")))?;
    let (writer, guard) = tracing_appender::non_blocking(file_appender);

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(writer)
                .with_target(false),
        )
        .init();

    Ok(guard)
}
