//! OTD-Bypass daemon — библиотека фоновой службы Windows (Session 0, SYSTEM).
//!
//! Отвечает за: запуск и контроль жизни `winws2.exe` (Job Object), тест
//! стратегий группами с изоляцией диапазонами портов, фоновый watchdog, сниффер SNI,
//! мониторинг античитов, загрузку обновлений с проверкой подписи Ed25519
//! и сервер Named Pipe для gui.

pub mod anticheat_config;
pub mod anticheet;
pub mod asn;
pub mod atomic_write;
pub mod auto_pick;
pub mod auto_pick_state;
pub mod core_provider;
pub mod daemon_app;
pub mod dns_guard;
pub mod error;
pub mod experimental_bypass;
pub mod failed_domains;
pub mod general_rotation;
pub mod googlevideo_shadow;
pub mod logs;
pub mod manifest_store;
pub mod mix_builder;
pub mod paths;
pub mod pipe;
pub mod run_state;
pub mod runner;
pub mod service;
pub mod sniffer;
pub mod state;
pub mod strategy_test;
pub mod telegram_proxy;
pub mod tester;
pub mod ui_settings;
pub mod updater;
pub mod user_lists;
pub mod watchdog;
pub mod winws;

use tokio::sync::oneshot;

use crate::error::Result;

/// Запуск daemon в консольном режиме.
pub fn run() -> Result<()> {
    run_with_shutdown(None)
}

/// Запуск daemon с необязательным сигналом остановки (используется службой).
pub fn run_with_shutdown(shutdown: Option<oneshot::Receiver<()>>) -> Result<()> {
    run_with_shutdown_and_ready(shutdown, None)
}

/// То же, но с уведомлением SCM о готовности ядра (pipe-сервер уже поднят).
pub fn run_with_shutdown_and_ready(
    shutdown: Option<oneshot::Receiver<()>>,
    ready: Option<oneshot::Sender<()>>,
) -> Result<()> {
    // WorkerGuard держим до конца работы: иначе последние строки лога потеряются.
    let _log_guard = logs::init()?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("otd-daemon")
        .build()
        .map_err(|e| error::DaemonError::Runtime(e.to_string()))?;

    runtime.block_on(daemon_app::run_main(shutdown, ready))
}
