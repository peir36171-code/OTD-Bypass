//! Режим службы Windows: daemon как фоновая служба (Session 0, SYSTEM).
//!
//! Установка: `daemon.exe install`, удаление: `daemon.exe uninstall`,
//! запуск через SCM: `daemon.exe run-as-service`.

use std::ffi::OsString;
use std::sync::Mutex;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::error::{DaemonError, Result};

/// Имя службы Windows.
pub const SERVICE_NAME: &str = "OTDZapretFrame";
/// Отображаемое имя службы.
pub const SERVICE_DISPLAY: &str = "OTD-Bypass (service)";

define_windows_service!(ffi_service_main, service_main);

/// Точка входа службы (вызывается SCM).
fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        tracing::error!(error = %e, "service run failed");
    }
}

/// Запускает dispatcher службы (вызывается из main при запуске как служба).
pub fn dispatch() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

/// Устанавливает службу в SCM.
pub fn install() -> Result<()> {
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CREATE_SERVICE)
            .map_err(|e| DaemonError::Windows(e.to_string()))?;
    let exe = std::env::current_exe()?;

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![OsString::from("run-as-service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    manager
        .create_service(&info, ServiceAccess::QUERY_STATUS)
        .map_err(|e| DaemonError::Windows(e.to_string()))?;
    configure_recovery();
    Ok(())
}

/// Настраивает автоперезапуск службы: SCM поднимет её через 5/15/60 с.
///
/// Без этого падение daemon (SYSTEM) оставляет службу остановленной, и
/// перезапускать winws становится некому. Ошибка не валит установку.
fn configure_recovery() {
    match shared::windows_paths::configure_service_recovery(SERVICE_NAME) {
        Ok(()) => tracing::info!("service recovery actions configured"),
        Err(e) => {
            // Ветка `daemon.exe install` работает до инициализации логов,
            // поэтому дублируем в stderr — иначе причина потеряется.
            eprintln!("WARN: recovery actions are not set: {e}");
            tracing::warn!(error = %e, "recovery actions are not set");
        }
    }
}

/// Удаляет службу из SCM.
pub fn uninstall() -> windows_service::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::DELETE)?;
    service.delete()?;
    Ok(())
}

/// Основной цикл службы: запуск daemon + корректная остановка по Stop/Shutdown.
fn run_service() -> Result<()> {
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let shutdown_tx = Mutex::new(Some(shutdown_tx));

    let status_handle = service_control_handler::register(SERVICE_NAME, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Ok(mut guard) = shutdown_tx.lock()
                && let Some(tx) = guard.take()
            {
                let _ = tx.send(());
            }
            let _ = stop_tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(|e| DaemonError::Windows(e.to_string()))?;

    // Ядро daemon в отдельном потоке: SCM-обработчик не должен блокироваться.
    // `ready` приходит только после подъёма pipe — SCM не должен видеть Running,
    // если инициализация ядра упала.
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (core_tx, core_rx) = mpsc::channel::<bool>();
    let daemon_handle = std::thread::Builder::new()
        .name("otd-daemon-run".into())
        .spawn(move || {
            let ok = crate::run_with_shutdown_and_ready(Some(shutdown_rx), Some(ready_tx)).is_ok();
            if !ok {
                tracing::error!("daemon core failed");
            }
            let _ = core_tx.send(ok);
        })
        .map_err(|e| DaemonError::Windows(e.to_string()))?;

    if ready_rx.blocking_recv().is_err() {
        let _ = daemon_handle.join();
        let status = status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            0,
            Duration::default(),
            ServiceExitCode::ServiceSpecific(1),
        );
        let _ = status_handle.set_service_status(status);
        return Err(DaemonError::Windows(
            "daemon core failed before ready".into(),
        ));
    }

    status_handle
        .set_service_status(status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            0,
            Duration::default(),
            ServiceExitCode::NO_ERROR,
        ))
        .map_err(|e| DaemonError::Windows(e.to_string()))?;

    // Ждем Stop/Shutdown от SCM. Падение ядра тоже завершает ожидание:
    // SCM не должен оставаться в Running после выхода daemon.
    let mut core_failed = false;
    loop {
        match stop_rx.recv_timeout(Duration::from_millis(250)) {
            Ok(()) => break,
            Err(RecvTimeoutError::Timeout) => match core_rx.try_recv() {
                Ok(ok) => {
                    core_failed = !ok;
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => continue,
                Err(mpsc::TryRecvError::Disconnected) => break,
            },
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    status_handle
        .set_service_status(status(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            1,
            Duration::from_secs(5),
            ServiceExitCode::NO_ERROR,
        ))
        .map_err(|e| DaemonError::Windows(e.to_string()))?;

    let _ = daemon_handle.join();

    status_handle
        .set_service_status(status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            0,
            Duration::default(),
            if core_failed {
                ServiceExitCode::ServiceSpecific(2)
            } else {
                ServiceExitCode::NO_ERROR
            },
        ))
        .map_err(|e| DaemonError::Windows(e.to_string()))?;

    if core_failed {
        return Err(DaemonError::Windows("daemon core exited with error".into()));
    }

    Ok(())
}

/// Формирует ServiceStatus.
fn status(
    state: ServiceState,
    accepted: ServiceControlAccept,
    checkpoint: u32,
    wait_hint: Duration,
    exit_code: ServiceExitCode,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accepted,
        exit_code,
        checkpoint,
        wait_hint,
        process_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_is_stable() {
        assert_eq!(SERVICE_NAME, "OTDZapretFrame");
    }
}
