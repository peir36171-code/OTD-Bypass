use daemon::error::Result;

fn main() -> Result<()> {
    // CLI: daemon.exe install | uninstall | run-as-service | (без аргументов = консоль)
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("install") => {
            daemon::service::install()
                .map_err(|e| daemon::error::DaemonError::Windows(e.to_string()))?;
            println!(
                "Служба '{}' установлена и запустится автоматически.",
                daemon::service::SERVICE_NAME
            );
            Ok(())
        }
        Some("uninstall") => {
            daemon::service::uninstall()
                .map_err(|e| daemon::error::DaemonError::Windows(e.to_string()))?;
            println!("Служба '{}' удалена.", daemon::service::SERVICE_NAME);
            Ok(())
        }
        Some("run-as-service") => {
            daemon::service::dispatch()
                .map_err(|e| daemon::error::DaemonError::Windows(e.to_string()))?;
            Ok(())
        }
        _ => daemon::run(),
    }
}
