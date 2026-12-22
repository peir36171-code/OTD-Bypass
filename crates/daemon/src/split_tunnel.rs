//! Split tunneling: персистентный список процессов, для которых применяется обход.
//!
//! Ограничение: `winws.exe` (WinDivert) не умеет фильтровать трафик по процессу —
//! в языке фильтров WinDivert нет PID. Поэтому daemon хранит выбор пользователя,
//! валидирует его и отдает в GUI; фактическое применение требует внешнего
//! per-process маршрутизатора (WFP callout / прокси) и пока не включено.
//! Это ограничение явно показывается в интерфейсе.

use std::path::PathBuf;

use shared::SplitTunnelConfig;

use crate::error::{DaemonError, Result};
use crate::paths;

/// Максимальное число процессов в списке.
pub const MAX_PROCESSES: usize = 256;
/// Имя файла конфигурации в ProgramData.
pub const FILE_NAME: &str = "split_tunnel.json";

/// Путь к файлу конфигурации.
pub fn config_path() -> Result<PathBuf> {
    Ok(paths::data_dir()?.join(FILE_NAME))
}

/// Загружает конфигурацию; при отсутствии файла возвращает пустой список.
pub fn load() -> Result<SplitTunnelConfig> {
    let path = config_path()?;
    if !path.exists() {
        return Ok(SplitTunnelConfig::default());
    }
    let bytes = std::fs::read(&path)?;
    let cfg: SplitTunnelConfig = serde_json::from_slice(&bytes)
        .map_err(|e| DaemonError::Manifest(format!("split_tunnel.json: {e}")))?;
    validate(&cfg)?;
    Ok(cfg)
}

/// Атомарно сохраняет конфигурацию (уникальный tmp + rename).
pub fn save(cfg: &SplitTunnelConfig) -> Result<()> {
    validate(cfg)?;
    let path = config_path()?;
    let bytes = serde_json::to_vec_pretty(cfg)?;
    crate::atomic_write::write(&path, &bytes)
}

/// Проверяет список процессов: непустые `*.exe`, без путей наружу, лимит размера.
pub fn validate(cfg: &SplitTunnelConfig) -> Result<()> {
    if cfg.processes.len() > MAX_PROCESSES {
        return Err(DaemonError::Manifest(format!(
            "split tunneling: too many processes (max {MAX_PROCESSES})"
        )));
    }
    for process in &cfg.processes {
        let name = process.rsplit(['/', '\\']).next().unwrap_or(process);
        if name.is_empty() || name.len() > 260 {
            return Err(DaemonError::Manifest(format!(
                "split tunneling: invalid process '{process}'"
            )));
        }
        if !name.to_ascii_lowercase().ends_with(".exe") {
            return Err(DaemonError::Manifest(format!(
                "split tunneling: '{process}' is not an .exe"
            )));
        }
        if name.contains(':') || name.contains('\0') {
            return Err(DaemonError::Manifest(format!(
                "split tunneling: invalid characters in '{process}'"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_exe_names_and_paths() {
        let cfg = SplitTunnelConfig {
            processes: vec!["game.exe".into(), r"C:\Games\Client\client.exe".into()],
            whitelist_mode: true,
        };
        assert!(validate(&cfg).is_ok());
    }

    #[test]
    fn rejects_non_exe_and_control_chars() {
        let cfg = SplitTunnelConfig {
            processes: vec!["browser".into()],
            whitelist_mode: false,
        };
        assert!(validate(&cfg).is_err());

        let cfg = SplitTunnelConfig {
            processes: vec!["bad\0.exe".into()],
            whitelist_mode: false,
        };
        assert!(validate(&cfg).is_err());
    }

    #[test]
    fn rejects_too_many() {
        let cfg = SplitTunnelConfig {
            processes: (0..=MAX_PROCESSES).map(|i| format!("p{i}.exe")).collect(),
            whitelist_mode: false,
        };
        assert!(validate(&cfg).is_err());
    }
}
            processes: (0..=MAX_PROCESSES).map(|i| format!("p{i}.exe")).collect(),
            whitelist_mode: false,
        };
        assert!(validate(&cfg).is_err());
    }
}
