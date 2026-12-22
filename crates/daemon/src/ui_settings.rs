//! Настройки GUI (хоткей, подсказка при копировании, интервал проверки обновлений).
//!
//! GUI работает без прав администратора, а дерево `ProgramData` доступно
//! пользователям только на чтение. Поэтому файл пишется службой, а GUI
//! меняет настройки только через команду `SetUiSettings` по Named Pipe.

use std::path::PathBuf;

use shared::UiSettingsConfig;

use crate::error::Result;
use crate::paths;

/// Имя файла настроек в ProgramData.
pub const CONFIG_FILE: &str = "ui_settings.json";

/// Путь к настройкам интерфейса.
pub fn config_path() -> Result<PathBuf> {
    Ok(paths::data_dir()?.join(CONFIG_FILE))
}

/// Загружает настройки; при отсутствии/битом файле возвращает значения по умолчанию.
pub fn load() -> Result<UiSettingsConfig> {
    let path = config_path()?;
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(UiSettingsConfig::default());
        }
        Err(e) => return Err(e.into()),
    };
    match serde_json::from_slice::<UiSettingsConfig>(&bytes) {
        Ok(config) => Ok(config.clamped()),
        // Битый файл не должен блокировать GUI/хоткей: теряются только настройки.
        Err(e) => {
            tracing::warn!(
                "{CONFIG_FILE}: не удалось разобрать ({e}), используем значения по умолчанию"
            );
            Ok(UiSettingsConfig::default())
        }
    }
}

/// Сохраняет настройки через уникальный tmp + rename.
pub fn save(config: &UiSettingsConfig) -> Result<()> {
    let config = config.clone().clamped();
    let path = config_path()?;
    let bytes = serde_json::to_vec_pretty(&config)?;
    crate::atomic_write::write(&path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::{UI_HOTKEY_DEFAULT, UI_UPDATE_CHECK_DEFAULT_SECS};

    #[test]
    fn defaults_and_roundtrip() {
        let config = UiSettingsConfig::default();
        assert_eq!(config.hotkey, UI_HOTKEY_DEFAULT);
        assert!(config.clipboard_hint);
        assert_eq!(
            config.update_check_interval_secs,
            UI_UPDATE_CHECK_DEFAULT_SECS
        );

        let json = serde_json::to_string(&config).unwrap();
        let back: UiSettingsConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(config, back);
    }

    #[test]
    fn clamped_rejects_garbage() {
        let config = UiSettingsConfig {
            hotkey: "ctrl+alt+KeyV\n calc.exe".into(),
            clipboard_hint: false,
            update_check_interval_secs: 1,
            ..UiSettingsConfig::default()
        }
        .clamped();
        assert_eq!(config.hotkey, UI_HOTKEY_DEFAULT);
        assert!(!config.clipboard_hint);
        assert_eq!(config.update_check_interval_secs, 60);
    }
}
