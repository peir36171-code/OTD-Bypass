//! Пользовательская конфигурация вариативной паузы для игр.
//!
//! Правила по умолчанию берутся из подписанного манифеста; файл `anticheat.json`
//! в ProgramData хранит только пользовательские изменения. Пока пользователь
//! не редактировал список (`custom_rules == false`), обновление правил обновляет
//! и список античитов без перезапуска службы.

use std::path::PathBuf;

use shared::{AnticheatConfig, AnticheatPauseMode, AnticheatRule, Manifest};

use crate::error::{DaemonError, Result};
use crate::paths;

/// Имя файла настроек в ProgramData.
pub const CONFIG_FILE: &str = "anticheat.json";

/// `FILE_ATTRIBUTE_REPARSE_POINT`: конфиг не должен быть симлинком/junction.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Путь к настройкам паузы для игр.
pub fn config_path() -> Result<PathBuf> {
    Ok(paths::data_dir()?.join(CONFIG_FILE))
}

/// Правила из манифеста: только имена `.exe` (в манифесте встречаются и DLL).
pub fn defaults_from_manifest(manifest: &Manifest) -> AnticheatConfig {
    let mut seen: Vec<String> = Vec::new();
    let rules = manifest
        .anticheat_processes
        .iter()
        .filter_map(|name| {
            let name = name.trim();
            if name.len() > 260
                || !name.to_ascii_lowercase().ends_with(".exe")
                || name.contains('\\')
                || name.contains('/')
            {
                return None;
            }
            let key = name.to_ascii_lowercase();
            if seen.contains(&key) {
                return None;
            }
            seen.push(key);
            Some(AnticheatRule {
                process: name.to_string(),
                enabled: true,
                mode: AnticheatPauseMode::Full,
                delay_secs: 0,
            })
        })
        .collect();
    AnticheatConfig {
        enabled: false,
        scan_interval_secs: shared::ANTICHEAT_RECOMMENDED_INTERVAL_SECS,
        rules,
        custom_rules: false,
    }
}

/// Дефолты манифеста с сохранёнными пользовательскими «включено/интервал».
pub fn defaults_with_preferences(
    manifest: &Manifest,
    enabled: bool,
    scan_interval_secs: u64,
) -> AnticheatConfig {
    let mut cfg = defaults_from_manifest(manifest);
    cfg.enabled = enabled;
    cfg.scan_interval_secs = scan_interval_secs.clamp(
        shared::ANTICHEAT_MIN_INTERVAL_SECS,
        shared::ANTICHEAT_MAX_INTERVAL_SECS,
    );
    cfg
}

/// Загружает конфиг; при отсутствии/битом файле возвращает правила манифеста.
pub fn load(manifest: &Manifest) -> AnticheatConfig {
    let Ok(path) = config_path() else {
        return defaults_from_manifest(manifest);
    };
    if !path.exists() {
        return defaults_from_manifest(manifest);
    }
    // Служба работает под SYSTEM: не читаем перенаправленный файл.
    if let Ok(attrs) = std::fs::symlink_metadata(&path) {
        use std::os::windows::fs::MetadataExt;
        if attrs.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            tracing::warn!("anticheat.json is a reparse point, ignoring");
            return defaults_from_manifest(manifest);
        }
    } else {
        return defaults_from_manifest(manifest);
    }
    match std::fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice::<AnticheatConfig>(&bytes) {
            Ok(cfg) => {
                let cfg = cfg.clamped();
                if cfg.custom_rules {
                    cfg
                } else {
                    // Файл хранит только пользовательские правки. Пока их нет,
                    // список античитов всегда берём из текущего манифеста,
                    // сохраняя лишь удобства пользователя (включение/интервал).
                    defaults_with_preferences(manifest, cfg.enabled, cfg.scan_interval_secs)
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "anticheat.json is invalid, using manifest defaults");
                defaults_from_manifest(manifest)
            }
        },
        Err(e) => {
            tracing::warn!(error = %e, "anticheat.json unreadable, using manifest defaults");
            defaults_from_manifest(manifest)
        }
    }
}

/// Сохраняет конфиг через уникальный tmp + rename.
pub fn save(cfg: &AnticheatConfig) -> Result<()> {
    let cfg = cfg.clone().clamped();
    let path = config_path()?;
    let bytes = serde_json::to_vec_pretty(&cfg)
        .map_err(|e| DaemonError::Manifest(format!("anticheat.json: {e}")))?;
    crate::atomic_write::write(&path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_defaults_skip_dll_and_duplicates() {
        let manifest: Manifest =
            serde_json::from_str(include_str!("../../../assets/manifest.json")).unwrap();
        let cfg = defaults_from_manifest(&manifest);
        assert!(!cfg.enabled);
        assert!(cfg.rules.iter().all(|rule| rule.process.ends_with(".exe")));
        assert!(cfg.rules.iter().any(|rule| rule.process == "vgc.exe"));
        assert_eq!(
            cfg.scan_interval_secs,
            shared::ANTICHEAT_RECOMMENDED_INTERVAL_SECS
        );
        assert!(!cfg.custom_rules);

        let mut raw = manifest.clone();
        raw.anticheat_processes = vec![
            "ACE-Game.dll".into(),
            " VGC.EXE ".into(),
            "vgc.exe".into(),
            "".into(),
        ];
        let cfg = defaults_from_manifest(&raw);
        assert_eq!(cfg.rules.len(), 1);
        assert_eq!(cfg.rules[0].process, "VGC.EXE");
    }

    #[test]
    fn manifest_defaults_keep_only_user_preferences() {
        let manifest: Manifest =
            serde_json::from_str(include_str!("../../../assets/manifest.json")).unwrap();
        let defaults = defaults_with_preferences(&manifest, false, 999);
        assert!(!defaults.enabled);
        assert_eq!(
            defaults.scan_interval_secs,
            shared::ANTICHEAT_MAX_INTERVAL_SECS
        );
        assert!(!defaults.custom_rules);
        assert!(defaults.rules.iter().any(|rule| rule.process == "vgc.exe"));
    }

    #[test]
    fn config_roundtrip_and_clamp() {
        let cfg = AnticheatConfig {
            enabled: true,
            scan_interval_secs: 999,
            rules: vec![AnticheatRule {
                process: "  game.exe ".into(),
                enabled: true,
                mode: AnticheatPauseMode::Udp,
                delay_secs: 999,
            }],
            custom_rules: true,
        };
        let clamped = cfg.clamped();
        assert_eq!(
            clamped.scan_interval_secs,
            shared::ANTICHEAT_MAX_INTERVAL_SECS
        );
        assert_eq!(clamped.rules[0].process, "game.exe");
        assert_eq!(
            clamped.rules[0].delay_secs,
            shared::ANTICHEAT_MAX_DELAY_SECS
        );
        let json = serde_json::to_string(&clamped).unwrap();
        let back: AnticheatConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(clamped, back);
    }
}
