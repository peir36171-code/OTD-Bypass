//! Последнее состояние обхода между перезапусками службы.
//!
//! Установка новой сборки, обновление exe и падение daemon останавливают
//! `winws.exe`. Без сохранённого намерения пользователь оставался бы без
//! обхода до ручного «Запустить», хотя сайты уже добавлены в списки.
//! Файл маленький и читается от SYSTEM, поэтому валидируется как недоверенный:
//! только обычный файл, без reparse point и с жёстким лимитом размера.

use std::os::windows::fs::MetadataExt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use shared::{MixStrategySelection, StrategyMode};

use crate::atomic_write;
use crate::error::Result;
use crate::paths;

/// Имя файла состояния в каталоге данных.
const STATE_FILE: &str = "run_state.json";
/// Предельный размер файла: подменённый или мусорный файл отвергается.
const MAX_BYTES: u64 = 4 * 1024;
/// Флаг reparse point (симлинк/junction).
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Что делать с обходом после старта службы.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunState {
    /// Обход должен быть поднят автоматически.
    #[serde(default)]
    pub running: bool,
    /// Последняя рабочая стратегия.
    ///
    /// В режиме адаптивного микса это единая стратегия/fallback: суммарное
    /// поле сохраняется, чтобы откат на старую сборку не терял намерение.
    #[serde(default)]
    pub strategy_id: Option<String>,
    /// Режим обхода; отсутствие поля в старом файле — единая стратегия.
    #[serde(default, skip_serializing_if = "is_single_mode")]
    pub strategy_mode: StrategyMode,
    /// Явный выбор стратегий групп адаптивного микса.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mix_selection: Option<MixStrategySelection>,
    /// Стартовый автоподбор подавлен явным выборочным тестом.
    ///
    /// Поле с `default`: старый файл читается как `false`, а старая версия
    /// daemon просто игнорирует неизвестное поле в новом файле.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suppress_auto_pick: bool,
    /// Когда selective подавил автоподбор, мс Unix-времени.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub suppress_auto_pick_at_ms: u64,
    /// Версия правил, для которой действует подавление.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub suppress_auto_pick_rules_version: String,
}

fn is_single_mode(mode: &StrategyMode) -> bool {
    *mode == StrategyMode::Single
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// Путь к файлу состояния.
fn path() -> Result<PathBuf> {
    Ok(paths::data_dir()?.join(STATE_FILE))
}

/// Читает сохранённое состояние; при любой проблеме — «не запускать».
///
/// Ошибка чтения не считается фатальной: служба должна подниматься даже с
/// испорченным файлом состояния.
pub fn load() -> RunState {
    let Ok(path) = path() else {
        return RunState::default();
    };
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return RunState::default();
    };
    if !meta.is_file()
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || meta.len() > MAX_BYTES
    {
        return RunState::default();
    }
    let Ok(bytes) = std::fs::read(&path) else {
        return RunState::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "run state unreadable, autostart disabled");
        RunState::default()
    })
}

/// Сохраняет состояние атомарной записью.
pub fn save(state: &RunState) -> Result<()> {
    let bytes = serde_json::to_vec(state)?;
    atomic_write::write(&path()?, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_state_roundtrip() {
        let state = RunState {
            running: true,
            strategy_id: Some("flowseal-general".into()),
            strategy_mode: StrategyMode::AdaptiveMix,
            mix_selection: Some(MixStrategySelection {
                youtube_google: "yt-badseq".into(),
                discord: "discord-general".into(),
                general: "flowseal-general".into(),
            }),
            suppress_auto_pick: true,
            suppress_auto_pick_at_ms: 1_700_000_000_000,
            suppress_auto_pick_rules_version: "2026.11".into(),
        };
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(serde_json::from_str::<RunState>(&json).unwrap(), state);
    }

    #[test]
    fn run_state_defaults_on_empty_json() {
        let state: RunState = serde_json::from_str("{}").unwrap();
        assert!(!state.running);
        assert!(state.strategy_id.is_none());
        assert_eq!(state.strategy_mode, StrategyMode::Single);
        assert!(state.mix_selection.is_none());
        assert!(!state.suppress_auto_pick);
        assert_eq!(state.suppress_auto_pick_at_ms, 0);
        assert!(state.suppress_auto_pick_rules_version.is_empty());
    }
}
