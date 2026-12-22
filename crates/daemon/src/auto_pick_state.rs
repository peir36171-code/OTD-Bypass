//! Отметка о последнем автоподборе стратегии.
//!
//! Полный тест стратегий на старте поднимает несколько winws-процессов, поэтому
//! повторять его при каждом перезапуске службы нельзя. Файл привязан к версии
//! правил: как только правила обновились, подбор запускается заново.

use std::os::windows::fs::MetadataExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::atomic_write;
use crate::error::Result;
use crate::paths;

const STATE_FILE: &str = "auto_pick_state.json";
const MAX_BYTES: u64 = 4 * 1024;
/// Повторяем «самые рабочие для сети» не чаще одного раза в 12 часов.
pub const RERUN_AFTER: u64 = 12 * 60 * 60 * 1000;
const REPARSE: u32 = 0x400;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoPickState {
    #[serde(default)]
    pub last_run_ms: u64,
    #[serde(default)]
    pub rules_version: String,
    #[serde(default)]
    pub chosen: String,
}

fn path() -> Result<PathBuf> {
    Ok(paths::data_dir()?.join(STATE_FILE))
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// Свежая ли метка времени относительно `now_ms`.
///
/// Метка из будущего свежей не считается: сдвиг часов или повреждённый файл
/// состояния не должны продлевать срок её действия.
pub fn timestamp_is_fresh(now_ms: u64, timestamp_ms: u64, max_age_ms: u64) -> bool {
    timestamp_ms <= now_ms && now_ms - timestamp_ms < max_age_ms
}

/// Запись считается недоверенной: задача от SYSTEM не должна идти по symlink.
pub fn load() -> Option<AutoPickState> {
    let path = path().ok()?;
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.file_attributes() & REPARSE != 0 || meta.len() > MAX_BYTES {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    serde_json::from_slice::<AutoPickState>(&bytes).ok()
}

pub fn save(state: &AutoPickState) -> Result<()> {
    let bytes = serde_json::to_vec(state)?;
    atomic_write::write(&path()?, &bytes)
}

/// Чистое решение о сроке автоподбора для заданного момента времени.
///
/// Метка из будущего не считается свежей и не откладывает подбор до своей
/// даты: сдвиг часов не должен продлевать действие прежнего запуска.
fn is_due_at(now_ms: u64, state: Option<&AutoPickState>, rules_version: &str) -> bool {
    let Some(state) = state else {
        return true;
    };
    state.rules_version != rules_version
        || !timestamp_is_fresh(now_ms, state.last_run_ms, RERUN_AFTER)
}

/// Стирает метку последнего автоподбора из будущего, сохраняя остальные поля.
///
/// Без перезаписи файла такая метка «дозрела» бы после наступления своей
/// даты и отложила автоподбор, хотя действующим запуском не была.
pub fn clear_future_last_run(state: &mut AutoPickState, now_ms: u64) -> bool {
    if state.last_run_ms <= now_ms {
        return false;
    }
    state.last_run_ms = 0;
    true
}

/// Результат проверки срока автоподбора.
pub struct DueCheck {
    /// Нужно ли запускать стартовый тест.
    pub due: bool,
    /// Очищенное состояние, которое не удалось записать и нужно повторить.
    pub pending_cleanup: Option<AutoPickState>,
}

/// Чистое решение о сроке и очистке будущей метки для заданного момента.
fn due_check_at(
    now_ms: u64,
    state: Option<AutoPickState>,
    rules_version: &str,
) -> (bool, Option<AutoPickState>) {
    let Some(mut state) = state else {
        return (true, None);
    };
    if clear_future_last_run(&mut state, now_ms) {
        return (true, Some(state));
    }
    (is_due_at(now_ms, Some(&state), rules_version), None)
}

/// Нужно ли запускать стартовый тест: первый запуск, смена правил или >=12 часов.
///
/// Будущая `last_run_ms` сразу очищается в файле. Если запись временно не
/// удалась, очищенное состояние возвращается вызывающему для повтора, а
/// автоподбор всё равно считается наступившим.
pub fn check_due(rules_version: &str) -> DueCheck {
    let (due, cleanup) = due_check_at(now_ms(), load(), rules_version);
    let pending_cleanup = match cleanup {
        Some(state) => match save(&state) {
            Ok(()) => None,
            Err(e) => {
                tracing::warn!(error = %e, "future auto-pick state cleanup save failed");
                Some(state)
            }
        },
        None => None,
    };
    DueCheck {
        due,
        pending_cleanup,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_from_future_is_not_fresh() {
        let now = 1_700_000_000_000;
        assert!(timestamp_is_fresh(now, now, RERUN_AFTER));
        assert!(timestamp_is_fresh(now, now - RERUN_AFTER + 1, RERUN_AFTER));
        assert!(!timestamp_is_fresh(now, now - RERUN_AFTER, RERUN_AFTER));
        assert!(!timestamp_is_fresh(now, now + 1, RERUN_AFTER));
    }

    #[test]
    fn auto_pick_due_only_when_last_run_is_not_fresh() {
        let now = 1_700_000_000_000;
        let state = |last_run_ms| AutoPickState {
            last_run_ms,
            rules_version: "2026.11".into(),
            chosen: String::new(),
        };

        assert!(!is_due_at(now, Some(&state(now)), "2026.11"));
        assert!(!is_due_at(
            now,
            Some(&state(now - RERUN_AFTER + 1)),
            "2026.11"
        ));
        assert!(is_due_at(now, Some(&state(now - RERUN_AFTER)), "2026.11"));
        assert!(is_due_at(now, Some(&state(now + 1)), "2026.11"));
        assert!(is_due_at(now, Some(&state(now)), "2026.12"));
        assert!(is_due_at(now, None, "2026.11"));
    }

    #[test]
    fn future_last_run_is_cleared_without_losing_other_fields() {
        let now = 1_700_000_000_000;
        let state = AutoPickState {
            last_run_ms: now + 1,
            rules_version: "2026.11".into(),
            chosen: "flowseal-general".into(),
        };

        let (due, cleanup) = due_check_at(now, Some(state), "2026.11");
        assert!(due);
        let cleanup = cleanup.unwrap();
        assert_eq!(cleanup.last_run_ms, 0);
        assert_eq!(cleanup.rules_version, "2026.11");
        assert_eq!(cleanup.chosen, "flowseal-general");

        let fresh = AutoPickState {
            last_run_ms: now,
            rules_version: "2026.11".into(),
            chosen: String::new(),
        };
        assert_eq!(due_check_at(now, Some(fresh), "2026.11"), (false, None));

        let exactly_due = AutoPickState {
            last_run_ms: now - RERUN_AFTER,
            rules_version: "2026.11".into(),
            chosen: String::new(),
        };
        assert_eq!(
            due_check_at(now, Some(exactly_due), "2026.11"),
            (true, None)
        );
    }

    #[test]
    fn state_roundtrip() {
        let state = AutoPickState {
            last_run_ms: 1_700_000_000_000,
            rules_version: "2026.11".into(),
            chosen: "flowseal-general".into(),
        };
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(serde_json::from_str::<AutoPickState>(&json).unwrap(), state);
    }

    #[test]
    fn empty_json_is_usable() {
        let state: AutoPickState = serde_json::from_str("{}").unwrap();
        assert_eq!(state.last_run_ms, 0);
        assert!(state.chosen.is_empty());
    }
}
