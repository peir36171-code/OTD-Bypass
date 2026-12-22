//! Журнал сбойных доменов: ошибки «Открыть через обход» и данные сниффера.
//!
//! Файл лежит рядом с другими managed-данными службы и не входит в бандл
//! правил, поэтому обновление Flowseal его не затирает. Ограничение размера
//! не даёт журналу расти бесконечно.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use shared::FailedDomain;

use crate::error::{DaemonError, Result};
use crate::paths;
use crate::user_lists;

const FILE_NAME: &str = "failed_domains.json";
const MAX_ENTRIES: usize = 200;
const MAX_REASON_BYTES: usize = 160;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    domains: Vec<FailedDomain>,
}

fn file_path() -> Result<PathBuf> {
    Ok(paths::data_dir()?.join(FILE_NAME))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

fn sorted(mut domains: Vec<FailedDomain>) -> Vec<FailedDomain> {
    domains.sort_by(|a, b| {
        b.last_seen_ms
            .cmp(&a.last_seen_ms)
            .then_with(|| a.host.cmp(&b.host))
    });
    domains
}

/// Читает журнал; битый файл воспринимается как пустой.
pub fn load() -> Vec<FailedDomain> {
    let Ok(path) = file_path() else {
        return Vec::new();
    };
    load_in(&path)
}

fn load_in(path: &std::path::Path) -> Vec<FailedDomain> {
    if user_lists::ensure_safe_dir(path).is_err() {
        return Vec::new();
    }
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    let Ok(stored) = serde_json::from_slice::<Stored>(&bytes) else {
        return Vec::new();
    };
    sorted(
        stored
            .domains
            .into_iter()
            .filter(|entry| !entry.host.is_empty() && entry.host.len() <= 253)
            .take(MAX_ENTRIES)
            .collect(),
    )
}

fn save_in(path: &std::path::Path, domains: &[FailedDomain]) -> Result<Vec<FailedDomain>> {
    user_lists::ensure_safe_dir(path)?;
    let bytes = serde_json::to_vec_pretty(&Stored {
        domains: domains.to_vec(),
    })?;
    crate::atomic_write::write(path, &bytes)?;
    Ok(sorted(domains.to_vec()))
}

/// Добавляет сбой или увеличивает счётчик существующего домена.
pub fn record(raw_host: &str, raw_reason: &str) -> Result<Vec<FailedDomain>> {
    record_in(&file_path()?, raw_host, raw_reason)
}

fn record_in(
    path: &std::path::Path,
    raw_host: &str,
    raw_reason: &str,
) -> Result<Vec<FailedDomain>> {
    let host = user_lists::validate_domain(raw_host).map_err(DaemonError::Domain)?;
    let reason: String = raw_reason.trim().chars().take(MAX_REASON_BYTES).collect();
    let reason = if reason.is_empty() {
        "unknown".to_string()
    } else {
        reason
    };
    let now = now_ms();
    let mut domains = load_in(path);
    if let Some(entry) = domains.iter_mut().find(|entry| entry.host == host) {
        entry.count = entry.count.saturating_add(1);
        entry.reason = reason;
        entry.last_seen_ms = now;
    } else {
        domains.push(FailedDomain {
            host,
            reason,
            count: 1,
            first_seen_ms: now,
            last_seen_ms: now,
        });
    }
    if domains.len() > MAX_ENTRIES {
        let mut trimmed = sorted(domains);
        trimmed.truncate(MAX_ENTRIES);
        domains = trimmed;
    }
    save_in(path, &domains)
}

/// Убирает один домен из журнала.
pub fn remove(raw_host: &str) -> Result<Vec<FailedDomain>> {
    remove_in(&file_path()?, raw_host)
}

fn remove_in(path: &std::path::Path, raw_host: &str) -> Result<Vec<FailedDomain>> {
    let host = user_lists::validate_domain(raw_host).map_err(DaemonError::Domain)?;
    let domains: Vec<_> = load_in(path)
        .into_iter()
        .filter(|entry| entry.host != host)
        .collect();
    save_in(path, &domains)
}

/// Полностью очищает журнал.
pub fn clear() -> Result<Vec<FailedDomain>> {
    clear_in(&file_path()?)
}

fn clear_in(path: &std::path::Path) -> Result<Vec<FailedDomain>> {
    save_in(path, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("otd-failed-{}-{name}.json", std::process::id()))
    }

    #[test]
    fn reason_is_limited_and_host_normalized() {
        let path = temp_file("reason");
        let reason = "x".repeat(MAX_REASON_BYTES + 50);
        let domains = record_in(&path, "https://WWW.Example.com/path", &reason).unwrap();
        let entry = domains
            .iter()
            .find(|entry| entry.host == "www.example.com")
            .unwrap();
        assert_eq!(entry.reason.len(), MAX_REASON_BYTES);
        assert_eq!(entry.count, 1);
        clear_in(&path).unwrap();
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn repeated_failure_increments_counter() {
        let path = temp_file("counter");
        record_in(&path, "example.org", "timeout").unwrap();
        record_in(&path, "example.org", "timeout").unwrap();
        let domains = load_in(&path);
        let entry = domains
            .iter()
            .find(|entry| entry.host == "example.org")
            .unwrap();
        assert_eq!(entry.count, 2);
        assert!(
            !remove_in(&path, "example.org")
                .unwrap()
                .iter()
                .any(|e| e.host == "example.org")
        );
        clear_in(&path).unwrap();
        std::fs::remove_file(path).ok();
    }
}
