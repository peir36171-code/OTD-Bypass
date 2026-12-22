//! Вариативный детектор античитов: сканирует процессы и сообщает,
//! какую паузу применить для найденного правила (полную или только UDP).
//!
//! Правила редактируются в GUI и приходят из `anticheat.json`; интервал,
//! режим и задержка применяются на лету, без перезапуска службы.

use std::path::Path;
use std::time::Duration;

use shared::{AnticheatConfig, AnticheatPauseMode, AnticheatRule};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// Одно совпадение правила при сканировании процессов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnticheatDetection {
    /// Имя процесса (для логов и события в GUI).
    pub process: String,
    /// Какую паузу применить.
    pub mode: AnticheatPauseMode,
    /// Задержка перед паузой, секунды.
    pub delay_secs: u64,
}

/// Результат одного прохода сканера.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnticheatScan {
    /// Подходящих процессов нет.
    Clear,
    /// Найден процесс из правил; `mode` и `delay_secs` — из сработавшего правила.
    Detected {
        /// Имя процесса (для логов и события в GUI).
        process: String,
        /// Какую паузу применить.
        mode: AnticheatPauseMode,
        /// Задержка перед паузой, секунды.
        delay_secs: u64,
    },
}

/// Сканер античитов с пользовательскими правилами.
pub struct AnticheatMonitor {
    config: AnticheatConfig,
    system: System,
}

impl AnticheatMonitor {
    /// `sysinfo::System::new` может вернуть ошибку инициализации — вызывающий
    /// код должен решить, отключать ли мониторинг античитов.
    pub fn new(config: AnticheatConfig) -> std::result::Result<Self, sysinfo::Error> {
        Ok(Self {
            config,
            system: System::new()?,
        })
    }

    /// Применяет новые правила без пересоздания `System`.
    pub fn set_config(&mut self, config: AnticheatConfig) {
        self.config = config;
    }

    /// Все совпадения за один проход: нужно, чтобы задержки нескольких
    /// античитов не сбрасывали друг друга.
    pub fn scan_all(&mut self) -> Vec<AnticheatDetection> {
        let refresh = ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet);
        self.system
            .refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);

        let mut found = Vec::new();
        for process in self.system.processes().values() {
            let name = process.name().to_string_lossy();
            if let Some(rule) = self.rule_for(&name, process.exe()) {
                found.push(AnticheatDetection {
                    process: name.into_owned(),
                    mode: rule.mode,
                    delay_secs: rule.delay_secs,
                });
            }
        }
        found
    }

    /// Один проход для тестов: первое совпадение или `Clear`.
    pub fn scan(&mut self) -> AnticheatScan {
        match self.scan_all().into_iter().next() {
            Some(detection) => AnticheatScan::Detected {
                process: detection.process,
                mode: detection.mode,
                delay_secs: detection.delay_secs,
            },
            None => AnticheatScan::Clear,
        }
    }

    /// Ищет первое активное правило для имени или полного пути процесса.
    fn rule_for(&self, name: &str, exe: Option<&Path>) -> Option<&AnticheatRule> {
        if self.config.rules.is_empty() {
            return None;
        }
        let name = name.to_ascii_lowercase();
        let exe = exe.map(|path| path.to_string_lossy().to_ascii_lowercase());
        self.config.rules.iter().find(|rule| {
            if !rule.enabled {
                return false;
            }
            let pattern = rule.process.to_ascii_lowercase();
            if name == pattern {
                return true;
            }
            let Some(exe) = exe.as_deref() else {
                return false;
            };
            if pattern.contains('\\') || pattern.contains('/') {
                // Правило вида "\\EasyAntiCheat\\" или полный путь к games\game.exe.
                exe.contains(&pattern)
            } else {
                exe.rsplit(['\\', '/'])
                    .next()
                    .is_some_and(|file| file == pattern)
            }
        })
    }

    /// Текущий интервал сканирования из конфига.
    pub fn scan_interval(&self) -> Duration {
        Duration::from_secs(self.config.scan_interval_secs.max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(rules: Vec<AnticheatRule>) -> AnticheatConfig {
        AnticheatConfig {
            enabled: true,
            scan_interval_secs: 3,
            rules,
            custom_rules: true,
        }
    }

    fn rule(process: &str) -> AnticheatRule {
        AnticheatRule {
            process: process.into(),
            enabled: true,
            mode: AnticheatPauseMode::Full,
            delay_secs: 0,
        }
    }

    #[test]
    fn scan_finds_nothing_for_normal_processes() {
        let mut monitor = AnticheatMonitor::new(config(vec![rule("otd-nonexistent.exe")])).unwrap();
        assert_eq!(monitor.scan(), AnticheatScan::Clear);
    }

    #[test]
    fn watchlist_matching_case_insensitive() {
        let monitor =
            AnticheatMonitor::new(config(vec![rule("VGC.EXE"), rule("faceitclient.exe")])).unwrap();
        let found = monitor.rule_for("vgc.exe", None);
        assert!(found.is_some_and(|r| r.process == "VGC.EXE"));
        assert!(monitor.rule_for("faceitclient.EXE", None).is_some());
        assert!(monitor.rule_for("chrome.exe", None).is_none());
    }

    #[test]
    fn path_rules_match_exe_and_disabled_are_ignored() {
        let mut path_rule = rule("\\EasyAntiCheat\\EasyAntiCheat.exe");
        path_rule.mode = AnticheatPauseMode::Udp;
        path_rule.delay_secs = 5;
        let mut disabled = rule("vgc.exe");
        disabled.enabled = false;
        let monitor = AnticheatMonitor::new(config(vec![path_rule, disabled])).unwrap();

        let found = monitor
            .rule_for(
                "EasyAntiCheat.exe",
                Some(Path::new(r"C:\Games\EasyAntiCheat\EasyAntiCheat.exe")),
            )
            .unwrap();
        assert_eq!(found.mode, AnticheatPauseMode::Udp);
        assert_eq!(found.delay_secs, 5);
        assert!(monitor.rule_for("vgc.exe", None).is_none());
    }

    #[test]
    fn set_config_applies_rules_without_restart() {
        let mut monitor = AnticheatMonitor::new(config(vec![rule("old.exe")])).unwrap();
        assert!(monitor.rule_for("new.exe", None).is_none());
        monitor.set_config(config(vec![rule("new.exe")]));
        assert!(monitor.rule_for("new.exe", None).is_some());
        assert!(monitor.rule_for("old.exe", None).is_none());
    }
}
