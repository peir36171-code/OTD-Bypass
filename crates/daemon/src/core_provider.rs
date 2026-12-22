//! Stage 1 (версия 2.0.0): общий интерфейс движка `CoreProvider`.
//!
//! Цель из `E:\OTD-integration-plan-ru.txt` §1: **не смешивать UI и движок** и не
//! закапывать OTD в Flowseal-only код, чтобы потом безопасно подключать другие
//! провайдеры (WARP/WireSock — опционально в 2.1.0). В 2.0.0 реализован
//! **только `provider = Flowseal`**.
//!
//! Безопасность (НЕ делаем, §1/§10 плана):
//! - не позволять UI передавать произвольный путь к `winws.exe`;
//! - не позволять rules-bundle добавлять произвольные аргументы `winws` без whitelist;
//! - не позволять provider менять `winws`/WinDivert извне;
//! - не передавать generic shell command через IPC;
//! - `winws_executable()` возвращает **pinned** `crate::paths::winws_path`, не произвольный путь;
//! - `name()` — стабильный id, без shell.
//!
//! `PROTOCOL_VERSION`/`min_protocol`, подписи, ACL, `winws`/WinDivert pinned, user lists
//! сохраняются; этот трейт **не** открывает новый IPC и **не** меняет поведение службы.

use std::path::PathBuf;

use shared::{Manifest, Strategy, StrategyPreset};

use crate::error::{DaemonError, Result};

/// Минимальный интерфейс движка. Реализации должны соблюдать правила выше.
pub trait CoreProvider: Send + Sync {
    /// Стабильное имя провайдера (`flowseal` в 2.0.0; `warp`/`wiresock` — только 2.1.0).
    fn name(&self) -> &str;

    /// Доступные стратегии (из подписанного manifest; без arbitrary `winws` args).
    fn strategies(&self) -> Result<Vec<StrategyPreset>>;

    /// Собрать запускаемую [`Strategy`] по `id`. `winws`-аргументы только из манифеста.
    fn parse_strategy(&self, name: &str) -> Result<Strategy>;

    /// **Pinned** путь к `winws.exe`; произвольный путь из UI/rules не принимается.
    fn winws_executable(&self) -> Result<PathBuf>;

    /// Проверить установку (наличие pinned `winws`, WinDivert, манифест). Без shell.
    fn validate_installation(&self) -> Result<()>;

    /// Завершить установку/восстановить состояние. В 2.0.0 — no-op.
    fn finalize_installation(&self) -> Result<()>;
}

/// Провайдер **Flowseal**: единственный провайдер в 2.0.0.
///
/// Стратегии берутся из **подписанного** [`Manifest`]; `winws`/WinDivert pinned;
/// списки Flowseal — только данные; `*-user.txt` не трогаются; `winws`/WinDivert
/// **не** обновляются из Flowseal/rules.
pub struct FlowsealProvider {
    manifest: Manifest,
}

impl FlowsealProvider {
    /// Создать провайдера из уже проверенного (подписанного) манифеста.
    pub fn new(manifest: Manifest) -> Self {
        Self { manifest }
    }

    /// Провайдер по умолчанию (`provider=Flowseal`).
    pub const PROVIDER_NAME: &'static str = "flowseal";
}

impl CoreProvider for FlowsealProvider {
    fn name(&self) -> &str {
        Self::PROVIDER_NAME
    }

    fn strategies(&self) -> Result<Vec<StrategyPreset>> {
        Ok(self.manifest.strategies.clone())
    }

    fn parse_strategy(&self, name: &str) -> Result<Strategy> {
        crate::daemon_app::build_strategy(&self.manifest, name)
    }

    fn winws_executable(&self) -> Result<PathBuf> {
        crate::paths::winws_path()
    }

    fn validate_installation(&self) -> Result<()> {
        // pinned winws обязан существовать; без shell, без произвольного пути.
        let winws = crate::paths::winws_path()?;
        if !winws.exists() {
            return Err(DaemonError::ZapretMissing(winws));
        }
        // pinned WinDivert.dll рядом с winws (драйвер проверяется отдельно службой WinDivert).
        let windivert = crate::paths::zapret_bin_dir()?.join("WinDivert.dll");
        if !windivert.exists() {
            return Err(DaemonError::ZapretMissing(windivert));
        }
        Ok(())
    }

    fn finalize_installation(&self) -> Result<()> {
        // 2.0.0: восстановление состояния/откат делает обновляющий лаунчер; здесь no-op.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::StrategyPreset;

    fn preset(id: &str) -> StrategyPreset {
        StrategyPreset {
            id: id.to_string(),
            title: id.to_string(),
            description: String::new(),
            args: vec![
                "--filter-tcp=443".into(),
                "--hostlist=list-general-user.txt".into(),
            ],
            priority: 0,
            provider_asns: vec![],
            regions: vec![],
        }
    }

    fn manifest() -> Manifest {
        Manifest {
            version: 1,
            rules_version: "test".into(),
            services: vec![],
            strategies: vec![preset("flowseal-exp")],
            providers: vec![],
            anticheat_processes: vec![],
            ui_controls: vec![],
            public_key: String::new(),
        }
    }

    #[test]
    fn provider_name_is_flowseal() {
        let p = FlowsealProvider::new(manifest());
        assert_eq!(p.name(), "flowseal");
        assert_eq!(FlowsealProvider::PROVIDER_NAME, "flowseal");
    }

    #[test]
    fn strategies_come_from_manifest_without_inventing_args() {
        let p = FlowsealProvider::new(manifest());
        let strategies = p.strategies().unwrap_or_default();
        assert_eq!(strategies.len(), 1);
        assert_eq!(strategies[0].id, "flowseal-exp");
        // Аргументы берутся из манифеста, ничего произвольного не добавляется.
        assert!(
            strategies[0]
                .args
                .iter()
                .all(|a| !a.contains(";") && !a.contains(' '))
        );
    }

    #[test]
    fn parse_strategy_builds_from_manifest_only() {
        let p = FlowsealProvider::new(manifest());
        let s = p
            .parse_strategy("flowseal-exp")
            .unwrap_or_else(|_| unreachable!("test"));
        assert_eq!(s.id, "flowseal-exp");
        assert!(p.parse_strategy("nope").is_err());
    }
}
