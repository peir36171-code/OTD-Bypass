//! Общее состояние daemon: статус обхода, активная стратегия, кэш тестов, провайдер.

use std::sync::Arc;
use std::time::Instant;

use shared::{
    AnticheatPauseMode, MixStrategySelection, PauseReason, ProviderInfo, StrategyId, StrategyMode,
    StrategyStatus,
};
use tokio::sync::{Mutex, watch};

/// Снимок внутреннего состояния для StatusSnapshot.
#[derive(Debug, Clone)]
pub struct DaemonState {
    /// Текущий статус обхода.
    pub status: StrategyStatus,
    /// Активная стратегия.
    ///
    /// В адаптивном миксе здесь стратегия общих ресурсов: она остаётся
    /// суммарным fallback для watchdog, паузы и старых частей интерфейса.
    pub active_strategy: Option<StrategyId>,
    /// Фактический режим обхода.
    pub strategy_mode: StrategyMode,
    /// Фактический выбор групп, если включён адаптивный микс.
    pub mix_selection: Option<MixStrategySelection>,
    /// Lua-ротация Топ-4 применена в фактически запущенном `winws2`.
    pub general_rotation_applied: bool,
    /// Shadow-монитор googlevideo применён в фактически запущенном `winws2`.
    pub googlevideo_shadow_applied: bool,
    /// Определенный провайдер.
    pub provider: Option<ProviderInfo>,
    /// Регион.
    pub region: Option<String>,
    /// Версия правил манифеста.
    pub rules_version: Option<String>,
    /// Причина паузы.
    pub pause_reason: Option<PauseReason>,
    /// Режим паузы из-за античита (`full` или `udp`).
    pub pause_mode: Option<AnticheatPauseMode>,
    /// Старт daemon.
    pub started_at: Instant,
}

impl Default for DaemonState {
    fn default() -> Self {
        Self {
            status: StrategyStatus::Stopped,
            active_strategy: None,
            strategy_mode: StrategyMode::Single,
            mix_selection: None,
            general_rotation_applied: false,
            googlevideo_shadow_applied: false,
            provider: None,
            region: None,
            rules_version: None,
            pause_reason: None,
            pause_mode: None,
            started_at: Instant::now(),
        }
    }
}

impl DaemonState {
    /// Атомарно обновляет отображаемую конфигурацию обхода.
    ///
    /// Инвариант: в адаптивном миксе `active_strategy` всегда равен
    /// `mix_selection.general`. Неполный микс без выбора не превращается
    /// молча в одиночную стратегию: активный id очищается, а режим честно
    /// остаётся `AdaptiveMix` до явного сброса конфигурации.
    pub fn set_config(
        &mut self,
        active_strategy: Option<StrategyId>,
        mode: StrategyMode,
        selection: Option<MixStrategySelection>,
    ) {
        match (mode, selection) {
            (_, Some(selection)) => {
                self.active_strategy = Some(selection.general.clone());
                self.strategy_mode = StrategyMode::AdaptiveMix;
                self.mix_selection = Some(selection);
            }
            (StrategyMode::AdaptiveMix, None) => {
                self.active_strategy = None;
                self.strategy_mode = StrategyMode::AdaptiveMix;
                self.mix_selection = None;
            }
            (StrategyMode::Single, None) => {
                self.active_strategy = active_strategy;
                self.strategy_mode = StrategyMode::Single;
                self.mix_selection = None;
            }
        }
    }

    /// Сбрасывает отображаемую конфигурацию после явной остановки.
    pub fn clear_config(&mut self) {
        self.active_strategy = None;
        self.strategy_mode = StrategyMode::Single;
        self.mix_selection = None;
        self.general_rotation_applied = false;
        self.googlevideo_shadow_applied = false;
    }

    /// Аптайм в секундах.
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }
}

/// Разделяемое состояние: `Mutex` для команд + `watch` для мгновенных пушей в gui.
#[derive(Debug, Clone)]
pub struct SharedState {
    inner: Arc<Mutex<DaemonState>>,
    sender: watch::Sender<DaemonEventValue>,
}

/// Значение watch-канала: версия состояния для подписчиков.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaemonEventValue(pub u64);

impl SharedState {
    /// Создает начальное состояние.
    pub fn new() -> Self {
        let (sender, _events) = watch::channel(DaemonEventValue(0));
        Self {
            inner: Arc::new(Mutex::new(DaemonState::default())),
            sender,
        }
    }

    /// Текущее состояние (клонирование полей).
    pub async fn snapshot(&self) -> DaemonState {
        self.inner.lock().await.clone()
    }

    /// Изменяет состояние под мьютексом и пингует подписчиков.
    pub async fn update<T>(&self, f: impl FnOnce(&mut DaemonState) -> T) -> T {
        let result = {
            let mut guard = self.inner.lock().await;
            f(&mut guard)
        };
        self.sender.send_modify(|v| v.0 = v.0.wrapping_add(1));
        result
    }

    /// Подписка на изменения состояния.
    pub fn subscribe(&self) -> watch::Receiver<DaemonEventValue> {
        self.sender.subscribe()
    }

    /// Ожидает следующего изменения после указанной версии.
    pub async fn wait_change(&self, last: &mut watch::Receiver<DaemonEventValue>) -> bool {
        last.changed().await.is_ok()
    }
}

impl Default for SharedState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn state_update_and_subscribe() {
        let state = SharedState::new();
        let mut rx = state.subscribe();

        state
            .update(|s| {
                s.status = StrategyStatus::Running;
                s.active_strategy = Some("general".into());
            })
            .await;

        assert!(rx.changed().await.is_ok());
        let snap = state.snapshot().await;
        assert_eq!(snap.status, StrategyStatus::Running);
        assert_eq!(snap.active_strategy.as_deref(), Some("general"));
    }

    #[test]
    fn config_setter_enforces_mix_invariant() {
        let mut state = DaemonState::default();
        state.set_config(
            Some("wrong".into()),
            StrategyMode::AdaptiveMix,
            Some(MixStrategySelection {
                youtube_google: "yt".into(),
                discord: "discord".into(),
                general: "general".into(),
            }),
        );
        assert_eq!(state.active_strategy.as_deref(), Some("general"));
        assert_eq!(state.strategy_mode, StrategyMode::AdaptiveMix);
        assert_eq!(
            state.mix_selection.as_ref().map(|s| s.general.as_str()),
            Some("general")
        );

        state.set_config(Some("general".into()), StrategyMode::AdaptiveMix, None);
        assert!(state.active_strategy.is_none());
        assert_eq!(state.strategy_mode, StrategyMode::AdaptiveMix);
        assert!(state.mix_selection.is_none());

        state.clear_config();
        assert!(state.active_strategy.is_none());
        assert_eq!(state.strategy_mode, StrategyMode::Single);
        assert!(state.mix_selection.is_none());
    }

    #[tokio::test]
    async fn uptime_grows() {
        let s = DaemonState::default();
        assert!(s.uptime_secs() < 5);
    }
}
