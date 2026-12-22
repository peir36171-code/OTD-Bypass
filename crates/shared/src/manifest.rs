//! Схема удаленного `manifest.json`: server-driven UI, пресеты стратегий и теги провайдеров.

use serde::{Deserialize, Serialize};

/// Корень `manifest.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    /// Версия формата манифеста.
    pub version: u32,
    /// Версия правил OTD PRODUCTION (для проверки обновлений).
    pub rules_version: String,
    /// Карточки сервисов на главном экране.
    #[serde(default)]
    pub services: Vec<ServiceCard>,
    /// Пресеты стратегий zapret.
    #[serde(default)]
    pub strategies: Vec<StrategyPreset>,
    /// Теги ASN провайдеров (например, `AS12389` -> Ростелеком).
    #[serde(default)]
    pub providers: Vec<ProviderTag>,
    /// Имена процессов античитов, при которых обход ставится на паузу.
    #[serde(default)]
    pub anticheat_processes: Vec<String>,
    /// Элементы управления, которые gui рисует из манифеста (server-driven UI).
    #[serde(default)]
    pub ui_controls: Vec<UiControl>,
    /// Публичный ключ из манифеста (справочно; доверенный ключ вкомпилирован в daemon).
    #[serde(default)]
    pub public_key: String,
}

impl Manifest {
    /// Схлопывает дубли идентификаторов стратегий, сохраняя первый пресет.
    ///
    /// Подписанный манифест не должен содержать дубли, но GUI, daemon и
    /// тестер обязаны видеть один и тот же набор, если они всё же появились.
    pub fn deduplicate_strategies(&mut self) {
        let mut seen: Vec<String> = Vec::new();
        self.strategies.retain(|preset| {
            if seen.contains(&preset.id) {
                false
            } else {
                seen.push(preset.id.clone());
                true
            }
        });
    }
}

/// Карточка сервиса на главном экране (YouTube, Discord, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCard {
    /// Идентификатор карточки (стабильный между версиями).
    pub id: String,
    /// Отображаемое название.
    pub title: String,
    /// Домены сервиса, попадающие в обход.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Ключ иконки для фронтенда.
    #[serde(default)]
    pub icon: String,
}

/// Пресет стратегии zapret: аргументы `winws2.exe` и рекомендации по провайдерам.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategyPreset {
    /// Идентификатор пресета.
    pub id: String,
    /// Человекочитаемое название (например, «YouTube: badseq»).
    pub title: String,
    /// Короткое описание для карточки в UI.
    #[serde(default)]
    pub description: String,
    /// Аргументы `winws2.exe` без самого исполняемого файла.
    #[serde(default)]
    pub args: Vec<String>,
    /// ASN, под которыми пресет проверен (например, `AS12389`).
    #[serde(default)]
    pub provider_asns: Vec<String>,
    /// Регионы/города, где пресет проверен (например, ["MOW", "SPB"]).
    #[serde(default)]
    pub regions: Vec<String>,
    /// Приоритет сортировки: меньше — выше в списке.
    #[serde(default)]
    pub priority: i32,
}

/// Связка ASN с человекочитаемым именем провайдера.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderTag {
    /// Номер автономной системы, например `AS12389`.
    pub asn: String,
    /// Название провайдера (Ростелеком, МТС, Дом.ру, ТТК, ...).
    pub name: String,
    /// Регионы, характерные для провайдера.
    #[serde(default)]
    pub regions: Vec<String>,
}

/// Элемент управления, отрисовываемый `DynamicUI.svelte` из манифеста.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiControl {
    /// Слайдер числового значения (TTL, ...).
    Slider(UiSlider),
    /// Переключатель (badseq, ...).
    Toggle {
        /// Ключ настройки.
        key: String,
        /// Подпись.
        label: String,
        /// Значение по умолчанию.
        #[serde(default)]
        default: bool,
    },
    /// Поле ввода строки (домены, ...).
    Input {
        /// Ключ настройки.
        key: String,
        /// Подпись.
        label: String,
        /// Значение по умолчанию.
        #[serde(default)]
        default: String,
    },
}

/// Слайдер числового значения.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiSlider {
    /// Ключ настройки.
    pub key: String,
    /// Подпись.
    pub label: String,
    /// Минимум.
    pub min: i32,
    /// Максимум.
    pub max: i32,
    /// Значение по умолчанию.
    pub default: i32,
    /// Шаг.
    #[serde(default = "default_step")]
    pub step: i32,
}

fn default_step() -> i32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_parses_minimal_json() {
        let json = r#"{
            "version": 1,
            "rules_version": "2026.11",
            "services": [{"id": "youtube", "title": "YouTube", "domains": ["youtube.com"], "icon": "youtube"}],
            "strategies": [{"id": "yt-badseq", "title": "YouTube badseq", "args": ["--filter-tcp=443", "--dpi-desync=syndata"], "provider_asns": ["AS12389"], "priority": 1}],
            "providers": [{"asn": "AS12389", "name": "Ростелеком"}],
            "anticheat_processes": ["vgc.exe"],
            "public_key": ""
        }"#;
        let manifest: Manifest = serde_json::from_str(json).unwrap();
        assert_eq!(manifest.services.len(), 1);
        assert_eq!(manifest.strategies[0].args.len(), 2);
        assert_eq!(manifest.providers[0].name, "Ростелеком");
        assert!(manifest.strategies[0].regions.is_empty());
        assert!(manifest.providers[0].regions.is_empty());
    }

    #[test]
    fn manifest_deduplicates_strategy_ids_keeping_first() {
        let preset = |title: &str| StrategyPreset {
            id: "same".into(),
            title: title.into(),
            description: String::new(),
            args: Vec::new(),
            provider_asns: Vec::new(),
            regions: Vec::new(),
            priority: 0,
        };
        let mut manifest = Manifest {
            version: 1,
            rules_version: "test".into(),
            services: Vec::new(),
            strategies: vec![preset("first"), preset("second")],
            providers: Vec::new(),
            anticheat_processes: Vec::new(),
            ui_controls: Vec::new(),
            public_key: String::new(),
        };

        manifest.deduplicate_strategies();

        assert_eq!(manifest.strategies.len(), 1);
        assert_eq!(manifest.strategies[0].title, "first");
    }

    #[test]
    fn manifest_parses_regions() {
        let json = r#"{
            "version": 1,
            "rules_version": "2026.11",
            "strategies": [{"id": "s1", "title": "S1", "args": [], "provider_asns": ["AS12389"], "regions": ["MOW", "SPB"], "priority": 1}],
            "providers": [{"asn": "AS12389", "name": "Ростелеком", "regions": ["MOW"]}]
        }"#;
        let manifest: Manifest = serde_json::from_str(json).unwrap();
        assert_eq!(manifest.strategies[0].regions, vec!["MOW", "SPB"]);
        assert_eq!(manifest.providers[0].regions, vec!["MOW"]);
    }

    #[test]
    fn ui_control_slider_roundtrip() {
        let slider = UiControl::Slider(UiSlider {
            key: "ttl".into(),
            label: "TTL".into(),
            min: 1,
            max: 8,
            default: 4,
            step: 1,
        });
        let json = serde_json::to_string(&slider).unwrap();
        let back: UiControl = serde_json::from_str(&json).unwrap();
        assert_eq!(slider, back);
    }
}
