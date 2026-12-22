//! Команды Tauri, трей, глобальные горячие клавиши и фоновый слушатель событий.

use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use tokio::sync::Mutex as AsyncMutex;

/// Не показывать консольное окно у дочернего лаунчера.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

use shared::{
    ANTICHEAT_MAX_DELAY_SECS, ANTICHEAT_MAX_INTERVAL_SECS, ANTICHEAT_MAX_RULES,
    ANTICHEAT_MIN_INTERVAL_SECS, AnticheatConfig, AnticheatRule, AppliedDomainChange, DaemonEvent,
    DomainChangePlan, FailedDomain, GuiCommand, HostProbe, Manifest, MixStrategySelection,
    PIPE_NAME, PipeResponse, ReleaseManifest, ResponseData, RulesBundleSummary, StatusSnapshot,
    StrategyMode, StrategyPreset, TelegramProxyState, UiSettingsConfig, UserListChanged,
    UserListKind, WatchdogConfig, ZapretListFile,
    windows_paths::{program_data_dir, windows_dir},
};
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_plugin_notification::NotificationExt;

use crate::PipeClient;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, w};

/// Имя окна из tauri.conf.json.
const MAIN_WINDOW: &str = "main";
/// Интервал переподключения слушателя событий.
const RECONNECT_DELAY: Duration = Duration::from_secs(3);
/// Настройки не должны вечно держать общий лок, если daemon перестал отвечать.
const SETTINGS_TIMEOUT: Duration = Duration::from_secs(30);
/// Стартовое зондирование службы не должно держать общий лок 30 секунд.
const STARTUP_SETTINGS_TIMEOUT: Duration = Duration::from_secs(2);
/// Событие для UI: открыть ссылку из буфера полным путём (домен + стратегия + проба).
pub(crate) const OPEN_CLIPBOARD_LINK_EVENT: &str = "otd-open-clipboard-link";

/// Состояние GUI: подключение к daemon.
/// Итог включения/выключения сервиса (DTO для UI).
#[derive(serde::Serialize)]
pub struct ServiceToggleResult {
    /// `true` — сервис в обходе.
    pub enabled: bool,
    /// Сколько доменов добавлено в user-лист.
    pub added: usize,
    /// Сколько доменов попало в исключения.
    pub excluded: usize,
    /// Применены ли списки к работающему обходу.
    pub restarted: bool,
}

/// Принятый daemon тест стратегий (DTO для UI).
#[derive(serde::Serialize)]
pub struct TestStartResult {
    /// Идентификатор прогона; `None` — старая служба не сообщила его.
    pub test_run_id: Option<u64>,
    /// Фактически выбранные стратегии; `None` — проверяются все.
    pub selected_strategy_ids: Option<Vec<String>>,
    /// Подтвердила ли служба полную проверку без скрининга.
    pub full_check: bool,
    /// Подтвердила ли служба быструю проверку только скринингом.
    pub quick_check: bool,
}

/// Результат проверки GitHub Releases (DTO для UI).
#[derive(serde::Serialize)]
pub struct UpdateCheckResult {
    /// Версия установленного приложения.
    pub current_version: String,
    /// Более новый подписанный релиз; `None` — обновлений нет.
    pub release: Option<ReleaseManifest>,
    /// Более новый подписанный бандл правил Flowseal (для плашки в сайдбаре).
    pub rules_update: Option<RulesBundleSummary>,
}

/// Скачанный и проверенный релиз (DTO для UI).
#[derive(serde::Serialize)]
pub struct StagedUpdate {
    /// Версия релиза.
    pub version: String,
    /// Путь к проверенному exe.
    pub path: String,
    /// `true`, если это явный откат или переустановка выбранной версии.
    pub downgrade: bool,
}

/// Подписанные релизы для выбора версии (DTO для UI).
#[derive(serde::Serialize)]
pub struct ReleaseListResult {
    /// Версия установленного приложения.
    pub current_version: String,
    /// Релизы с проверенной подписью, свежие первыми.
    pub releases: Vec<ReleaseManifest>,
}

#[derive(Clone)]
pub struct AppState {
    client: PipeClient,
    /// Путь к проверенному установщику, который вернула служба.
    ///
    /// Путь не принимается из webview: иначе любая инъекция в UI могла бы
    /// запустить произвольный файл с запросом UAC.
    staged_update: Arc<Mutex<Option<String>>>,
    /// Сейчас зарегистрированное сочетание для «открыть ссылку из буфера».
    /// Хранится здесь, чтобы menus/настройки не принимали хоткей из webview
    /// без проверки и чтобы можно было снять старое сочетание при смене.
    open_link_hotkey: Arc<Mutex<String>>,
    /// Одна критическая секция на всю перерегистрацию хоткея.
    hotkey_lock: Arc<Mutex<()>>,
    /// Порядок чтения/записи настроек между окном, треем и событиями службы.
    /// Async-мьютекс: под ним есть ожидание ответа Named Pipe.
    settings_lock: Arc<AsyncMutex<()>>,
    /// Включение/область подсказки при наведении на ссылку.
    hover_tip: Arc<Mutex<crate::link_tip::HoverTipState>>,
    /// Общий выключатель хоткея, плашки и hover-подсказки.
    link_open_enabled: Arc<Mutex<bool>>,
    /// Handle пункта трея, чтобы менять галочку из команд и событий.
    link_open_menu: Arc<Mutex<Option<CheckMenuItem<tauri::Wry>>>>,
    /// Подсказка была скрыта кнопкой/открытием ссылки: наблюдатель должен
    /// сбросить `shown_url`, иначе повторное наведение на ту же ссылку не
    /// покажет окно.
    hover_tip_dismissed: Arc<AtomicBool>,
    /// Сериализует hide/show окна подсказки между командой UI и наблюдателем.
    hover_tip_visibility: Arc<Mutex<()>>,
}

impl AppState {
    /// Создает состояние с подключением к daemon.
    pub fn new() -> Self {
        Self {
            client: PipeClient::new(PIPE_NAME),
            staged_update: Arc::new(Mutex::new(None)),
            // Слот пуст до реальной регистрации: иначе повторный вызов с тем же
            // сочетанием счел бы его уже своим и не повесил колбэк.
            open_link_hotkey: Arc::new(Mutex::new(String::new())),
            hotkey_lock: Arc::new(Mutex::new(())),
            settings_lock: Arc::new(AsyncMutex::new(())),
            hover_tip: Arc::new(Mutex::new(crate::link_tip::HoverTipState::default())),
            link_open_enabled: Arc::new(Mutex::new(true)),
            link_open_menu: Arc::new(Mutex::new(None)),
            hover_tip_dismissed: Arc::new(AtomicBool::new(false)),
            hover_tip_visibility: Arc::new(Mutex::new(())),
        }
    }

    /// Клиент daemon.
    pub fn client(&self) -> &PipeClient {
        &self.client
    }

    /// Состояние подсказки при наведении (читается фоновым потоком).
    pub fn hover_tip(&self) -> Arc<Mutex<crate::link_tip::HoverTipState>> {
        self.hover_tip.clone()
    }

    /// Применяет настройки подсказки, пришедшие из службы.
    pub fn set_hover_tip(&self, config: &UiSettingsConfig) {
        let next = crate::link_tip::HoverTipState::from_config(config);
        if let Ok(mut state) = self.hover_tip.lock() {
            *state = next;
        }
    }

    /// Помечает подсказку как скрытую внешним действием (кнопка или открытие).
    pub fn dismiss_hover_tip(&self) {
        self.hover_tip_dismissed.store(true, Ordering::Release);
    }

    /// Забирает флаг скрытия ровно один раз.
    pub fn take_hover_tip_dismissed(&self) -> bool {
        self.hover_tip_dismissed.swap(false, Ordering::AcqRel)
    }

    /// Общий лок для операций hide/show окна подсказки.
    pub fn hover_tip_visibility(&self) -> Arc<Mutex<()>> {
        self.hover_tip_visibility.clone()
    }

    /// Функция открытия ссылок сейчас включена (для хоткея из трея).
    pub fn link_open_enabled(&self) -> bool {
        self.link_open_enabled
            .lock()
            .map(|enabled| *enabled)
            .unwrap_or(true)
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Команды Tauri
// ---------------------------------------------------------------------------

/// Команда Tauri: полный статус daemon.
#[tauri::command]
pub async fn get_status(state: tauri::State<'_, AppState>) -> Result<StatusSnapshot, String> {
    fetch_status(state.client()).await
}

/// Команда Tauri: манифест правил.
#[tauri::command]
pub async fn get_manifest(state: tauri::State<'_, AppState>) -> Result<Manifest, String> {
    fetch_manifest(state.client()).await
}

/// Команда Tauri: запустить обход.
#[tauri::command]
pub async fn start_bypass(
    state: tauri::State<'_, AppState>,
    strategy_id: String,
) -> Result<(), String> {
    send_ack(state.client(), GuiCommand::Start { strategy_id }).await
}

/// Команда Tauri: запустить адаптивный микс.
///
/// Полнота состава проверяется до отправки, а свежий статус — до команды:
/// старой службе `StartMix` не уходит вовсе, fallback на единую стратегию
/// здесь нет. Проверка статуса и сама команда — два отдельных pipe-запроса,
/// поэтому атомарности здесь нет: служба может перезапуститься между ними.
/// В таком случае ошибка службы честно возвращается вызывающему, а не
/// маскируется запуском единой стратегии.
#[tauri::command]
pub async fn start_mix(
    state: tauri::State<'_, AppState>,
    selection: MixStrategySelection,
) -> Result<(), String> {
    validate_mix_selection(&selection)?;
    let status = fetch_status(state.client()).await?;
    ensure_adaptive_mix_supported(status.protocol_version)?;
    send_ack(state.client(), GuiCommand::StartMix { selection }).await
}

/// Команда Tauri: остановить обход.
#[tauri::command]
pub async fn stop_bypass(state: tauri::State<'_, AppState>) -> Result<(), String> {
    send_ack(state.client(), GuiCommand::Stop).await
}

/// Команда Tauri: пауза (например, при античите).
#[tauri::command]
pub async fn pause_bypass(state: tauri::State<'_, AppState>) -> Result<(), String> {
    send_ack(state.client(), GuiCommand::Pause).await
}

/// Команда Tauri: возобновить обход.
#[tauri::command]
pub async fn resume_bypass(state: tauri::State<'_, AppState>) -> Result<(), String> {
    send_ack(state.client(), GuiCommand::Resume).await
}

/// Команда Tauri: параллельный тест стратегий.
///
/// Результаты приходят событием `test_results_ready`; команда лишь запускает тест.
/// Выборочный набор старой службе не отправляется: она проигнорировала бы
/// новое поле и молча запустила полный тест вместо выбранных стратегий.
/// Пустой список службе протокола 14+ отправляется: daemon сначала
/// зафиксирует selective-намерение и только потом вернёт ошибку валидации.
#[tauri::command]
pub async fn test_strategies(
    state: tauri::State<'_, AppState>,
    strategy_ids: Option<Vec<String>>,
    full_check: Option<bool>,
    quick_check: Option<bool>,
) -> Result<TestStartResult, String> {
    let full_check = full_check.unwrap_or(false);
    let quick_check = quick_check.unwrap_or(false);
    if quick_check && (strategy_ids.is_some() || full_check) {
        return Err(
            "Быстрая проверка запускается только для всех стратегий и не сочетается с выборочной или полной проверкой."
                .into(),
        );
    }
    if strategy_ids.is_some() || full_check || quick_check {
        let status = fetch_status(state.client()).await?;
        if let Some(ids) = &strategy_ids {
            if ids.is_empty() && status.protocol_version < 14 {
                // Старой службе selective-команду слать нельзя ни в каком виде:
                // она проигнорирует поле и запустит полный тест. Намерение в
                // этом случае daemon не узнаёт, остаётся только локальная ошибка.
                return Err("Выберите хотя бы одну стратегию для выборочной проверки.".into());
            }
            ensure_selective_test_supported(status.protocol_version, true)?;
        }
        // Полную проверку старой службе тоже слать нельзя: она проигнорирует
        // full_check и молча запустит обычный скрининг вместо запрошенного
        // режима без отсева.
        ensure_full_check_supported(status.protocol_version, full_check)?;
        // Быструю проверку старой службе тоже слать нельзя: она
        // проигнорирует quick_check и запустит обычный тест с подтверждением
        // лидеров вместо короткого скрининга для watchdog и ручного выбора.
        ensure_quick_check_supported(status.protocol_version, quick_check)?;
    }
    let requested_strategy_ids = strategy_ids.clone();
    match state
        .client()
        .send(&GuiCommand::TestStrategies {
            strategy_ids,
            detailed_response: Some(true),
            full_check: full_check.then_some(true),
            quick_check: quick_check.then_some(true),
        })
        .await
    {
        Ok(PipeResponse::Ok {
            data:
                ResponseData::TestStarted {
                    test_run_id,
                    selected_strategy_ids,
                    full_check: started_full_check,
                    quick_check: started_quick_check,
                },
        }) => {
            if full_check && started_full_check != Some(true) {
                // Служба приняла тест, но не подтвердила режим без скрининга.
                // Такой прогон не оставляем работать под видом полной
                // проверки и отменяем точечно именно его.
                let stopped = cancel_test_with_client(state.client(), Some(test_run_id))
                    .await
                    .unwrap_or(false);
                return Err(if stopped {
                    "Служба запустила обычный тест вместо полной проверки; тест остановлен. Перезапустите OTD-Bypass.exe и повторите.".into()
                } else {
                    "Служба запустила обычный тест вместо полной проверки, а остановить его не удалось. Остановите тест вручную и перезапустите OTD-Bypass.exe.".into()
                });
            }
            if (quick_check && started_quick_check != Some(true))
                || (!quick_check && started_quick_check == Some(true))
            {
                // Служба приняла тест, но не подтвердила именно быстрый
                // режим либо, наоборот, запустила его вместо запрошенного.
                // Такой прогон не оставляем работать под чужим названием и
                // отменяем точечно именно его.
                let stopped = cancel_test_with_client(state.client(), Some(test_run_id))
                    .await
                    .unwrap_or(false);
                return Err(if stopped {
                    if quick_check {
                        "Служба запустила обычный тест вместо быстрой проверки; тест остановлен. Перезапустите OTD-Bypass.exe и повторите.".into()
                    } else {
                        "Служба запустила быструю проверку вместо запрошенного теста; тест остановлен. Перезапустите OTD-Bypass.exe и повторите.".into()
                    }
                } else if quick_check {
                    "Служба запустила обычный тест вместо быстрой проверки, а остановить его не удалось. Остановите тест вручную и перезапустите OTD-Bypass.exe.".into()
                } else {
                    "Служба запустила быструю проверку вместо запрошенного теста, а остановить её не удалось. Остановите тест вручную и перезапустите OTD-Bypass.exe.".into()
                });
            }
            if let Some(requested) = &requested_strategy_ids {
                let mut expected = requested.clone();
                expected.sort();
                expected.dedup();
                let mut actual = selected_strategy_ids.clone().unwrap_or_default();
                actual.sort();
                actual.dedup();
                if selected_strategy_ids.is_none() || actual != expected {
                    // Служба приняла не тот набор, который выбрал человек.
                    // Такой тест не оставляем работать под видом выборочного,
                    // но отменяем точечно именно этот прогон.
                    let stopped = cancel_test_with_client(state.client(), Some(test_run_id))
                        .await
                        .unwrap_or(false);
                    return Err(if stopped {
                        "Служба запустила проверку не того набора стратегий; тест остановлен. Перезапустите OTD-Bypass.exe и повторите.".into()
                    } else {
                        "Служба запустила проверку не того набора стратегий, а остановить её не удалось. Остановите тест вручную и перезапустите OTD-Bypass.exe.".into()
                    });
                }
            }
            Ok(TestStartResult {
                test_run_id: Some(test_run_id),
                selected_strategy_ids,
                full_check: started_full_check.unwrap_or(false),
                quick_check: started_quick_check.unwrap_or(false),
            })
        }
        Ok(PipeResponse::Ok { .. })
            if requested_strategy_ids.is_some() || full_check || quick_check =>
        {
            // Старая служба игнорирует strategy_ids/full_check/quick_check и
            // отвечает Ack уже после запуска обычного теста. Id прогона
            // неизвестен, поэтому общий Stop допустим только по свежему
            // статусу Testing.
            let stopped = cancel_test_with_client(state.client(), None)
                .await
                .unwrap_or(false);
            Err(if stopped {
                if quick_check {
                    "Служба старой версии запустила обычный тест вместо быстрой проверки; тест остановлен. Перезапустите OTD-Bypass.exe и повторите.".into()
                } else if full_check {
                    "Служба старой версии запустила обычный тест вместо полной проверки; тест остановлен. Перезапустите OTD-Bypass.exe и повторите.".into()
                } else {
                    "Служба старой версии запустила полный тест вместо выборочного; тест остановлен. Перезапустите OTD-Bypass.exe и повторите.".into()
                }
            } else if quick_check {
                "Служба старой версии запустила обычный тест вместо быстрой проверки, а остановить его не удалось. Остановите тест вручную и перезапустите OTD-Bypass.exe.".into()
            } else if full_check {
                "Служба старой версии запустила обычный тест вместо полной проверки, а остановить его не удалось. Остановите тест вручную и перезапустите OTD-Bypass.exe.".into()
            } else {
                "Служба старой версии запустила полный тест вместо выборочного, а остановить его не удалось. Остановите тест вручную и перезапустите OTD-Bypass.exe.".into()
            })
        }
        Ok(PipeResponse::Ok { .. }) => Ok(TestStartResult {
            test_run_id: None,
            selected_strategy_ids: None,
            full_check: false,
            quick_check: false,
        }),
        Ok(PipeResponse::Err { message }) => Err(message),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: точечно отменить тест стратегий.
///
/// `true` — отмена реально применена к совпадающему прогону; `false` —
/// совпадающего активного прогона нет.
#[tauri::command]
pub async fn cancel_test(
    state: tauri::State<'_, AppState>,
    test_run_id: Option<u64>,
) -> Result<bool, String> {
    cancel_test_with_client(state.client(), test_run_id).await
}

/// Команда Tauri: найти сбойные домены сниффером.
#[tauri::command]
pub async fn sniff_domains(state: tauri::State<'_, AppState>) -> Result<(), String> {
    send_ack(state.client(), GuiCommand::SniffDomains).await
}

/// Команда Tauri: открыть/обновить страницу в браузере по умолчанию.
///
/// Это создает трафик для пассивного сниффера. Приложение не управляет
/// существующей вкладкой — браузер сам решит, открыть новую или фокусировать
/// уже открытую страницу.
#[tauri::command(async)]
pub fn refresh_page(url: String) -> Result<(), String> {
    let url = validate_page_url(&url)?;
    let wide = windows::core::HSTRING::from(url.as_str());
    // SAFETY: `wide` живёт до конца вызова и NUL-терминирован по контракту
    // HSTRING; файл, параметры и каталог не передаются (PCWSTR::null()).
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            &wide,
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecuteW возвращает значение <= 32 при ошибке.
    let code = result.0 as isize;
    if code <= 32 {
        return Err(format!(
            "не удалось открыть браузер для {url} (код {code}); проверьте браузер по умолчанию"
        ));
    }
    Ok(())
}

/// Команда Tauri: включить/выключить сервис в обходе.
#[tauri::command]
pub async fn set_service_enabled(
    domains: Vec<String>,
    enabled: bool,
    state: tauri::State<'_, AppState>,
) -> Result<ServiceToggleResult, String> {
    match state
        .client()
        .send(&GuiCommand::SetServiceEnabled { domains, enabled })
        .await
    {
        Ok(PipeResponse::Ok {
            data:
                ResponseData::ServiceEnabled {
                    enabled,
                    added,
                    excluded,
                    restarted,
                },
        }) => Ok(ServiceToggleResult {
            enabled,
            added,
            excluded,
            restarted,
        }),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: все списки zapret — что реально в обходе.
#[tauri::command]
pub async fn list_zapret_lists(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<ZapretListFile>, String> {
    match state.client().send(&GuiCommand::ListZapretLists).await {
        Ok(PipeResponse::Ok {
            data: ResponseData::ZapretLists { lists },
        }) => Ok(lists),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: показать план добавления доменов (без записи).
#[tauri::command]
pub async fn preview_domain_change(
    state: tauri::State<'_, AppState>,
    domains: Vec<String>,
) -> Result<DomainChangePlan, String> {
    match state
        .client()
        .send(&GuiCommand::PreviewDomainChange { domains })
        .await
    {
        Ok(PipeResponse::Ok {
            data: ResponseData::DomainPlan(plan),
        }) => Ok(*plan),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: применить план после подтверждения.
#[tauri::command]
pub async fn apply_domain_change(
    state: tauri::State<'_, AppState>,
    token: String,
) -> Result<AppliedDomainChange, String> {
    match state
        .client()
        .send(&GuiCommand::ApplyDomainChange { token })
        .await
    {
        Ok(PipeResponse::Ok {
            data: ResponseData::DomainChangeApplied(applied),
        }) => Ok(*applied),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: откатить изменение пользовательских списков.
#[tauri::command]
pub async fn rollback_domain_change(
    state: tauri::State<'_, AppState>,
    backup_id: String,
) -> Result<(), String> {
    send_ack(
        state.client(),
        GuiCommand::RollbackDomainChange { backup_id },
    )
    .await
}

/// Команда Tauri: получить бэкапы, доступные для отката после перезапуска GUI.
#[tauri::command]
pub async fn get_domain_backups(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<AppliedDomainChange>, String> {
    match state.client().send(&GuiCommand::GetDomainBackups).await {
        Ok(PipeResponse::Ok {
            data: ResponseData::DomainBackups { backups },
        }) => Ok(backups),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: текущие домены пользовательского списка обхода.
#[tauri::command]
pub async fn get_user_domains(state: tauri::State<'_, AppState>) -> Result<Vec<String>, String> {
    match state.client().send(&GuiCommand::GetUserDomains).await {
        Ok(PipeResponse::Ok {
            data: ResponseData::UserDomains { domains },
        }) => Ok(domains),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: сырой текст пользовательского списка для редактора.
#[tauri::command]
pub async fn get_user_list(
    state: tauri::State<'_, AppState>,
    list: UserListKind,
) -> Result<String, String> {
    match state.client().send(&GuiCommand::GetUserList { list }).await {
        Ok(PipeResponse::Ok {
            data: ResponseData::UserListContent { list: _, content },
        }) => Ok(content),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: заменить пользовательский список проверенным текстом.
#[tauri::command]
pub async fn set_user_list(
    state: tauri::State<'_, AppState>,
    list: UserListKind,
    content: String,
) -> Result<UserListChanged, String> {
    match state
        .client()
        .send(&GuiCommand::SetUserList { list, content })
        .await
    {
        Ok(PipeResponse::Ok {
            data: ResponseData::UserListChanged(changed),
        }) => Ok(*changed),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: очистить один пользовательский список.
#[tauri::command]
pub async fn clear_user_list(
    state: tauri::State<'_, AppState>,
    list: UserListKind,
) -> Result<UserListChanged, String> {
    match state
        .client()
        .send(&GuiCommand::ClearUserList { list })
        .await
    {
        Ok(PipeResponse::Ok {
            data: ResponseData::UserListChanged(changed),
        }) => Ok(*changed),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: удалить конкретные домены из пользовательских списков.
#[tauri::command]
pub async fn remove_user_domains(
    state: tauri::State<'_, AppState>,
    domains: Vec<String>,
) -> Result<UserListChanged, String> {
    match state
        .client()
        .send(&GuiCommand::RemoveUserDomains { domains })
        .await
    {
        Ok(PipeResponse::Ok {
            data: ResponseData::UserListChanged(changed),
        }) => Ok(*changed),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: история сбойных доменов.
#[tauri::command]
pub async fn get_failed_domains(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<FailedDomain>, String> {
    match state.client().send(&GuiCommand::GetFailedDomains).await {
        Ok(PipeResponse::Ok {
            data: ResponseData::FailedDomains { domains },
        }) => Ok(domains),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: запомнить сбойный домен.
#[tauri::command]
pub async fn record_failed_domain(
    state: tauri::State<'_, AppState>,
    host: String,
    reason: String,
) -> Result<Vec<FailedDomain>, String> {
    match state
        .client()
        .send(&GuiCommand::RecordFailedDomain { host, reason })
        .await
    {
        Ok(PipeResponse::Ok {
            data: ResponseData::FailedDomains { domains },
        }) => Ok(domains),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: убрать домен из истории сбоев.
#[tauri::command]
pub async fn remove_failed_domain(
    state: tauri::State<'_, AppState>,
    host: String,
) -> Result<Vec<FailedDomain>, String> {
    match state
        .client()
        .send(&GuiCommand::RemoveFailedDomain { host })
        .await
    {
        Ok(PipeResponse::Ok {
            data: ResponseData::FailedDomains { domains },
        }) => Ok(domains),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: очистить историю сбоев.
#[tauri::command]
pub async fn clear_failed_domains(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<FailedDomain>, String> {
    match state.client().send(&GuiCommand::ClearFailedDomains).await {
        Ok(PipeResponse::Ok {
            data: ResponseData::FailedDomains { domains },
        }) => Ok(domains),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: проверить, открывается ли домен через текущий обход.
#[tauri::command]
pub async fn probe_host(
    state: tauri::State<'_, AppState>,
    host: String,
) -> Result<HostProbe, String> {
    match state
        .client()
        .send_timeout(&GuiCommand::ProbeHost { host }, Duration::from_secs(15))
        .await
    {
        Ok(PipeResponse::Ok {
            data: ResponseData::HostProbe(probe),
        }) => Ok(*probe),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Допускаем только обычные http/https-ссылки без управляющих символов.
pub(crate) fn validate_page_url(raw: &str) -> Result<String, String> {
    let url = raw.trim();
    if url.len() > 2048 {
        return Err("ссылка слишком длинная".into());
    }
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err("нужен адрес вида https://example.com".into());
    }
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err("ссылка содержит пробелы, обратные слеши или управляющие символы".into());
    }
    let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or("");
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err("в ссылке не указан хост или есть логин/пароль".into());
    }
    // Отделяем порт и проверяем хост: explorer.exe/ShellExecuteW на пути и
    // мусорных именах открывают папку (обычно C:\Windows\System32) вместо сайта.
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (host, Some(port))
        }
        _ => (authority, None),
    };
    if let Some(port) = port
        && port.parse::<u16>().is_err()
    {
        return Err("некорректный порт в ссылке".into());
    }
    // Каждая метка хоста: непустая, до 63 символов, без дефиса по краям,
    // только латиница/цифры/дефис. Так отсекаются пути, IP-литералы вида
    // `[::1]` и прочий мусор, который ShellExecuteW принял бы за папку.
    if host.is_empty() || host.len() > 253 {
        return Err("некорректный хост в ссылке".into());
    }
    let labels_ok = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    if !labels_ok {
        return Err("некорректный хост в ссылке".into());
    }
    let is_ipv4 = host.parse::<std::net::Ipv4Addr>().is_ok();
    if !is_ipv4 && !host.contains('.') {
        return Err("в ссылке нет домена (нужен адрес вида https://example.com)".into());
    }
    Ok(url.to_string())
}

/// Команда Tauri: обновить правила (daemon скачивает и проверяет подпись).
#[tauri::command]
pub async fn update_rules(state: tauri::State<'_, AppState>) -> Result<(), String> {
    send_ack(state.client(), GuiCommand::UpdateRules).await
}

/// Команда Tauri: проверить наличие новой подписанной версии.
#[tauri::command]
pub async fn check_update(state: tauri::State<'_, AppState>) -> Result<UpdateCheckResult, String> {
    let response = state
        .client()
        .send_timeout(&GuiCommand::CheckUpdate, Duration::from_secs(30))
        .await;
    let (current_version, release) = match response {
        Ok(PipeResponse::Ok {
            data:
                ResponseData::UpdateInfo {
                    current_version,
                    release,
                },
        }) => (current_version, release),
        Ok(PipeResponse::Err { message }) => return Err(message),
        Ok(_) => return Err("unexpected response".into()),
        Err(e) => return Err(e.to_string()),
    };

    // Не ломаем проверку приложения, если бандл правил ещё не опубликован
    // или сеть недоступна: плашка просто не появится.
    let rules_update = match state
        .client()
        .send_timeout(&GuiCommand::CheckRulesUpdate, Duration::from_secs(30))
        .await
    {
        Ok(PipeResponse::Ok {
            data: ResponseData::RulesUpdateInfo { update, .. },
        }) => update,
        _ => None,
    };

    Ok(UpdateCheckResult {
        current_version,
        release,
        rules_update,
    })
}

/// Команда Tauri: список подписанных релизов для выбора версии.
#[tauri::command]
pub async fn list_releases(state: tauri::State<'_, AppState>) -> Result<ReleaseListResult, String> {
    let response = state
        .client()
        .send_timeout(&GuiCommand::ListReleases, Duration::from_secs(60))
        .await;
    match response {
        Ok(PipeResponse::Ok {
            data:
                ResponseData::ReleaseList {
                    current_version,
                    releases,
                },
        }) => Ok(ReleaseListResult {
            current_version,
            releases,
        }),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

async fn stage_update_inner(
    state: &AppState,
    version: Option<String>,
) -> Result<StagedUpdate, String> {
    let response = state
        .client()
        .send_timeout(
            &GuiCommand::StageUpdate { version },
            Duration::from_secs(330),
        )
        .await;
    match response {
        Ok(PipeResponse::Ok {
            data:
                ResponseData::UpdateStaged {
                    version,
                    path,
                    downgrade,
                },
        }) => {
            let stored = state.staged_update.lock().map(|mut slot| {
                *slot = Some(path.clone());
            });
            if stored.is_err() {
                return Err("состояние обновления занято".into());
            }
            Ok(StagedUpdate {
                version,
                path,
                downgrade,
            })
        }
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: скачать и проверить последний релиз.
#[tauri::command]
pub async fn stage_update(state: tauri::State<'_, AppState>) -> Result<StagedUpdate, String> {
    stage_update_inner(&state, None).await
}

/// Команда Tauri: скачать и проверить явно выбранную версию.
///
/// Откат разрешает только этот путь: обычное обновление по-прежнему
/// принимает лишь версию новее установленной.
#[tauri::command]
pub async fn stage_selected_update(
    state: tauri::State<'_, AppState>,
    version: String,
) -> Result<StagedUpdate, String> {
    if shared::update::parse_version(&version).is_none() {
        return Err("недопустимая версия".into());
    }
    stage_update_inner(&state, Some(version)).await
}

/// Команда Tauri: запустить проверенный установщик (UAC запросит лаунчер).
///
/// Путь берётся только из результата `stage_update`: он уже проверен службой.
/// Лаунчер повторно сверяет подпись, SHA-256, версию и расположение файла.
#[tauri::command(async)]
pub fn apply_update(state: tauri::State<'_, AppState>) -> Result<(), String> {
    // Забираем путь из слота: повторный клик не должен запускать второй
    // инсталлятор, пока первый ещё работает. При ошибке запуска возвращаем.
    // Путь сначала только читаем: ошибка валидации до запуска не должна
    // терять staged-файл. Забираем из слота непосредственно перед spawn.
    let path = state
        .staged_update
        .lock()
        .map_err(|_| "состояние обновления занято".to_string())?
        .clone()
        .ok_or_else(|| "сначала скачайте обновление".to_string())?;

    let updates = program_data_dir()
        .map_err(|e| e.to_string())?
        .join("OTD Production")
        .join("Zapret Frame")
        .join("updates");
    let root = std::fs::canonicalize(&updates).map_err(|e| format!("updates dir: {e}"))?;
    let exe = std::fs::canonicalize(&path).map_err(|e| format!("update path: {e}"))?;
    let version_dir = exe
        .parent()
        .and_then(|dir| dir.file_name())
        .and_then(|name| name.to_str())
        .ok_or_else(|| "у установщика нет каталога версии".to_string())?;
    if shared::update::parse_version(version_dir).is_none() {
        return Err("неожиданный каталог установщика".into());
    }
    if exe.parent().and_then(|dir| dir.parent()) != Some(root.as_path()) {
        return Err("установщик вне каталога обновлений".into());
    }
    if exe.file_name().and_then(|name| name.to_str()) != Some("OTD-Bypass.exe") {
        return Err("неожиданное имя установщика".into());
    }
    {
        let mut slot = state
            .staged_update
            .lock()
            .map_err(|_| "состояние обновления занято".to_string())?;
        if slot.as_ref() != Some(&path) {
            return Err("состояние обновления изменилось: скачайте обновление ещё раз".into());
        }
        *slot = None;
    }
    if let Err(e) = Command::new(&exe)
        .arg("--apply-update")
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        if let Ok(mut slot) = state.staged_update.lock() {
            *slot = Some(path);
        }
        return Err(format!("запуск установщика: {e}"));
    }
    Ok(())
}

/// Читает настройки из службы. Одна точка входа для UI, трея и слушателя событий.
async fn fetch_ui_settings(client: &PipeClient) -> Result<UiSettingsConfig, String> {
    fetch_ui_settings_with_timeout(client, SETTINGS_TIMEOUT).await
}

async fn fetch_ui_settings_with_timeout(
    client: &PipeClient,
    timeout: Duration,
) -> Result<UiSettingsConfig, String> {
    match client
        .send_timeout(&GuiCommand::GetUiSettings, timeout)
        .await
    {
        Ok(PipeResponse::Ok {
            data: ResponseData::UiSettings(cfg),
        }) => Ok(*cfg),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Сохраняет настройки и возвращает клипуемые службой значения.
async fn store_ui_settings(
    client: &PipeClient,
    config: UiSettingsConfig,
) -> Result<UiSettingsConfig, String> {
    match client
        .send_timeout(&GuiCommand::SetUiSettings { config }, SETTINGS_TIMEOUT)
        .await
    {
        Ok(PipeResponse::Ok {
            data: ResponseData::UiSettings(cfg),
        }) => Ok(*cfg),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Выставляет состояние выключателя до работы с ОС: даже если регистрация
/// хоткея не удалась, колбэк уже видит выключенный флаг и ничего не откроет.
fn apply_link_open_state(app: &AppHandle, enabled: bool) {
    let state = app.state::<AppState>();
    if let Ok(mut current) = state.link_open_enabled.lock() {
        *current = enabled;
    }
    if let Ok(menu) = state.link_open_menu.lock()
        && let Some(item) = menu.as_ref()
    {
        let _ = item.set_checked(enabled);
    }
}

/// Применяет настройки открытия ссылок во всех точках: подсказка, хоткей,
/// галочка в трее и флаг для events от хоткея. Повторный вызов идемпотентен.
fn apply_link_open_settings(app: &AppHandle, config: &UiSettingsConfig) -> Result<(), String> {
    app.state::<AppState>().set_hover_tip(config);
    apply_link_open_state(app, config.link_open_enabled);
    if config.link_open_enabled {
        register_open_link_hotkey(app, &config.hotkey)
    } else {
        unregister_open_link_hotkey(app)
    }
}

/// Сохранённые настройки из ProgramData: GUI читает файл только на чтение и
/// применяет их до подключения к службе. Иначе при медленном старте daemon
/// хоткей по умолчанию работает, хотя пользователь выключил функцию в трее.
fn cached_ui_settings() -> UiSettingsConfig {
    let Ok(base) = shared::windows_paths::program_data_dir() else {
        return UiSettingsConfig::default();
    };
    let path = base
        .join("OTD Production")
        .join("Zapret Frame")
        .join("ui_settings.json");
    let Ok(bytes) = std::fs::read(path) else {
        return UiSettingsConfig::default();
    };
    match serde_json::from_slice::<UiSettingsConfig>(&bytes) {
        Ok(config) => config.clamped(),
        Err(e) => {
            eprintln!("cached ui settings: {e}");
            UiSettingsConfig::default()
        }
    }
}

/// Команда Tauri: настройки GUI (хоткей, подсказка, период проверки обновлений).
#[tauri::command]
pub async fn get_ui_settings(
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<UiSettingsConfig, String> {
    let _guard = state.settings_lock.lock().await;
    let config = fetch_ui_settings(state.client()).await?;
    // Чтение настроек при запуске — момент, когда можно безопасно заменить
    // хоткей по умолчанию на сохранённый пользователем (в том числе из трея).
    // Ошибка регистрации не должна блокировать загрузку всех настроек:
    // остальные поля остаются рабочими, а конфликт сообщается отдельно.
    if let Err(e) = apply_link_open_settings(&app, &config) {
        eprintln!("apply ui settings: {e}");
    }
    Ok(config)
}

/// Команда Tauri: сохранить настройки GUI и сразу применить их локально.
///
/// Служба возвращает клипуемые значения — регистрация идёт именно по ним,
/// чтобы UI и ОС всегда были в согласии.
#[tauri::command]
pub async fn save_ui_settings(
    app: AppHandle,
    state: tauri::State<'_, AppState>,
    config: UiSettingsConfig,
) -> Result<UiSettingsConfig, String> {
    let _guard = state.settings_lock.lock().await;
    let persisted = store_ui_settings(state.client(), config).await?;
    // Служба сохранила значения, но ОС может не принять сочетание.
    // Возвращаем ошибку: UI не должен рапортовать об успешном применении.
    apply_link_open_settings(&app, &persisted)?;
    Ok(persisted)
}

/// Загружает сохранённые настройки после регистрации хоткеев по умолчанию.
/// Служба может подняться позже GUI, поэтому повторяем до первого успеха.
pub fn restore_ui_settings(app: &AppHandle) {
    let client = app.state::<AppState>().client().clone();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut attempts = 0;
        loop {
            {
                let state = app.state::<AppState>();
                let _guard = state.settings_lock.lock().await;
                // Короткий таймаут: пока daemon не поднялся, лок не должен
                // блокировать команды окна и трея на полные 30 секунд.
                match fetch_ui_settings_with_timeout(&client, STARTUP_SETTINGS_TIMEOUT).await {
                    Ok(config) => {
                        if let Err(e) = apply_link_open_settings(&app, &config) {
                            eprintln!("apply stored ui settings: {e}");
                        }
                        break;
                    }
                    Err(e) => {
                        attempts += 1;
                        // Служба может подняться позже GUI: не спамим лог каждые 3 с.
                        if attempts == 1 || attempts % 20 == 0 {
                            eprintln!("load stored ui settings (attempt {attempts}): {e}");
                        }
                    }
                }
            }
            tokio::time::sleep(RECONNECT_DELAY).await;
        }
    });
}

/// Переключает общий выключатель из меню трея и показывает подтверждение.
async fn toggle_link_open(app: &AppHandle) -> Result<(), String> {
    let state = app.state::<AppState>();
    let _guard = state.settings_lock.lock().await;
    let client = state.client().clone();
    let mut config = fetch_ui_settings(&client).await?;
    config.link_open_enabled = !config.link_open_enabled;
    let persisted = store_ui_settings(&client, config).await?;
    apply_link_open_settings(app, &persisted)?;
    notify_user(
        app,
        "Открытие ссылок",
        if persisted.link_open_enabled {
            "Хоткей, подсказка при копировании и hover-подсказка включены."
        } else {
            "Хоткей и подсказки выключены; настройки сохранены."
        },
    );
    Ok(())
}

/// Команда Tauri: прочитать текст буфера обмена (для подсказки при копировании).
#[tauri::command]
pub fn read_clipboard_text(app: AppHandle) -> Result<String, String> {
    let text = app.clipboard().read_text().map_err(|e| e.to_string())?;
    if text.len() > 16 * 1024 {
        return Err("буфер обмена слишком большой".into());
    }
    Ok(text)
}

/// Команда Tauri: Smart DNS Guard — текущие настройки.
#[tauri::command]
pub async fn get_dns_guard(state: tauri::State<'_, AppState>) -> Result<serde_json::Value, String> {
    match state.client().send(&GuiCommand::GetDnsGuard).await {
        Ok(PipeResponse::Ok {
            data: ResponseData::DnsGuard(v),
        }) => Ok(v),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: Smart DNS Guard — сохранить настройки.
#[tauri::command]
pub async fn set_dns_guard(
    state: tauri::State<'_, AppState>,
    config: serde_json::Value,
    expected_settings_revision: Option<String>,
) -> Result<serde_json::Value, String> {
    match state
        .client()
        .send(&GuiCommand::SetDnsGuard {
            config,
            expected_settings_revision,
        })
        .await
    {
        Ok(PipeResponse::Ok {
            data: ResponseData::DnsGuard(v),
        }) => Ok(v),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: Smart DNS Guard — включить DoH принудительно.
#[tauri::command]
pub async fn dns_guard_apply(state: tauri::State<'_, AppState>) -> Result<(), String> {
    send_ack(state.client(), GuiCommand::DnsGuardApply).await
}

/// Команда Tauri: Smart DNS Guard — диагностика подмены DNS.
#[tauri::command]
pub async fn dns_guard_diagnose(
    state: tauri::State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    match state.client().send(&GuiCommand::DnsGuardDiagnose).await {
        Ok(PipeResponse::Ok {
            data: ResponseData::DnsGuard(v),
        }) => Ok(v),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: Smart DNS Guard — откатить DNS.
#[tauri::command]
pub async fn dns_guard_restore(state: tauri::State<'_, AppState>) -> Result<(), String> {
    send_ack(state.client(), GuiCommand::DnsGuardRestore).await
}

/// Команда Tauri: явно сбросить повреждённый backup неприменённого guard.
#[tauri::command]
pub async fn dns_guard_repair_backup(state: tauri::State<'_, AppState>) -> Result<(), String> {
    send_ack(state.client(), GuiCommand::DnsGuardRepairBackup).await
}

/// Отправляет команду Telegram-прокси и требует именно его состояние в ответе.
async fn telegram_proxy_command(
    client: &PipeClient,
    cmd: GuiCommand,
) -> Result<TelegramProxyState, String> {
    match client.send(&cmd).await {
        Ok(PipeResponse::Ok {
            data: ResponseData::TelegramProxy(state),
        }) => Ok(*state),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: текущее состояние встроенного Telegram-прокси.
#[tauri::command]
pub async fn get_telegram_proxy(
    state: tauri::State<'_, AppState>,
) -> Result<TelegramProxyState, String> {
    telegram_proxy_command(state.client(), GuiCommand::GetTelegramProxy).await
}

/// Команда Tauri: включить/выключить Telegram-прокси и задать его порт.
#[tauri::command]
pub async fn set_telegram_proxy(
    state: tauri::State<'_, AppState>,
    enabled: bool,
    port: u16,
) -> Result<TelegramProxyState, String> {
    telegram_proxy_command(
        state.client(),
        GuiCommand::SetTelegramProxy { enabled, port },
    )
    .await
}

/// Команда Tauri: сгенерировать новый секрет Telegram-прокси.
#[tauri::command]
pub async fn regenerate_telegram_proxy_secret(
    state: tauri::State<'_, AppState>,
) -> Result<TelegramProxyState, String> {
    telegram_proxy_command(state.client(), GuiCommand::RegenerateTelegramProxySecret).await
}

/// Команда Tauri: скопировать секрет, который хранит служба.
///
/// Webview не передаёт сюда произвольный текст: GUI заново читает состояние
/// из daemon, поэтому устаревшая форма не скопирует прежний секрет.
#[tauri::command]
pub async fn copy_telegram_proxy_secret(
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let proxy = telegram_proxy_command(state.client(), GuiCommand::GetTelegramProxy).await?;
    let secret = proxy
        .secret
        .ok_or_else(|| "секрет ещё не создан: сначала включите Telegram-прокси".to_string())?;
    app.clipboard()
        .write_text(secret)
        .map_err(|e| e.to_string())
}

/// Команда Tauri: скопировать готовую ссылку работающего Telegram-прокси.
#[tauri::command]
pub async fn copy_telegram_proxy_link(
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let proxy = telegram_proxy_command(state.client(), GuiCommand::GetTelegramProxy).await?;
    let link = proxy
        .proxy_link
        .filter(|_| proxy.running)
        .ok_or_else(|| "Telegram-прокси сейчас не работает".to_string())?;
    app.clipboard().write_text(link).map_err(|e| e.to_string())
}

/// Строго проверяет всю ссылку Telegram-прокси, а не только её начало.
///
/// Принимается ровно одна форма, которую собирает служба:
/// `tg://proxy?server=127.0.0.1&port=<1..65535>&secret=dd<32 hex>`. Лишние
/// параметры, другой сервер, порт вне диапазона или с ведущими нулями,
/// обрезанный либо дополненный секрет, пробелы и управляющие символы — всё
/// отказ. Проверка префикса такого не ловила: `...&secret=dd..&x=1` или
/// подменённый хвост уходили бы в `ShellExecuteW` как есть. Сама ссылка в
/// текст ошибки не попадает, внутри неё секрет.
fn validate_telegram_proxy_link(link: &str) -> Result<&str, String> {
    let invalid = || "служба вернула некорректную ссылку Telegram-прокси".to_string();
    if link.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid());
    }
    let rest = link
        .strip_prefix("tg://proxy?server=127.0.0.1&port=")
        .ok_or_else(invalid)?;
    let (port, secret) = rest.split_once("&secret=dd").ok_or_else(invalid)?;
    if port.is_empty()
        || port.len() > 5
        || (port.len() > 1 && port.starts_with('0'))
        || !port.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }
    let port: u32 = port.parse().map_err(|_| invalid())?;
    if !(1..=65_535).contains(&port) {
        return Err(invalid());
    }
    // Точная длина хвоста заодно запрещает любые параметры после секрета.
    if secret.len() != 32 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    Ok(link)
}

/// Команда Tauri: открыть в Telegram только ссылку, сгенерированную службой.
///
/// Произвольный URL из webview сюда не принимается, а сама ссылка не попадает
/// в текст ошибки, потому что внутри неё находится секрет.
#[tauri::command]
pub async fn open_telegram_proxy_link(state: tauri::State<'_, AppState>) -> Result<(), String> {
    let proxy = telegram_proxy_command(state.client(), GuiCommand::GetTelegramProxy).await?;
    let link = proxy
        .proxy_link
        .filter(|_| proxy.running)
        .ok_or_else(|| "Telegram-прокси сейчас не работает".to_string())?;
    validate_telegram_proxy_link(&link)?;
    let wide = windows::core::HSTRING::from(link.as_str());
    // SAFETY: `wide` живёт до конца вызова и NUL-терминирован по контракту
    // HSTRING; файл, параметры и каталог не передаются (PCWSTR::null()).
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            &wide,
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    let code = result.0 as isize;
    if code <= 32 {
        return Err(format!(
            "не удалось открыть Telegram Desktop (код {code}); проверьте, что он установлен"
        ));
    }
    Ok(())
}

/// Команда Tauri: текущие настройки самолечения.
#[tauri::command]
pub async fn get_watchdog(state: tauri::State<'_, AppState>) -> Result<WatchdogConfig, String> {
    match state.client().send(&GuiCommand::GetWatchdog).await {
        Ok(PipeResponse::Ok {
            data: ResponseData::Watchdog(cfg),
        }) => Ok(*cfg),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: сохранить настройки самолечения (применяются сразу).
#[tauri::command]
pub async fn set_watchdog(
    state: tauri::State<'_, AppState>,
    config: WatchdogConfig,
) -> Result<(), String> {
    send_ack(state.client(), GuiCommand::SetWatchdog { config }).await
}

/// Команда Tauri: текущие правила паузы для игр.
#[tauri::command]
pub async fn get_anticheat(state: tauri::State<'_, AppState>) -> Result<AnticheatConfig, String> {
    match state.client().send(&GuiCommand::GetAnticheat).await {
        Ok(PipeResponse::Ok {
            data: ResponseData::Anticheat(cfg),
        }) => Ok(*cfg),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Команда Tauri: сохранить правила паузы (применяются сразу).
#[tauri::command]
pub async fn set_anticheat(
    state: tauri::State<'_, AppState>,
    config: AnticheatConfig,
) -> Result<(), String> {
    if config.rules.len() > ANTICHEAT_MAX_RULES {
        return Err(format!("Максимум {ANTICHEAT_MAX_RULES} правил."));
    }
    if !(ANTICHEAT_MIN_INTERVAL_SECS..=ANTICHEAT_MAX_INTERVAL_SECS)
        .contains(&config.scan_interval_secs)
    {
        return Err(format!(
            "Интервал должен быть от {ANTICHEAT_MIN_INTERVAL_SECS} до {ANTICHEAT_MAX_INTERVAL_SECS} с."
        ));
    }
    if config
        .rules
        .iter()
        .any(|rule: &AnticheatRule| rule.delay_secs > ANTICHEAT_MAX_DELAY_SECS)
    {
        return Err(format!(
            "Задержка не может превышать {ANTICHEAT_MAX_DELAY_SECS} с."
        ));
    }
    send_ack(state.client(), GuiCommand::SetAnticheat { config }).await
}

/// Команда Tauri: удалить приложение через исходный `OTD-Bypass.exe`.
///
/// Сначала служба останавливает тест и winws2 и возвращает DNS. Путь к
/// исходному exe берётся только из ответа службы, а не из webview; лаунчер
/// сам запросит UAC, удалит службу и файлы и закроет этот GUI.
#[tauri::command]
pub async fn uninstall_app(
    state: tauri::State<'_, AppState>,
    remove_data: bool,
) -> Result<(), String> {
    let result = prepare_and_launch_uninstaller(state.client(), remove_data).await;
    if let Err(error) = &result {
        // Любая ошибка после отправки PrepareUninstall — путь, отпечаток,
        // spawn или даже потерянный ответ — не должна оставлять включённый
        // Telegram-прокси остановленным: сразу просим daemon отменить
        // подготовку. Если служба старая, новая команда ей не отправляется.
        cancel_uninstall_preparation(state.client()).await;
        return Err(error.clone());
    }
    result
}

async fn prepare_and_launch_uninstaller(
    client: &PipeClient,
    remove_data: bool,
) -> Result<(), String> {
    let response = client
        .send_timeout(&GuiCommand::PrepareUninstall, Duration::from_secs(120))
        .await;
    let prepared = match response {
        Ok(PipeResponse::Ok {
            data:
                ResponseData::UninstallPrepared {
                    launcher_path,
                    launcher_size,
                    launcher_sha256,
                },
        }) => (
            launcher_path.ok_or_else(|| {
                "путь к исходному OTD-Bypass.exe не записан: запустите его один раз вручную и повторите удаление".to_string()
            })?,
            launcher_size,
            launcher_sha256,
        ),
        Ok(PipeResponse::Err { message }) => return Err(message),
        Ok(_) => return Err("unexpected response".into()),
        Err(e) => return Err(e.to_string()),
    };
    let (launcher_path, launcher_size, launcher_sha256) = prepared;

    let path = std::path::PathBuf::from(&launcher_path);
    if !path.is_absolute()
        || !path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("OTD-Bypass.exe"))
    {
        return Err("неожиданный путь исходного OTD-Bypass.exe".into());
    }
    if path.ancestors().any(|ancestor| {
        std::fs::symlink_metadata(ancestor)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
    }) {
        return Err("исходный OTD-Bypass.exe лежит за symlink/junction".into());
    }
    let exe = std::fs::canonicalize(&path)
        .map_err(|e| format!("исходный OTD-Bypass.exe недоступен: {e}"))?;
    if !exe.is_file() {
        return Err("исходный OTD-Bypass.exe не найден".into());
    }
    // Запускаем с повышением только тот файл, чей отпечаток записал лаунчер.
    let (size, hash) = shared::update::file_sha256(&exe)
        .map_err(|e| format!("отпечаток исходного OTD-Bypass.exe: {e}"))?;
    let fingerprint_ok = matches!(
        (launcher_size, launcher_sha256.as_deref()),
        (Some(expected_size), Some(expected_sha))
            if expected_size == size && hash.eq_ignore_ascii_case(expected_sha)
    );
    if !fingerprint_ok {
        return Err(
            "исходный OTD-Bypass.exe не совпал с записанным отпечатком: запустите его один раз вручную и повторите удаление"
                .into(),
        );
    }
    let root = program_data_dir()?
        .join("OTD Production")
        .join("Zapret Frame");
    if let Ok(root) = std::fs::canonicalize(root)
        && exe.starts_with(root)
    {
        return Err("исходный exe лежит в каталоге данных приложения".into());
    }
    if let Ok(windows) = windows_dir()
        && let Ok(windows) = std::fs::canonicalize(windows)
        && exe.starts_with(windows)
    {
        return Err("исходный exe лежит в каталоге Windows".into());
    }

    Command::new(&exe)
        .arg("--uninstall")
        .arg(if remove_data {
            "--remove-data"
        } else {
            "--keep-data"
        })
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("запуск деинсталлятора: {e}"))
}

/// Команда Tauri: открыть каталог логов daemon.
#[tauri::command]
pub fn open_logs() -> Result<(), String> {
    let base = program_data_dir()?;
    let dir = base
        .join("OTD Production")
        .join("Zapret Frame")
        .join("logs");
    std::process::Command::new(windows_dir()?.join("explorer.exe"))
        .arg(&dir)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Команда Tauri: завершить GUI (служба продолжит работать).
#[tauri::command]
pub fn quit_app(app: AppHandle) {
    app.exit(0);
}

// ---------------------------------------------------------------------------
// Трей и горячие клавиши
// ---------------------------------------------------------------------------

/// Создает иконку в системном трее с меню управления.
pub fn setup_tray(app: &mut tauri::App) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "Открыть OTD-Bypass", true, None::<&str>)?;
    let toggle = MenuItem::with_id(
        app,
        "toggle",
        "Включить / остановить обход",
        true,
        None::<&str>,
    )?;
    let pause = MenuItem::with_id(app, "pause", "Пауза", true, None::<&str>)?;
    let resume = MenuItem::with_id(app, "resume", "Продолжить", true, None::<&str>)?;
    let test = MenuItem::with_id(app, "test", "Тест стратегий", true, None::<&str>)?;
    let sniff = MenuItem::with_id(app, "sniff", "Найти сбойные домены", true, None::<&str>)?;
    let update = MenuItem::with_id(app, "update", "Обновить правила", true, None::<&str>)?;
    let link_open = CheckMenuItem::with_id(
        app,
        "link_open",
        "Открытие ссылок",
        true,
        true,
        None::<&str>,
    )?;
    let quit = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    if let Ok(mut slot) = app.state::<AppState>().link_open_menu.lock() {
        *slot = Some(link_open.clone());
    }

    let items: [&dyn tauri::menu::IsMenuItem<tauri::Wry>; 11] = [
        &show, &sep1, &toggle, &pause, &resume, &test, &sniff, &update, &link_open, &sep2, &quit,
    ];
    let menu = Menu::with_items(app, &items)?;

    let mut builder = TrayIconBuilder::with_id("otd-tray")
        .menu(&menu)
        .tooltip("OTD-Bypass")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| handle_menu_event(app, event.id.as_ref()))
        .on_tray_icon_event(|tray, event| {
            let show = matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            );
            if show {
                show_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    Ok(())
}

/// Регистрирует глобальные горячие клавиши.
pub fn setup_hotkeys(app: &tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

    app.global_shortcut()
        .on_shortcut("ctrl+shift+z", |app, _shortcut, event| {
            if event.state != ShortcutState::Pressed {
                return;
            }
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(e) = toggle_bypass(&app).await {
                    notify(&app, "Горячая клавиша", &e);
                }
            });
        })?;

    app.global_shortcut()
        .on_shortcut("ctrl+shift+o", |app, _shortcut, event| {
            if event.state == ShortcutState::Pressed {
                show_main_window(app);
            }
        })?;

    // До ответа службы используем сохранённый конфиг из ProgramData: иначе
    // выключенная в трее функция работала бы пока `restore_ui_settings` ждёт daemon.
    let initial = cached_ui_settings();
    app.state::<AppState>().set_hover_tip(&initial);
    apply_link_open_state(app.handle(), initial.link_open_enabled);
    if initial.link_open_enabled
        && let Err(e) = register_open_link_hotkey(app.handle(), &initial.hotkey)
    {
        eprintln!("initial open-link hotkey: {e}");
    }

    Ok(())
}

/// (Пере)регистрирует настраиваемое сочетание «открыть ссылку из буфера».
///
/// Старое сочетание снимается только после успешной регистрации нового: при
/// некорректной строке или занятом сочетании уже работавший хоткей не пропадает.
fn register_open_link_hotkey(app: &AppHandle, shortcut: &str) -> Result<(), String> {
    use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};

    let state = app.state::<AppState>();
    // Держим лок до конца операции: параллельные get/save не должны снимать
    // сочетание, которое другая команда ещё не успела зарегистрировать.
    let _guard = state
        .hotkey_lock
        .lock()
        .map_err(|_| "блокировка хоткея занята".to_string())?;

    let parsed: Shortcut = shortcut
        .parse()
        .map_err(|e| format!("некорректное сочетание клавиш «{shortcut}»: {e}"))?;
    let canonical = parsed.to_string();
    let gs = app.global_shortcut();
    let previous = state
        .open_link_hotkey
        .lock()
        .map_err(|_| "состояние хоткея занято".to_string())?
        .clone();
    if previous == canonical && gs.is_registered(parsed) {
        return Ok(());
    }
    // Чужое сочетание (например, ctrl+shift+z переключения обхода) не трогаем:
    // пользователю нужно сообщить о конфликте, а не снимать чужой колбэк.
    if gs.is_registered(parsed) {
        return Err(format!(
            "сочетание «{canonical}» уже занято другим действием"
        ));
    }
    gs.on_shortcut(parsed, |app, _shortcut, event| {
        if event.state != ShortcutState::Pressed {
            return;
        }
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            open_link_from_clipboard(&app);
        });
    })
    .map_err(|e| format!("регистрация хоткея: {e}"))?;
    let previous_differs = !previous.is_empty() && previous != canonical;
    if previous_differs && let Err(e) = gs.unregister(previous.as_str()) {
        // Откатываем новое сочетание и оставляем старый слот: иначе выключение
        // функции не сняло бы старый обработчик, который продолжает работать.
        let _ = gs.unregister(canonical.as_str());
        return Err(format!("снятие старого хоткея: {e}"));
    }
    // Слот обновляется только когда оба сочетания приведены в порядок.
    if let Ok(mut slot) = state.open_link_hotkey.lock() {
        *slot = canonical;
    }
    Ok(())
}

/// Снимает сочетание «открыть ссылку» при выключении функции из трея.
fn unregister_open_link_hotkey(app: &AppHandle) -> Result<(), String> {
    use tauri_plugin_global_shortcut::GlobalShortcutExt;

    let state = app.state::<AppState>();
    let _guard = state
        .hotkey_lock
        .lock()
        .map_err(|_| "блокировка хоткея занята".to_string())?;
    let previous = state
        .open_link_hotkey
        .lock()
        .map_err(|_| "состояние хоткея занято".to_string())?
        .clone();
    if !previous.is_empty() {
        app.global_shortcut()
            .unregister(previous.as_str())
            .map_err(|e| format!("снятие хоткея: {e}"))?;
        // Слот чистим только после успешного снятия — иначе повторное
        // включение повесит второй обработчик на то же сочетание.
        if let Ok(mut slot) = state.open_link_hotkey.lock() {
            slot.clear();
        }
    }
    Ok(())
}

/// Берёт ссылку из буфера обмена и открывает её через работающий обход.
fn open_link_from_clipboard(app: &AppHandle) {
    if !app.state::<AppState>().link_open_enabled() {
        return;
    }
    let text = match app.clipboard().read_text() {
        Ok(text) => text,
        Err(e) => {
            notify_user(app, "Открыть через обход", &format!("Буфер обмена: {e}"));
            return;
        }
    };
    let url = match validate_page_url(text.trim()) {
        Ok(url) => url,
        Err(e) => {
            notify_user(
                app,
                "Открыть через обход",
                &format!("В буфере нет подходящей ссылки: {e}"),
            );
            return;
        }
    };
    // UI уже умеет полный путь: добавить домен, подобрать стратегию, проверить
    // сайт и открыть браузер. Событие доставляется и в скрытое окно.
    if let Err(e) = app.emit(OPEN_CLIPBOARD_LINK_EVENT, &url) {
        // fallback: хотя бы открываем страницу, если webview ещё не слушает.
        match refresh_page(url.clone()) {
            Ok(()) => notify_user(app, "Открыто через обход", &url),
            Err(open_error) => {
                notify_user(app, "Открыть через обход", &format!("{e}; {open_error}"))
            }
        }
    }
}

/// Уведомление и в окно (если оно открыто), и в центр уведомлений Windows.
pub(crate) fn notify_user(app: &AppHandle, title: &str, body: &str) {
    notify(app, title, body);
    let _ = app.notification().builder().title(title).body(body).show();
}

/// Запускает фоновый слушатель событий daemon и транслирует их в webview.
pub fn spawn_event_listener(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            let emitter = app.clone();
            let settings_app = app.clone();
            let result = crate::pipe_client::listen_events(PIPE_NAME, move |event| {
                // Настройки могли измениться в окне: держим хоткей,
                // подсказку и галочку трея в согласии со службой. Берём не
                // значение из события (оно может быть устаревшим), а свежий
                // конфиг под тем же локом, что и команды окна/трея.
                if matches!(&event, DaemonEvent::UiSettingsChanged { .. }) {
                    let app = settings_app.clone();
                    tauri::async_runtime::spawn(async move {
                        let state = app.state::<AppState>();
                        let _guard = state.settings_lock.lock().await;
                        match fetch_ui_settings_with_timeout(
                            state.client(),
                            STARTUP_SETTINGS_TIMEOUT,
                        )
                        .await
                        {
                            Ok(config) => {
                                if let Err(e) = apply_link_open_settings(&app, &config) {
                                    eprintln!("apply ui settings event: {e}");
                                }
                            }
                            Err(e) => eprintln!("load ui settings event: {e}"),
                        }
                    });
                }
                let _ = emitter.emit("daemon-event", &event);
            })
            .await;

            if let Err(e) = result {
                // Служба может быть остановлена/перезапущена — просто ждем.
                eprintln!("daemon event stream: {e}");
            }
            tokio::time::sleep(RECONNECT_DELAY).await;
        }
    });
}

/// Показывает и фокусирует главное окно.
pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Переключает обход: запуск/остановка/возобновление.
pub async fn toggle_bypass(app: &AppHandle) -> Result<(), String> {
    let client = app.state::<AppState>().client.clone();
    let status = fetch_status(&client).await?;

    match status.status {
        shared::StrategyStatus::Running | shared::StrategyStatus::Testing => {
            send_ack(&client, GuiCommand::Stop).await
        }
        shared::StrategyStatus::Paused => send_ack(&client, GuiCommand::Resume).await,
        shared::StrategyStatus::Stopped => {
            // Трей не видит UI-only desiredStrategyMode и работает только по
            // фактическому режиму службы. Сохранённый фактический микс
            // запускаем именно как микс, а не как его general-стратегию из
            // active_strategy. Неполный состав или старая служба дают
            // видимую ошибку: fallback на единую стратегию потерял бы микс.
            if let Some(selection) = saved_mix_for_toggle(
                status.protocol_version,
                status.strategy_mode,
                status.mix_selection,
            )? {
                return send_ack(&client, GuiCommand::StartMix { selection }).await;
            }
            let manifest = fetch_manifest(&client).await?;
            let id = pick_strategy(&manifest, status.provider.as_ref().map(|p| p.asn.as_str()))
                .ok_or_else(|| "В манифесте нет доступных стратегий".to_string())?;
            send_ack(
                &client,
                GuiCommand::Start {
                    strategy_id: id.to_string(),
                },
            )
            .await
        }
    }
}

/// Нормализует ASN: `12389`, `as12389` и `AS12389` означают одно и то же.
fn normalize_asn(value: &str) -> String {
    let value = value.trim();
    let digits = if value
        .get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("as"))
    {
        value[2..].trim_start()
    } else {
        value
    };
    digits.to_ascii_uppercase()
}

/// Выбирает стратегию: сначала рекомендованную для ASN, затем по приоритету.
fn pick_strategy<'a>(manifest: &'a Manifest, asn: Option<&str>) -> Option<&'a str> {
    let asn = asn.map(normalize_asn);
    let recommended = asn.as_deref().and_then(|asn| {
        manifest
            .strategies
            .iter()
            .filter(|s: &&StrategyPreset| s.provider_asns.iter().any(|a| normalize_asn(a) == asn))
            .min_by_key(|s| s.priority)
    });
    recommended
        .or_else(|| manifest.strategies.iter().min_by_key(|s| s.priority))
        .map(|s| s.id.as_str())
}

fn handle_menu_event(app: &AppHandle, id: &str) {
    match id {
        "show" => show_main_window(app),
        "quit" => app.exit(0),
        "toggle" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(e) = toggle_bypass(&app).await {
                    notify(&app, "OTD-Bypass", &e);
                }
            });
        }
        "pause" => spawn_ack(app, GuiCommand::Pause),
        "resume" => spawn_ack(app, GuiCommand::Resume),
        "test" => spawn_ack(
            app,
            GuiCommand::TestStrategies {
                strategy_ids: None,
                detailed_response: Some(true),
                full_check: None,
                quick_check: None,
            },
        ),
        "sniff" => spawn_ack(app, GuiCommand::SniffDomains),
        "update" => spawn_ack(app, GuiCommand::UpdateRules),
        "link_open" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(e) = toggle_link_open(&app).await {
                    notify_user(&app, "Открытие ссылок", &e);
                }
            });
        }
        other => {
            let _ = other;
        }
    }
}

fn spawn_ack(app: &AppHandle, cmd: GuiCommand) {
    let client = app.state::<AppState>().client.clone();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        if let Err(e) = send_ack(&client, cmd).await {
            notify(&app, "OTD-Bypass", &e);
        }
    });
}

fn notify(app: &AppHandle, title: &str, body: &str) {
    let _ = app.emit(
        "daemon-event",
        &DaemonEvent::Notification {
            title: title.to_string(),
            body: body.to_string(),
            code: None,
        },
    );
}

// ---------------------------------------------------------------------------
// Вспомогательные запросы к daemon
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum CancelTestAction {
    /// Служба протокола 14+ и id известен: отменяем только этот прогон.
    Point(u64),
    /// Точечная отмена невозможна: общий Stop только по свежему Testing.
    Stop,
    /// Совпадающего активного прогона нет.
    None,
}

fn cancel_test_action(
    test_run_id: Option<u64>,
    protocol_version: u32,
    status: shared::StrategyStatus,
    active_test_run_id: Option<u64>,
) -> CancelTestAction {
    // Статус прямо показывает другой прогон: запросу он не соответствует,
    // поэтому ничего не останавливаем.
    if let (Some(requested), Some(active)) = (test_run_id, active_test_run_id)
        && requested != active
    {
        return CancelTestAction::None;
    }

    if protocol_version >= 14 {
        if let Some(test_run_id) = test_run_id {
            // Даже если статус уже не Testing, совпадение прогона и смерть
            // тестового winws2 атомарно проверяет сам daemon.
            return CancelTestAction::Point(test_run_id);
        }
        if status == shared::StrategyStatus::Testing
            && let Some(active_test_run_id) = active_test_run_id
        {
            // Id взят из свежего статуса, а CancelTest проверит его ещё раз
            // на стороне daemon: новая операция между запросами не пострадает.
            return CancelTestAction::Point(active_test_run_id);
        }
    }

    // Остаточный путь для старой службы или статуса без id: точечно отменить
    // нечего, поэтому общий Stop допустим только по свежему Testing.
    if status == shared::StrategyStatus::Testing {
        CancelTestAction::Stop
    } else {
        CancelTestAction::None
    }
}

async fn cancel_test_with_client(
    client: &PipeClient,
    test_run_id: Option<u64>,
) -> Result<bool, String> {
    let status = fetch_status(client).await?;
    match cancel_test_action(
        test_run_id,
        status.protocol_version,
        status.status,
        status.test_run_id,
    ) {
        CancelTestAction::Point(test_run_id) => {
            match client.send(&GuiCommand::CancelTest { test_run_id }).await {
                Ok(PipeResponse::Ok {
                    data:
                        ResponseData::TestCancelResult {
                            test_run_id: returned,
                            cancelled,
                        },
                }) if returned == test_run_id => Ok(cancelled),
                Ok(PipeResponse::Ok { .. }) => Err("unexpected response".into()),
                Ok(PipeResponse::Err { message }) => Err(message),
                Err(e) => Err(e.to_string()),
            }
        }
        CancelTestAction::Stop => match client.send(&GuiCommand::Stop).await {
            Ok(PipeResponse::Ok { .. }) => Ok(true),
            Ok(PipeResponse::Err { message }) => Err(message),
            Err(e) => Err(e.to_string()),
        },
        CancelTestAction::None => Ok(false),
    }
}

fn ensure_selective_test_supported(protocol_version: u32, selective: bool) -> Result<(), String> {
    if selective && protocol_version < 14 {
        return Err(
            "Служба старой версии не умеет выборочную проверку. Перезапустите OTD-Bypass.exe, чтобы обновить службу."
                .into(),
        );
    }
    Ok(())
}

fn ensure_full_check_supported(protocol_version: u32, full_check: bool) -> Result<(), String> {
    if full_check && protocol_version < 15 {
        return Err(
            "Служба старой версии не умеет полную проверку без быстрого отбора. Перезапустите OTD-Bypass.exe, чтобы обновить службу."
                .into(),
        );
    }
    Ok(())
}

fn ensure_quick_check_supported(protocol_version: u32, quick_check: bool) -> Result<(), String> {
    if quick_check && protocol_version < 17 {
        return Err(
            "Служба старой версии не умеет быструю проверку. Перезапустите OTD-Bypass.exe, чтобы обновить службу."
                .into(),
        );
    }
    Ok(())
}

fn ensure_adaptive_mix_supported(protocol_version: u32) -> Result<(), String> {
    if protocol_version < 19 {
        return Err(
            "Служба старой версии не умеет адаптивный микс. Перезапустите OTD-Bypass.exe с новой службой протокола 19 и повторите."
                .into(),
        );
    }
    Ok(())
}

fn validate_mix_selection(selection: &MixStrategySelection) -> Result<(), String> {
    for (label, id) in [
        ("YouTube/Google", &selection.youtube_google),
        ("Discord", &selection.discord),
        ("общих ресурсов", &selection.general),
    ] {
        if id.trim().is_empty() || id.trim() != id.as_str() {
            return Err(format!(
                "Состав адаптивного микса неполон: для группы {label} не названа стратегия. Запустите тест стратегий в приложении и повторите."
            ));
        }
    }
    Ok(())
}

/// Решение tray toggle при остановленном обходе.
///
/// `Ok(None)` — фактический единый режим, можно выбирать единую стратегию.
/// Фактический микс никогда не превращается в `Ok(None)`: старая служба,
/// отсутствующий или неполный состав возвращают видимую ошибку.
fn saved_mix_for_toggle(
    protocol_version: u32,
    strategy_mode: StrategyMode,
    mix_selection: Option<MixStrategySelection>,
) -> Result<Option<MixStrategySelection>, String> {
    if strategy_mode == StrategyMode::Single {
        return Ok(None);
    }
    ensure_adaptive_mix_supported(protocol_version)?;
    let selection = mix_selection.ok_or_else(|| {
        "Служба сообщила адаптивный микс, но не сообщила его состав. Откройте приложение и запустите тест стратегий; единая стратегия вместо микса не запущена."
            .to_string()
    })?;
    validate_mix_selection(&selection)?;
    Ok(Some(selection))
}

fn cancel_uninstall_preparation_supported(protocol_version: u32) -> bool {
    protocol_version >= 16
}

/// Просит daemon отменить подготовку деинсталляции и вернуть Telegram-прокси.
///
/// Версию протокола узнаём свежим статусом и новой команде службу ниже 16 не
/// отправляем. Ошибки здесь не маскируют исходную ошибку удаления: если GUI
/// не достучался до daemon, у daemon остаётся ограниченный fallback.
async fn cancel_uninstall_preparation(client: &PipeClient) {
    let protocol_version = match client
        .send_timeout(&GuiCommand::GetStatus, Duration::from_secs(10))
        .await
    {
        Ok(PipeResponse::Ok {
            data: ResponseData::Status(status),
        }) => status.protocol_version,
        _ => return,
    };
    if !cancel_uninstall_preparation_supported(protocol_version) {
        return;
    }
    let _ = client
        .send_timeout(
            &GuiCommand::CancelUninstallPreparation,
            Duration::from_secs(30),
        )
        .await;
}

async fn fetch_status(client: &PipeClient) -> Result<StatusSnapshot, String> {
    match client.send(&GuiCommand::GetStatus).await {
        Ok(PipeResponse::Ok {
            data: ResponseData::Status(s),
        }) => Ok(*s),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

async fn fetch_manifest(client: &PipeClient) -> Result<Manifest, String> {
    match client.send(&GuiCommand::GetManifest).await {
        Ok(PipeResponse::Ok {
            data: ResponseData::Manifest(m),
        }) => Ok(*m),
        Ok(PipeResponse::Err { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

async fn send_ack(client: &PipeClient, cmd: GuiCommand) -> Result<(), String> {
    match client.send(&cmd).await {
        Ok(PipeResponse::Ok { .. }) => Ok(()),
        Ok(PipeResponse::Err { message }) => Err(message),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::StrategyPreset;

    fn preset(id: &str, priority: i32, asns: &[&str]) -> StrategyPreset {
        StrategyPreset {
            id: id.into(),
            title: id.into(),
            description: String::new(),
            args: vec![],
            provider_asns: asns.iter().map(|s| (*s).to_string()).collect(),
            regions: vec![],
            priority,
        }
    }

    #[test]
    fn selective_test_requires_protocol_14() {
        assert!(ensure_selective_test_supported(13, true).is_err());
        assert!(ensure_selective_test_supported(14, true).is_ok());
        assert!(ensure_selective_test_supported(13, false).is_ok());
    }

    #[test]
    fn full_check_requires_protocol_15() {
        assert!(ensure_full_check_supported(14, true).is_err());
        assert!(ensure_full_check_supported(15, true).is_ok());
        assert!(ensure_full_check_supported(14, false).is_ok());
    }

    #[test]
    fn quick_check_requires_protocol_17() {
        assert!(ensure_quick_check_supported(16, true).is_err());
        assert!(ensure_quick_check_supported(17, true).is_ok());
        assert!(ensure_quick_check_supported(16, false).is_ok());
    }

    #[test]
    fn adaptive_mix_requires_protocol_19() {
        assert!(ensure_adaptive_mix_supported(18).is_err());
        assert!(ensure_adaptive_mix_supported(19).is_ok());
        assert!(ensure_adaptive_mix_supported(20).is_ok());
    }

    fn mix_selection(youtube_google: &str, discord: &str, general: &str) -> MixStrategySelection {
        MixStrategySelection {
            youtube_google: youtube_google.into(),
            discord: discord.into(),
            general: general.into(),
        }
    }

    #[test]
    fn saved_mix_toggle_never_falls_back_to_single() {
        let complete = mix_selection("video", "discord", "general");
        assert_eq!(
            saved_mix_for_toggle(18, StrategyMode::Single, None).unwrap(),
            None
        );
        assert!(
            saved_mix_for_toggle(18, StrategyMode::AdaptiveMix, Some(complete.clone())).is_err()
        );
        assert!(saved_mix_for_toggle(19, StrategyMode::AdaptiveMix, None).is_err());
        assert!(
            saved_mix_for_toggle(
                19,
                StrategyMode::AdaptiveMix,
                Some(mix_selection("video", "   ", "general")),
            )
            .is_err()
        );
        assert!(
            saved_mix_for_toggle(
                19,
                StrategyMode::AdaptiveMix,
                Some(mix_selection("video", "discord", "")),
            )
            .is_err()
        );
        assert_eq!(
            saved_mix_for_toggle(19, StrategyMode::AdaptiveMix, Some(complete.clone())).unwrap(),
            Some(complete)
        );
        assert!(validate_mix_selection(&mix_selection(" video", "discord", "general")).is_err());
    }

    #[test]
    fn cancel_uninstall_preparation_requires_protocol_16() {
        assert!(!cancel_uninstall_preparation_supported(15));
        assert!(cancel_uninstall_preparation_supported(16));
        assert!(cancel_uninstall_preparation_supported(17));
    }

    #[test]
    fn cancel_test_action_is_pointed_when_possible() {
        use shared::StrategyStatus;

        // Известный id и протокол 14: отмена точечная.
        assert_eq!(
            cancel_test_action(Some(7), 14, StrategyStatus::Testing, Some(7)),
            CancelTestAction::Point(7)
        );
        // Идентичность неподтверждённо остановленного прогона проверяет daemon.
        assert_eq!(
            cancel_test_action(Some(7), 14, StrategyStatus::Stopped, Some(7)),
            CancelTestAction::Point(7)
        );
        assert_eq!(
            cancel_test_action(Some(7), 14, StrategyStatus::Testing, None),
            CancelTestAction::Point(7)
        );
        // Id вызывающего неизвестен, но свежий статус называет прогон:
        // отменяем именно его, а не общим Stop.
        assert_eq!(
            cancel_test_action(None, 14, StrategyStatus::Testing, Some(8)),
            CancelTestAction::Point(8)
        );
        // Статус противоречит известному id: ничего не останавливаем.
        assert_eq!(
            cancel_test_action(Some(7), 14, StrategyStatus::Testing, Some(8)),
            CancelTestAction::None
        );
        assert_eq!(
            cancel_test_action(Some(7), 14, StrategyStatus::Stopped, Some(8)),
            CancelTestAction::None
        );
        // Протокол 14, но в статусе нет id: остаётся только общий Stop.
        assert_eq!(
            cancel_test_action(None, 14, StrategyStatus::Testing, None),
            CancelTestAction::Stop
        );
        // Старая служба без CancelTest: общий Stop по свежему Testing.
        assert_eq!(
            cancel_test_action(Some(7), 13, StrategyStatus::Testing, None),
            CancelTestAction::Stop
        );
        assert_eq!(
            cancel_test_action(Some(7), 13, StrategyStatus::Testing, Some(7)),
            CancelTestAction::Stop
        );
        assert_eq!(
            cancel_test_action(None, 13, StrategyStatus::Testing, Some(8)),
            CancelTestAction::Stop
        );
        assert_eq!(
            cancel_test_action(Some(7), 13, StrategyStatus::Testing, Some(8)),
            CancelTestAction::None
        );
        // Статус не Testing и точечно отменить нечего: ничего не делаем.
        assert_eq!(
            cancel_test_action(None, 14, StrategyStatus::Stopped, Some(8)),
            CancelTestAction::None
        );
        assert_eq!(
            cancel_test_action(None, 14, StrategyStatus::Stopped, None),
            CancelTestAction::None
        );
        assert_eq!(
            cancel_test_action(None, 13, StrategyStatus::Stopped, None),
            CancelTestAction::None
        );
    }

    fn manifest() -> Manifest {
        Manifest {
            version: 1,
            rules_version: "test".into(),
            services: vec![],
            strategies: vec![
                preset("generic", 10, &[]),
                preset("rostelecom", 20, &["AS12389"]),
            ],
            providers: vec![],
            anticheat_processes: vec![],
            ui_controls: vec![],
            public_key: String::new(),
        }
    }

    #[test]
    fn picks_provider_recommended_strategy() {
        let manifest = manifest();
        assert_eq!(
            pick_strategy(&manifest, Some("AS12389")),
            Some("rostelecom")
        );
    }

    #[test]
    fn falls_back_to_priority_order() {
        let manifest = manifest();
        assert_eq!(pick_strategy(&manifest, None), Some("generic"));
        assert_eq!(pick_strategy(&manifest, Some("AS1")), Some("generic"));
    }

    #[test]
    fn telegram_proxy_link_validation_is_strict() {
        let secret = "0123456789abcdef0123456789abcdef";
        let good = format!("tg://proxy?server=127.0.0.1&port=1443&secret=dd{secret}");
        assert!(validate_telegram_proxy_link(&good).is_ok());
        for bad in [
            format!("tg://proxy?server=127.0.0.2&port=1443&secret=dd{secret}"),
            format!("tg://proxy?server=127.0.0.1&port=0&secret=dd{secret}"),
            format!("tg://proxy?server=127.0.0.1&port=65536&secret=dd{secret}"),
            format!("tg://proxy?server=127.0.0.1&port=01443&secret=dd{secret}"),
            format!("tg://proxy?server=127.0.0.1&port=1443&secret=dd{secret}&x=1"),
            format!(
                "tg://proxy?server=127.0.0.1&port=1443&secret=dd{} ",
                &secret[..31]
            ),
            "tg://proxy?server=127.0.0.1&port=1443&secret=ddzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
                .to_string(),
            format!(" tg://proxy?server=127.0.0.1&port=1443&secret=dd{secret}"),
        ] {
            assert!(validate_telegram_proxy_link(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn page_url_requires_scheme_and_host() {
        assert_eq!(
            validate_page_url(" https://example.com/path ").unwrap(),
            "https://example.com/path"
        );
        assert!(validate_page_url("https://").is_err());
        assert!(validate_page_url("file:///C:/x").is_err());
        assert!(validate_page_url("https://exa mple.com").is_err());
        assert!(validate_page_url("https://user@evil.test").is_err());
        assert!(validate_page_url("https://host\\@evil.test").is_err());
    }

    #[test]
    fn page_url_rejects_paths_and_junk_hosts() {
        // Ни одного случая, когда ShellExecuteW/explorer открывает папку.
        assert_eq!(
            validate_page_url("https://example.com:8443/watch?v=1").unwrap(),
            "https://example.com:8443/watch?v=1"
        );
        assert!(validate_page_url("https://example.com:99999").is_err());
        assert!(validate_page_url("https://localhost/").is_err());
        assert!(validate_page_url("https://exa_mple.com").is_err());
        assert!(validate_page_url("https://-bad-.com").is_err());
        assert!(validate_page_url("https://example..com").is_err());
        assert!(validate_page_url("C:/Windows/System32").is_err());
        assert!(validate_page_url("https:///System32").is_err());
        assert!(validate_page_url("https://[::1]/").is_err());
    }
}
