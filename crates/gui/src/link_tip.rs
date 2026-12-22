//! Мини-подсказка при наведении на ссылку.
//!
//! Расширения браузера нет, поэтому ссылка под курсором определяется через
//! UI Automation: Windows публикует гиперссылки в дереве доступности, а мы
//! читаем элемент в точке курсора. Функция включается в настройках и может
//! работать только в браузерах или во всех приложениях. Обычный режим
//! реагирует только на настоящую гиперссылку; широкий поиск по тексту и
//! соседним элементам вынесен в отдельный экспериментальный переключатель.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use shared::{HoverTipScope, HoverUrlStyle};
use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, Position, WebviewUrl,
    WebviewWindow, WebviewWindowBuilder,
};
use windows::Win32::Foundation::{CloseHandle, POINT, RPC_E_CHANGED_MODE, S_FALSE, S_OK};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation8, IUIAutomation, IUIAutomationElement, IUIAutomationLegacyIAccessiblePattern,
    IUIAutomationTextPattern, IUIAutomationTreeWalker, IUIAutomationValuePattern, ROLE_SYSTEM_LINK,
    UIA_HyperlinkControlTypeId, UIA_LegacyIAccessiblePatternId, UIA_TextPatternId,
    UIA_ValuePatternId,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetCursorPos, GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
    SM_YVIRTUALSCREEN,
};
use windows::core::{BSTR, PWSTR};

use crate::tray::{AppState, validate_page_url};

/// Имя дополнительного окна-подсказки.
pub const TIP_WINDOW: &str = "link-tip";
/// Событие с найденной под курсором ссылкой.
const HOVER_LINK_EVENT: &str = "otd-hover-link";
/// Событие, скрывающее подсказку.
const HIDE_TIP_EVENT: &str = "otd-hide-hover-link";

/// Интервал опроса курсора, пока он движется.
const POLL_INTERVAL: Duration = Duration::from_millis(120);
/// Интервал опроса, когда курсор стоит не на ссылке: UI Automation не дёргаем.
const IDLE_INTERVAL: Duration = Duration::from_millis(400);
/// Интервал перепроверки уже показанной ссылки (адрес мог смениться без мыши).
const SHOWN_INTERVAL: Duration = Duration::from_millis(500);
/// Размер окна подсказки в логических пикселях (Tauri задаёт inner_size в них).
/// Физический размер берётся из самого окна: у масштаба 125–150 % он другой.
const TIP_WIDTH: i32 = 320;
const TIP_HEIGHT: i32 = 72;
/// Отступ подсказки от курсора.
const TIP_OFFSET_X: i32 = 16;
const TIP_OFFSET_Y: i32 = 20;
/// Сколько соседних элементов проверяем при поиске URL рядом с курсором.
const MAX_NEIGHBOURS: usize = 8;
/// Сколько PID хранить в кэше имён процессов перед очисткой.
const PROCESS_CACHE_MAX: usize = 64;

/// Состояние функции, обновляемое командами настроек.
#[derive(Clone, Default)]
pub struct HoverTipState {
    /// Включена ли подсказка.
    pub enabled: bool,
    /// Где она показывается.
    pub scope: HoverTipScope,
    /// Искать ссылку в тексте и соседних элементах (эксперимент).
    pub experimental_scan: bool,
    /// Сколько миллисекунд курсор должен простоять до появления окна.
    pub delay: Duration,
    /// Что писать во второй строке: домен или полный адрес.
    pub url_style: HoverUrlStyle,
    /// Автоскрытие подсказки; `None` — не скрывать.
    pub auto_hide: Option<Duration>,
    /// Имена процессов в нижнем регистре, где подсказка не показывается.
    /// `Arc` нужен, чтобы фоновый цикл не копировал список на каждом такте.
    pub excluded: Arc<Vec<String>>,
}

impl HoverTipState {
    /// Состояние из настроек GUI.
    pub fn from_config(config: &shared::UiSettingsConfig) -> Self {
        let delay_ms = config
            .hover_delay_ms
            .clamp(shared::UI_HOVER_DELAY_MIN_MS, shared::UI_HOVER_DELAY_MAX_MS);
        Self {
            enabled: config.link_open_enabled && config.hover_tip,
            scope: config.hover_scope,
            experimental_scan: config.hover_experimental_scan,
            delay: Duration::from_millis(delay_ms),
            url_style: config.hover_url_style,
            auto_hide: (config.hover_auto_hide_secs > 0)
                .then(|| Duration::from_secs(config.hover_auto_hide_secs)),
            excluded: Arc::new(normalize_excluded(&config.hover_excluded_processes)),
        }
    }
}

/// Нормализует исключения ещё раз: `HoverTipState` публичный, и конфиг мог
/// прийти не только из службы. Путь превращается в имя файла, регистр — в
/// нижний, дубликаты и пустые записи отбрасываются.
fn normalize_excluded(raw: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for entry in raw {
        let name = entry
            .trim()
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if name.is_empty() || name.len() > shared::UI_HOVER_EXCLUDED_NAME_MAX {
            continue;
        }
        if out.iter().any(|existing| existing == &name) {
            continue;
        }
        out.push(name);
        if out.len() >= shared::UI_HOVER_EXCLUDED_MAX {
            break;
        }
    }
    out
}

/// Payload события для webview подсказки.
#[derive(Clone, Serialize)]
struct HoverLink {
    url: String,
    /// Видимое имя элемента (или хост из URL, если имени нет).
    label: String,
    /// Какую вторую строку показать: `host` или `full`.
    url_style: &'static str,
    x: i32,
    y: i32,
}

/// Найденная под курсором ссылка до привязки к координатам окна.
struct LinkHit {
    url: String,
    label: String,
}

/// Инициализация COM для потока наблюдателя.
struct ComInit(bool);

impl ComInit {
    fn new() -> Result<Self, String> {
        // SAFETY: COM инициализируется в отдельном потоке наблюдателя, до
        // создания любых COM-объектов; null — допустимый зарезервированный аргумент.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        match hr {
            S_OK | S_FALSE => Ok(Self(true)),
            // COM уже инициализирован в другой модели — инициализацию не снимаем.
            RPC_E_CHANGED_MODE => Ok(Self(false)),
            _ => Err(format!("COM init: {hr:?}")),
        }
    }
}

impl Drop for ComInit {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: снимаем инициализацию в том же потоке, где она была вызвана;
            // `automation` (объявлен позже guard) уже уничтожен.
            unsafe { CoUninitialize() };
        }
    }
}

/// Создаёт окно подсказки (один раз) и запускает фоновый опрос курсора.
pub fn setup_hover_tip(app: &AppHandle) -> Result<(), String> {
    tip_window(app)?;
    let state = app.state::<AppState>();
    let settings = state.hover_tip();
    let app = app.clone();

    std::thread::Builder::new()
        .name("otd-hover-tip".into())
        .spawn(move || monitor(app, settings))
        .map_err(|e| format!("запуск наблюдения за ссылками: {e}"))?;
    Ok(())
}

/// Возвращает (или создаёт) окно подсказки.
fn tip_window(app: &AppHandle) -> Result<WebviewWindow, String> {
    if let Some(window) = app.get_webview_window(TIP_WINDOW) {
        return Ok(window);
    }
    WebviewWindowBuilder::new(app, TIP_WINDOW, WebviewUrl::App("index.html".into()))
        .title("")
        .inner_size(TIP_WIDTH as f64, TIP_HEIGHT as f64)
        .resizable(false)
        .decorations(false)
        .skip_taskbar(true)
        .always_on_top(true)
        // Подсказка не должна красть фокус у браузера/игры.
        .focusable(false)
        .visible(false)
        .build()
        .map_err(|e| format!("окно подсказки ссылки: {e}"))
}

/// Команда Tauri: спрятать подсказку.
#[tauri::command]
pub fn hide_hover_link(app: AppHandle) -> Result<(), String> {
    hide_tip(&app);
    Ok(())
}

/// Команда Tauri: открыть ссылку из подсказки тем же путём, что и подсказку
/// из буфера. Ссылка проверяется в Rust — webview не может подсунуть файл.
#[tauri::command]
pub fn open_hover_link(app: AppHandle, url: String) -> Result<(), String> {
    // Подсказка могла остаться видимой после выключения функции из трея
    // или после отключения только hover-режима в настройках.
    let hover_enabled = app
        .state::<AppState>()
        .hover_tip()
        .lock()
        .map(|state| state.enabled)
        .unwrap_or(false);
    if !app.state::<AppState>().link_open_enabled() || !hover_enabled {
        hide_tip(&app);
        return Ok(());
    }
    let url = validate_page_url(&url)?;
    hide_tip(&app);
    if let Err(e) = app.emit(crate::tray::OPEN_CLIPBOARD_LINK_EVENT, &url) {
        // Webview ещё не слушает — открываем страницу напрямую.
        crate::tray::refresh_page(url.clone())?;
        crate::tray::notify_user(&app, "Открыто через обход", &format!("{url} ({e})"));
    }
    Ok(())
}

/// Прячет окно и очищает состояние подсказки.
fn hide_tip(app: &AppHandle) {
    let visibility = app
        .try_state::<AppState>()
        .map(|state| state.hover_tip_visibility());
    let guard = visibility
        .as_ref()
        .map(|lock| lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner()));
    if let Some(window) = app.get_webview_window(TIP_WINDOW) {
        let _ = window.hide();
    }
    // Скрытие может прийти из UI/команды, а не из наблюдателя. Сообщаем
    // потоку-наблюдателю, чтобы он забыл показанный URL и смог показать
    // подсказку повторно при том же адресе.
    if let Some(state) = app.try_state::<AppState>() {
        state.dismiss_hover_tip();
    }
    drop(guard);
    let _ = app.emit(HIDE_TIP_EVENT, ());
}

/// Фоновый цикл: курсор → элемент доступности → ссылка → окно подсказки.
fn monitor(app: AppHandle, settings: Arc<Mutex<HoverTipState>>) {
    // UI Automation — COM, каждый поток обязан инициализировать Apartment сам.
    let com = match ComInit::new() {
        Ok(com) => com,
        Err(e) => {
            eprintln!("link tip: {e}");
            return;
        }
    };
    // SAFETY: COM уже инициализирован этим потоком; CUIAutomation8 — in-proc
    // сервер, `None` — допустимый outer-указатель. Объект живёт до конца цикла
    // и уничтожается раньше ComInit (объявлен позже).
    let automation: IUIAutomation =
        match unsafe { CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER) } {
            Ok(automation) => automation,
            Err(e) => {
                eprintln!("link tip: UI Automation init failed: {e}");
                drop(com);
                return;
            }
        };

    let mut last_point = (0i32, 0i32);
    let mut still_since = Instant::now();
    let mut shown_url: Option<String> = None;
    let mut shown_label = String::new();
    let mut shown_at = Instant::now();
    // URL, который пользователь скрыл кнопкой или открытием: не показываем его
    // снова, пока курсор не уйдёт с этой ссылки.
    let mut suppressed_url: Option<String> = None;
    let mut miss_ticks = 0u32;
    // Левый верхний угол и физический размер показанного окна (для hit-test).
    let mut tip_rect = (0i32, 0i32, TIP_WIDTH, TIP_HEIGHT);
    // Реальная позиция окна: не двигаем его, если координаты не изменились.
    let mut tip_pos: Option<(i32, i32)> = None;
    let mut processes = ProcessCache::default();

    loop {
        let (enabled, scope, experimental_scan, delay, url_style, auto_hide, excluded) =
            match settings.lock() {
                Ok(state) => (
                    state.enabled,
                    state.scope,
                    state.experimental_scan,
                    state.delay,
                    state.url_style,
                    state.auto_hide,
                    state.excluded.clone(),
                ),
                Err(_) => (
                    false,
                    HoverTipScope::Browser,
                    false,
                    Duration::from_millis(shared::UI_HOVER_DELAY_DEFAULT_MS),
                    HoverUrlStyle::Host,
                    None,
                    Arc::new(Vec::new()),
                ),
            };

        if app
            .try_state::<AppState>()
            .is_some_and(|state| state.take_hover_tip_dismissed())
        {
            // Окно уже спрятано вызывающей стороной; запоминаем адрес, чтобы
            // не показывать его снова, пока курсор не уйдёт с этой ссылки.
            if let Some(url) = shown_url.take() {
                suppressed_url = Some(url);
            }
            shown_label.clear();
            tip_pos = None;
            tip_rect = (0, 0, TIP_WIDTH, TIP_HEIGHT);
        }

        if !enabled {
            if shown_url.is_some() {
                hide_tip(&app);
                shown_url = None;
                shown_label.clear();
            }
            suppressed_url = None;
            tip_pos = None;
            std::thread::sleep(POLL_INTERVAL * 2);
            continue;
        }

        let mut point = POINT::default();
        // SAFETY: указатель на валидный POINT, живущий до конца вызова.
        let _ = unsafe { GetCursorPos(&mut point) };
        let point_now = (point.x, point.y);
        if point_now != last_point {
            last_point = point_now;
            still_since = Instant::now();
        }
        // Не дёргаем UI Automation на каждом движении мыши: ждём, пока курсор
        // простоят заданную в настройках задержку. Спим ровно остаток, чтобы
        // диапазон 100–1500 мс не квантовался шагом опроса.
        let elapsed = still_since.elapsed();
        if elapsed < delay {
            std::thread::sleep((delay - elapsed).min(POLL_INTERVAL));
            continue;
        }

        let found = link_at_point(
            &automation,
            point,
            scope,
            experimental_scan,
            excluded.as_slice(),
            &mut processes,
        );
        match found {
            Some(hit) => {
                miss_ticks = 0;
                if suppressed_url.as_deref() == Some(hit.url.as_str()) {
                    // Скрытую пользователем ссылку не воскрешаем.
                    std::thread::sleep(SHOWN_INTERVAL);
                    continue;
                }
                if shown_url.as_deref() == Some(hit.url.as_str())
                    && auto_hide.is_some_and(|limit| shown_at.elapsed() >= limit)
                {
                    hide_tip(&app);
                    suppressed_url = shown_url.take();
                    shown_label.clear();
                    tip_pos = None;
                    tip_rect = (0, 0, TIP_WIDTH, TIP_HEIGHT);
                    std::thread::sleep(POLL_INTERVAL);
                    continue;
                }

                let window = tip_window(&app).ok();
                let size = window
                    .as_ref()
                    .and_then(|w| w.inner_size().ok())
                    .unwrap_or(PhysicalSize::new(TIP_WIDTH as u32, TIP_HEIGHT as u32));
                let (w, h) = (size.width as i32, size.height as i32);
                let (x, y) = clamp_position(point.x + TIP_OFFSET_X, point.y + TIP_OFFSET_Y, w, h);

                let visibility = app
                    .try_state::<AppState>()
                    .map(|state| state.hover_tip_visibility());
                let guard = visibility
                    .as_ref()
                    .map(|lock| lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner()));
                // Проверка флага и показ должны быть одной критической секцией:
                // иначе «Скрыть» может прийти между проверкой и `show()`.
                if app
                    .try_state::<AppState>()
                    .is_some_and(|state| state.take_hover_tip_dismissed())
                {
                    if let Some(url) = shown_url.take() {
                        suppressed_url = Some(url);
                    }
                    shown_label.clear();
                    tip_pos = None;
                    tip_rect = (0, 0, TIP_WIDTH, TIP_HEIGHT);
                    drop(guard);
                    std::thread::sleep(POLL_INTERVAL);
                    continue;
                }

                let changed =
                    shown_url.as_deref() != Some(hit.url.as_str()) || shown_label != hit.label;
                if changed {
                    shown_url = Some(hit.url.clone());
                    shown_label = hit.label.clone();
                    shown_at = Instant::now();
                    // Новый адрес — двигаем окно даже на прежние координаты.
                    tip_pos = None;
                }
                if tip_pos != Some((x, y)) {
                    if let Some(window) = &window {
                        let _ =
                            window.set_position(Position::Physical(PhysicalPosition::new(x, y)));
                    }
                    tip_pos = Some((x, y));
                }
                tip_rect = (x, y, w, h);

                // Событие публикуем только при смене ссылки или если окно было
                // спрятано: иначе UI перерисовывался бы несколько раз в секунду.
                let visible = window
                    .as_ref()
                    .and_then(|w| w.is_visible().ok())
                    .unwrap_or(false);
                if changed || !visible {
                    if let Some(window) = &window {
                        let _ = window.show();
                    }
                    // Событие публикуем до снятия лока: `hide_tip` отправит
                    // `HIDE_TIP_EVENT` после своего выхода из критической секции,
                    // поэтому UI останется в скрытом состоянии.
                    let _ = app.emit(
                        HOVER_LINK_EVENT,
                        HoverLink {
                            url: hit.url,
                            label: hit.label,
                            url_style: hover_url_style_name(url_style),
                            x,
                            y,
                        },
                    );
                }
                // Лок нужен только вокруг проверки флага и `show()`/emit:
                // держать его ещё 500 мс сна нельзя, иначе «Скрыть» ждёт.
                drop(guard);
                std::thread::sleep(SHOWN_INTERVAL);
            }
            None => {
                // Один пропуск (например, переход между частями текста ссылки)
                // не закрывает подсказку: ждём два такта подряд.
                miss_ticks += 1;
                if miss_ticks < 2 {
                    std::thread::sleep(POLL_INTERVAL);
                    continue;
                }
                // Курсор мог перейти с ссылки прямо на кнопку подсказки —
                // в этот момент окно скрывать нельзя. Размер физический, чтобы
                // hit-test совпадал с реальным окном при масштабировании DPI.
                let on_tip = shown_url.is_some()
                    && point.x >= tip_rect.0
                    && point.x <= tip_rect.0 + tip_rect.2
                    && point.y >= tip_rect.1
                    && point.y <= tip_rect.1 + tip_rect.3;
                if on_tip {
                    std::thread::sleep(IDLE_INTERVAL);
                    continue;
                }
                if shown_url.take().is_some() {
                    hide_tip(&app);
                    shown_label.clear();
                    tip_pos = None;
                    tip_rect = (0, 0, TIP_WIDTH, TIP_HEIGHT);
                }
                // Курсор уже не на ссылке: повторное наведение покажет окно.
                suppressed_url = None;
                // Не дёргаем UIA, пока курсор стоит на пустом месте.
                std::thread::sleep(IDLE_INTERVAL);
            }
        }
    }
}

/// Имя варианта стиля второй строки для webview подсказки.
fn hover_url_style_name(style: HoverUrlStyle) -> &'static str {
    match style {
        HoverUrlStyle::Host => "host",
        HoverUrlStyle::Full => "full",
    }
}

/// Не даём подсказке уйти за виртуальный экран (все мониторы).
fn clamp_position(x: i32, y: i32, tip_w: i32, tip_h: i32) -> (i32, i32) {
    // SAFETY: GetSystemMetrics — чистая функция Win32 без параметров-указателей.
    let left = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
    let top = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
    let width = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) };
    let height = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) };
    let right = (left + width - tip_w - 8).max(left);
    let bottom = (top + height - tip_h - 8).max(top);
    (x.clamp(left, right), y.clamp(top, bottom))
}

/// Кэш имён процессов по PID: `OpenProcess` на каждом такте не нужен.
#[derive(Default)]
struct ProcessCache {
    names: HashMap<i32, String>,
}

impl ProcessCache {
    /// Имя файла процесса в нижнем регистре. Неудачный запрос не кэшируем:
    /// защищённый процесс мог быть недоступен лишь в момент первого опроса.
    fn file_name(&mut self, pid: i32) -> Option<&str> {
        if !self.names.contains_key(&pid) {
            let name = process_file_name(pid)?;
            // Долго живущий поток не должен копить мёртвые PID.
            if self.names.len() >= PROCESS_CACHE_MAX {
                self.names.clear();
            }
            self.names.insert(pid, name);
        }
        self.names.get(&pid).map(String::as_str)
    }
}

/// Ищет ссылку в точке экрана. Возвращает `None` для наших собственных окон
/// и приложений вне выбранной области. Обычный режим требует настоящей
/// гиперссылки; широкий поиск включается только экспериментальным флагом.
fn link_at_point(
    automation: &IUIAutomation,
    point: POINT,
    scope: HoverTipScope,
    experimental_scan: bool,
    excluded: &[String],
    processes: &mut ProcessCache,
) -> Option<LinkHit> {
    // SAFETY: `automation` создан в этом STA и живёт весь цикл; методы UIA
    // возвращают COM-объекты, которые освобождаются при Drop.
    unsafe {
        let element: IUIAutomationElement = automation.ElementFromPoint(point).ok()?;
        // Наши собственные окна не должны вызывать подсказку.
        let pid = element.CurrentProcessId().ok()?;
        if pid == std::process::id() as i32 {
            return None;
        }
        let process = processes.file_name(pid);
        if scope == HoverTipScope::Browser && !process.is_some_and(is_browser_name) {
            return None;
        }
        // Пользовательские исключения действуют в любом режиме области.
        if process.is_some_and(|name| is_excluded(name, excluded)) {
            return None;
        }

        let (label, url) = if experimental_scan {
            // Старый широкий поиск: имя или URL у элемента, родителя, соседа
            // либо текст под курсором. Оставляем только как эксперимент —
            // он цепляется к любому тексту, в котором встречается адрес.
            (
                element_name(&element),
                url_near_element(automation, &element, point)?,
            )
        } else {
            let link = hyperlink_at_or_above(automation, &element)?;
            (
                element_name(&link),
                url_on_hyperlink(&link, &element, point)?,
            )
        };
        Some(LinkHit {
            label: pick_label(label.as_deref(), &url),
            url,
        })
    }
}

/// Адрес уже найденной гиперссылки. Сначала обычные свойства, затем текст
/// под курсором: браузеры иногда публикуют href только через TextPattern.
/// Родители/соседи здесь не сканируются — элемент уже подтверждён как ссылка.
unsafe fn url_on_hyperlink(
    link: &IUIAutomationElement,
    under_cursor: &IUIAutomationElement,
    point: POINT,
) -> Option<String> {
    // SAFETY: все COM-объекты живут в STA наблюдателя; `range` освобождается
    // при выходе из блока, `link`/`under_cursor` живут дольше.
    unsafe {
        if let Some(url) = validated_url(element_url_candidates(link)) {
            return Some(url);
        }
        for source in [link, under_cursor] {
            if let Ok(pattern) =
                source.GetCurrentPatternAs::<IUIAutomationTextPattern>(UIA_TextPatternId)
                && let Ok(range) = pattern.RangeFromPoint(point)
                && let Some(text) = range.GetText(-1).ok().map(|text| text.to_string())
                && let Ok(url) = validate_page_url(&text)
            {
                return Some(url);
            }
        }
        None
    }
}

/// Поднимается не выше чем на 3 уровня по обеим веткам дерева доступности:
/// внутренний текст ссылки часто не сам гиперссылка, но находится внутри
/// `<a>`, а control view и raw view могут расходиться. По соседям и
/// произвольному тексту не ходим — это и вызывало ложные срабатывания.
fn hyperlink_at_or_above(
    automation: &IUIAutomation,
    element: &IUIAutomationElement,
) -> Option<IUIAutomationElement> {
    fn up_to(
        automation: &IUIAutomation,
        element: &IUIAutomationElement,
        levels: usize,
    ) -> Option<IUIAutomationElement> {
        // SAFETY: все COM-объекты живут в STA наблюдателя и освобождаются при
        // Drop; `automation` живёт дольше локальных walker-ов. Глубина 3
        // ограничена, ветвление по двум walker-ам не разрастается.
        unsafe {
            if is_hyperlink_element(element) {
                return Some(element.clone());
            }
            if levels == 0 {
                return None;
            }
            for walker in [
                automation.ControlViewWalker().ok(),
                automation.RawViewWalker().ok(),
            ]
            .into_iter()
            .flatten()
            {
                if let Ok(parent) = walker.GetParentElement(element)
                    && let Some(found) = up_to(automation, &parent, levels - 1)
                {
                    return Some(found);
                }
            }
            None
        }
    }
    up_to(automation, element, 3)
}

/// Жёсткие признаки ссылки из дерева доступности: ControlType Hyperlink или
/// LegacyIAccessible Role = ROLE_SYSTEM_LINK. В `windows 0.62` нет отдельного
/// `IUIAutomationHyperlinkPattern`, поэтому используем эти два свойства.
unsafe fn is_hyperlink_element(element: &IUIAutomationElement) -> bool {
    // SAFETY: элемент живёт в этом STA; pattern-объект освобождается при Drop.
    unsafe {
        if let Ok(control_type) = element.CurrentControlType()
            && control_type == UIA_HyperlinkControlTypeId
        {
            return true;
        }
        if let Ok(pattern) = element.GetCurrentPatternAs::<IUIAutomationLegacyIAccessiblePattern>(
            UIA_LegacyIAccessiblePatternId,
        ) && let Ok(role) = pattern.CurrentRole()
            && role == ROLE_SYSTEM_LINK
        {
            return true;
        }
        false
    }
}

/// Видимое имя элемента; если его нет — имя из LegacyIAccessiblePattern.
unsafe fn element_name(element: &IUIAutomationElement) -> Option<String> {
    // SAFETY: элемент живёт в этом STA; BSTR и pattern-объект освобождаются
    // при выходе из блока.
    unsafe {
        if let Ok(name) = element.CurrentName() {
            let name = name.to_string();
            if !name.trim().is_empty() {
                return Some(name.trim().to_string());
            }
        }
        if let Ok(pattern) = element.GetCurrentPatternAs::<IUIAutomationLegacyIAccessiblePattern>(
            UIA_LegacyIAccessiblePatternId,
        ) && let Ok(name) = pattern.CurrentName()
        {
            let name = name.to_string();
            if !name.trim().is_empty() {
                return Some(name.trim().to_string());
            }
        }
        None
    }
}

/// Добавляет непустой BSTR (BSTR -> String через `to_string`, lossy) в список
/// кандидатов; отдельные ошибки свойств не прерывают поиск.
fn push_candidate(candidates: &mut Vec<String>, value: windows::core::Result<BSTR>) {
    if let Ok(text) = value {
        let text = text.to_string();
        if !text.trim().is_empty() {
            candidates.push(text);
        }
    }
}

/// Все возможные URL одного элемента в порядке надёжности: ValuePattern,
/// LegacyIAccessible (значение и описание), help text и видимое имя.
unsafe fn element_url_candidates(element: &IUIAutomationElement) -> Vec<String> {
    let mut candidates = Vec::with_capacity(5);
    // SAFETY: COM-объекты создаются и освобождаются в одном STA; вызовы не
    // разыменовывают указатели вне времени жизни `element`.
    unsafe {
        if let Ok(pattern) =
            element.GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
        {
            push_candidate(&mut candidates, pattern.CurrentValue());
        }
        if let Ok(pattern) = element.GetCurrentPatternAs::<IUIAutomationLegacyIAccessiblePattern>(
            UIA_LegacyIAccessiblePatternId,
        ) {
            push_candidate(&mut candidates, pattern.CurrentValue());
            push_candidate(&mut candidates, pattern.CurrentDescription());
        }
        push_candidate(&mut candidates, element.CurrentHelpText());
        push_candidate(&mut candidates, element.CurrentName());
    }
    candidates
}

/// Первый кандидат, прошедший проверку `validate_page_url`.
fn validated_url(candidates: impl IntoIterator<Item = String>) -> Option<String> {
    candidates
        .into_iter()
        .find_map(|raw| validate_page_url(&raw).ok())
}

/// Обходит до `MAX_NEIGHBOURS` элементов ветки, начиная с `first`.
unsafe fn scan_siblings(
    walker: &IUIAutomationTreeWalker,
    first: Option<IUIAutomationElement>,
) -> Option<String> {
    // SAFETY: walker и элементы живут в STA наблюдателя дольше текущего обхода;
    // COM-объекты освобождаются автоматически при Drop.
    unsafe {
        let mut current = first;
        for _ in 0..MAX_NEIGHBOURS {
            let Some(element) = current else {
                break;
            };
            if let Some(url) = validated_url(element_url_candidates(&element)) {
                return Some(url);
            }
            // Конец ветки приходит как Err — это нормальное завершение обхода.
            current = walker.GetNextSiblingElement(&element).ok();
        }
        None
    }
}

/// Ищет URL в самом элементе, затем у родителя и ближайших соседей, и
/// напоследок в тексте под курсором через TextPattern.
unsafe fn url_near_element(
    automation: &IUIAutomation,
    element: &IUIAutomationElement,
    point: POINT,
) -> Option<String> {
    // SAFETY: все COM-объекты создаются в STA наблюдателя, `automation` и
    // `element` живут дольше локальных walker/range/pattern; они освобождаются
    // автоматически при Drop.
    unsafe {
        if let Some(url) = validated_url(element_url_candidates(element)) {
            return Some(url);
        }

        for walker in [
            automation.ControlViewWalker().ok(),
            automation.RawViewWalker().ok(),
        ]
        .into_iter()
        .flatten()
        {
            if let Ok(parent) = walker.GetParentElement(element)
                && let Some(url) = validated_url(element_url_candidates(&parent))
            {
                return Some(url);
            }
            // Сначала ближайшие: вложенные элементы и следующие сиблинги —
            // адрес часто лежит в соседнем span заголовка результата поиска.
            let first = walker.GetFirstChildElement(element).ok();
            if let Some(url) = scan_siblings(&walker, first) {
                return Some(url);
            }
            let first = walker.GetNextSiblingElement(element).ok();
            if let Some(url) = scan_siblings(&walker, first) {
                return Some(url);
            }
            // Затем остальные дети родителя (включая самого элемента).
            if let Ok(parent) = walker.GetParentElement(element) {
                let first = walker.GetFirstChildElement(&parent).ok();
                if let Some(url) = scan_siblings(&walker, first) {
                    return Some(url);
                }
            }
        }

        // Текстовый фрагмент под курсором: UIA часто отдаёт адрес только через
        // TextPattern, а содержащий его element хранит значение.
        if let Ok(pattern) =
            element.GetCurrentPatternAs::<IUIAutomationTextPattern>(UIA_TextPatternId)
            && let Ok(range) = pattern.RangeFromPoint(point)
        {
            if let Some(text) = range.GetText(-1).ok().map(|text| text.to_string())
                && let Ok(url) = validate_page_url(&text)
            {
                return Some(url);
            }
            if let Ok(enclosing) = range.GetEnclosingElement()
                && let Some(url) = validated_url(element_url_candidates(&enclosing))
            {
                return Some(url);
            }
        }
        None
    }
}

/// Подпись: видимое имя, если оно не похоже на адрес; иначе хост из URL.
fn pick_label(name: Option<&str>, url: &str) -> String {
    match name.map(str::trim) {
        Some(name) if !name.is_empty() && !looks_like_url(name) => name.chars().take(120).collect(),
        _ => host_from_url(url).unwrap_or_else(|| url.to_string()),
    }
}

/// Имя, которое само выглядит как адрес, не годится в качестве подписи.
fn looks_like_url(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("://") || lower.starts_with("www.")
}

/// Хост из уже проверенного http/https-адреса (без порта).
fn host_from_url(url: &str) -> Option<String> {
    let after_scheme = url.split_once("://")?.1;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    };
    (!host.is_empty()).then(|| host.to_string())
}

/// Имя процесса по PID; список браузеров проверяется по имени файла.
fn process_file_name(pid: i32) -> Option<String> {
    // SAFETY: `buffer`/`len` живут до конца вызова; HANDLE закрывается сразу
    // после QueryFullProcessImageNameW, даже при ошибке.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid as u32).ok()?;
        let mut buffer = [0u16; 32768];
        let mut len = buffer.len() as u32;
        let result = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR::from_raw(buffer.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(handle);
        if result.is_err() || len == 0 || len as usize > buffer.len() {
            return None;
        }
        let full = String::from_utf16_lossy(&buffer[..len as usize]);
        let name = full
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        (!name.is_empty()).then_some(name)
    }
}

/// Браузеры, в которых работает режим «Только в браузере».
fn is_browser_name(name: &str) -> bool {
    const BROWSERS: &[&str] = &[
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "opera.exe",
        "brave.exe",
        "vivaldi.exe",
        "yandex.exe",
        "iexplore.exe",
    ];
    BROWSERS.contains(&name)
}

/// Исключение совпадает и с `chrome.exe`, и с записанным `chrome`.
fn is_excluded(name: &str, excluded: &[String]) -> bool {
    let stem = name.strip_suffix(".exe").unwrap_or(name);
    excluded.iter().any(|entry| {
        let entry_stem = entry.strip_suffix(".exe").unwrap_or(entry);
        entry_stem.eq_ignore_ascii_case(stem)
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_from_config() {
        let mut config = shared::UiSettingsConfig::default();
        let state = HoverTipState::from_config(&config);
        assert!(!state.enabled);
        assert_eq!(state.scope, HoverTipScope::Browser);
        assert!(!state.experimental_scan);
        // Прежние 240 мс — значение по умолчанию для старого конфига.
        assert_eq!(state.delay, Duration::from_millis(240));
        assert_eq!(state.url_style, HoverUrlStyle::Host);
        assert!(state.auto_hide.is_none());
        assert!(state.excluded.is_empty());

        config.hover_tip = true;
        config.hover_scope = HoverTipScope::Everywhere;
        config.hover_experimental_scan = true;
        config.hover_delay_ms = 360;
        config.hover_url_style = HoverUrlStyle::Full;
        config.hover_auto_hide_secs = 8;
        config.hover_excluded_processes = vec!["Game.EXE".into(), "C:\\Games\\game.exe".into()];
        let state = HoverTipState::from_config(&config);
        assert!(state.enabled);
        assert_eq!(state.scope, HoverTipScope::Everywhere);
        assert!(state.experimental_scan);
        assert_eq!(state.delay, Duration::from_millis(360));
        assert_eq!(state.url_style, HoverUrlStyle::Full);
        assert_eq!(state.auto_hide, Some(Duration::from_secs(8)));
        assert_eq!(state.excluded.as_slice(), ["game.exe".to_string()]);

        // Общий выключатель из трея имеет приоритет над режимом подсказки.
        config.link_open_enabled = false;
        assert!(!HoverTipState::from_config(&config).enabled);
    }

    #[test]
    fn browser_and_exclusion_names_match_with_and_without_exe() {
        assert!(is_browser_name("chrome.exe"));
        assert!(!is_browser_name("chrome"));
        let excluded = vec!["chrome".to_string(), "game.exe".to_string()];
        assert!(is_excluded("chrome.exe", &excluded));
        assert!(is_excluded("game", &excluded));
        assert!(!is_excluded("steam.exe", &excluded));
        // Конфиг мог прийти не из службы: регистр не должен ломать исключение.
        assert!(is_excluded("chrome.exe", &["Chrome".to_string()]));
    }

    #[test]
    fn tip_stays_on_screen() {
        // SAFETY: GetSystemMetrics не принимает указателей.
        let left = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
        let top = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
        let (x, y) = clamp_position(i32::MAX, i32::MAX, TIP_WIDTH, TIP_HEIGHT);
        assert!(x >= left && y >= top);
        let (x, y) = clamp_position(i32::MIN, i32::MIN, TIP_WIDTH, TIP_HEIGHT);
        assert_eq!((x, y), (left, top));
    }

    #[test]
    fn label_uses_visible_name_or_host() {
        let url = "https://example.com:8443/watch?v=1";
        assert_eq!(pick_label(Some("Twitch"), url), "Twitch");
        assert_eq!(
            pick_label(Some(" https://twitch.tv/x "), url),
            "example.com"
        );
        assert_eq!(pick_label(Some("  "), url), "example.com");
        assert_eq!(pick_label(None, url), "example.com");
        assert_eq!(pick_label(Some("www.foo.test"), url), "example.com");
    }

    #[test]
    fn url_candidates_are_validated_in_order() {
        let found = validated_url([
            "not a url".to_string(),
            "file:///C:/Windows/System32".to_string(),
            " https://example.com/path ".to_string(),
            "https://second.test/".to_string(),
        ]);
        assert_eq!(found.as_deref(), Some("https://example.com/path"));
    }
}
