//! Протокол Named Pipe: команды gui -> daemon и события/статус daemon -> gui.

use serde::{Deserialize, Serialize};

use crate::strategy::{StrategyId, StrategyStatus, TestOutcome};

/// Режим работы обхода.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrategyMode {
    /// Одна стратегия для всего трафика.
    #[default]
    Single,
    /// Отдельные стратегии для YouTube/Google, Discord и общих ресурсов.
    AdaptiveMix,
}

/// Выбор стратегий для адаптивного микса.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixStrategySelection {
    /// Стратегия для YouTube и Google.
    pub youtube_google: StrategyId,
    /// Стратегия для Discord.
    pub discord: StrategyId,
    /// Стратегия для остальных ресурсов.
    pub general: StrategyId,
}

/// Запрос gui в daemon по Named Pipe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuiCommand {
    /// Полный снимок состояния.
    GetStatus,
    /// Манифест (сервисы, пресеты стратегий, теги провайдеров).
    GetManifest,
    /// Подписка на события daemon (после Ack по этому же pipe идут NDJSON-события).
    Subscribe {
        /// Версия протокола подписчика; отсутствие — старый GUI, которому
        /// нельзя слать новые варианты событий.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol_version: Option<u32>,
    },
    /// Запустить обход на выбранной стратегии.
    Start {
        /// Идентификатор стратегии из манифеста.
        strategy_id: StrategyId,
    },
    /// Запустить адаптивный микс из трёх стратегий.
    ///
    /// Команда протокола 19: GUI не должен отправлять её старой службе.
    /// Daemon обязан проверить все три идентификатора по манифесту до
    /// остановки уже работающего обхода.
    StartMix {
        /// Стратегии групп микса.
        selection: MixStrategySelection,
    },
    /// Остановить обход.
    Stop,
    /// Запустить тест стратегий группами с изоляцией диапазонами портов.
    ///
    /// `strategy_ids: None` — обычный тест всех стратегий манифеста.
    /// `Some(ids)` — выборочная проверка только названных стратегий;
    /// пустой список, дубли и неизвестные id daemon отклоняет до остановки
    /// обхода. Поле с `default`, чтобы старый GUI без него по-прежнему
    /// запускал полный тест.
    TestStrategies {
        /// Выбранные стратегии или `None` для теста всех.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        strategy_ids: Option<Vec<StrategyId>>,
        /// Новый GUI просит подробный ответ `TestStarted`; старый GUI поле
        /// не присылает и по-прежнему получает `Ack` на полный тест.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detailed_response: Option<bool>,
        /// `Some(true)` — каждая стратегия проходит полную проверку по
        /// очереди, без скрининга и отсева лидеров. Отсутствие поля —
        /// обычный тест; старая служба такое поле проигнорировала бы,
        /// поэтому GUI отправляет его только службе протокола 15+.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        full_check: Option<bool>,
        /// `Some(true)` — быстрая проверка всех стратегий: только скрининг,
        /// без полного подтверждения лидеров и без автопереключения.
        /// Старая служба поле проигнорировала бы, поэтому GUI отправляет
        /// его только службе протокола 17+.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quick_check: Option<bool>,
    },
    /// Точечно отменить тест именно этого прогона.
    ///
    /// В отличие от общего `Stop`, несовпавший `test_run_id` ничего не
    /// трогает: GUI не может случайно остановить уже новую операцию.
    CancelTest {
        /// Идентификатор прогона из `TestStarted`/статуса.
        test_run_id: u64,
    },
    /// Найти сбойные домены пассивным сниффером.
    SniffDomains,
    /// Показать, что именно будет добавлено в user-лист (без записи).
    PreviewDomainChange {
        /// Кандидаты из сниффера (проверяются daemon).
        domains: Vec<String>,
    },
    /// Применить план по токену из `PreviewDomainChange`.
    ApplyDomainChange {
        /// Токен плана, полученный от daemon.
        token: String,
    },
    /// Вернуть user-листы к состоянию до применения плана.
    RollbackDomainChange {
        /// Идентификатор резервной копии из `AppliedDomainChange`.
        backup_id: String,
    },
    /// Доступные бэкапы user-листов (переживают перезапуск GUI/daemon).
    GetDomainBackups,
    /// Текущее содержимое пользовательского списка обхода.
    GetUserDomains,
    /// Включить или выключить сервис (набор его доменов) в обходе.
    ///
    /// Включение снимает домены из `list-exclude-user.txt` и добавляет в
    /// `list-general-user.txt` те, которых нет в базовых правилах. Выключение
    /// отправляет домены в `list-exclude-user.txt`: winws исключает их, даже
    /// если они есть в базовых списках.
    SetServiceEnabled {
        /// Домены сервиса из манифеста.
        domains: Vec<String>,
        /// `true` — сервис должен работать через обход.
        enabled: bool,
    },
    /// Содержимое одного пользовательского списка для точечной правки.
    GetUserList {
        /// Какой именно `*-user.txt` редактируем.
        list: UserListKind,
    },
    /// Полностью заменить пользовательский список проверенным текстом.
    SetUserList {
        /// Какой список заменить.
        list: UserListKind,
        /// Новое содержимое: построчно домены и комментарии `#`.
        content: String,
    },
    /// Очистить один пользовательский список.
    ClearUserList {
        /// Какой список очистить.
        list: UserListKind,
    },
    /// Удалить конкретные домены из обоих пользовательских списков.
    RemoveUserDomains {
        /// Домены или ссылки; daemon нормализует их сам.
        domains: Vec<String>,
    },
    /// Все списки из `zapret\lists` — то, что реально читает winws.
    ///
    /// В отличие от `GetUserDomains` (только пользовательский список), это
    /// полная картина: базовые списки правил, google-список, исключения,
    /// ipset и пользовательские добавления.
    ListZapretLists,
    /// История доменов, которые не удалось открыть через обход.
    GetFailedDomains,
    /// Записать сбойный домен (после неудачного `ProbeHost` или сниффера).
    RecordFailedDomain {
        /// Домен или ссылка.
        host: String,
        /// Короткая причина: `sniffer`, `timeout`, `dns` и т.п.
        reason: String,
    },
    /// Убрать домен из истории сбоев.
    RemoveFailedDomain {
        /// Нормализованный домен.
        host: String,
    },
    /// Очистить всю историю сбоев.
    ClearFailedDomains,
    /// Проверить, открывается ли конкретный домен через текущий обход.
    ///
    /// Резолвинг идёт через DoH, поэтому вердикт не зависит от отравленного
    /// системного DNS: `resolved = false` означает, что домен не удалось
    /// разрешить даже через DoH.
    ProbeHost {
        /// Домен или ссылка; daemon нормализует значение сам.
        host: String,
    },
    /// Приостановить обход вручную.
    Pause,
    /// Возобновить обход вручную.
    Resume,
    /// Обновить manifest/правила (daemon скачивает и проверяет подпись).
    UpdateRules,
    /// Проверить подписанный бандл правил Flowseal (для плашки в боковой панели).
    CheckRulesUpdate,
    /// Текущие настройки фонового самолечения (watchdog).
    GetWatchdog,
    /// Изменить настройки самолечения; применяются сразу, без перезапуска службы.
    SetWatchdog {
        /// Новые параметры (значения ограничиваются допустимым диапазоном).
        config: WatchdogConfig,
    },
    /// Текущая конфигурация вариативной паузы для игр.
    GetAnticheat,
    /// Сохранить конфигурацию паузы; применяется сразу, без перезапуска службы.
    SetAnticheat {
        /// Новые параметры (значения ограничиваются допустимым диапазоном).
        config: AnticheatConfig,
    },
    /// Желаемое состояние экспериментальных функций обхода (протокол 20).
    GetExperimentalBypass,
    /// Сохранить desired-флаги экспериментальных функций (протокол 20).
    ///
    /// Работающий `winws2` не перезапускается: флаги применяются со
    /// следующего prepare/start/restart обхода.
    SetExperimentalBypass {
        /// Новые desired-флаги; оба по умолчанию `false`.
        config: ExperimentalBypassConfig,
    },
    /// Проверить GitHub Releases на новую подписанную версию.
    CheckUpdate,
    /// Список подписанных релизов для выбора версии приложения.
    ListReleases,
    /// Скачать подписанный релиз и подготовить установку.
    ///
    /// `version = None` — обычное обновление: только новее установленной.
    /// Явный выбор версии разрешает также переустановку и откат; daemon
    /// при этом временно понижает границу защиты от отката только до
    /// версии, непосредственно предшествующей выбранной.
    StageUpdate {
        /// Выбранная пользователем версия; `None` — последний релиз.
        /// Не сериализуется при `None`, чтобы старая служба поняла команду.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
    },
    /// Подготовить деинсталляцию: остановить тест и winws2, вернуть DNS и
    /// сообщить путь исходного exe, который запустит деинсталлятор.
    PrepareUninstall,
    /// Отменить подготовку деинсталляции, если GUI не смог запустить
    /// деинсталлятор после успешной подготовки: daemon снимает подавление
    /// обслуживания и снова поднимает включённый Telegram-прокси. Обход и
    /// DNS Guard автоматически не перезапускаются.
    CancelUninstallPreparation,
    /// Настройки GUI: хоткей, подсказка при копировании, интервал проверки обновлений.
    GetUiSettings,
    /// Сохранить настройки GUI; действуют сразу, без перезапуска службы.
    SetUiSettings {
        /// Новые значения (daemon клипует и проверяет строку хоткея).
        config: UiSettingsConfig,
    },
    /// Smart DNS Guard: текущие настройки + результат диагностики.
    GetDnsGuard,
    /// Сохранить настройки Smart DNS Guard.
    SetDnsGuard {
        /// JSON DnsGuardSettings (mode,provider,user_consent).
        config: serde_json::Value,
        /// Непрозрачный снимок файла настроек, который форма получила из
        /// `GetDnsGuard`. Daemon сравнивает его с фактическим файлом перед
        /// записью: ручная правка `dns_guard.json` не создаёт события, но
        /// обязана превращать сохранение устаревшей формы в stale-ошибку.
        /// Отсутствие значения у старого клиента тоже fail-closed.
        #[serde(default)]
        expected_settings_revision: Option<String>,
    },
    /// Включить Smart DNS Guard (DoH) принудительно.
    DnsGuardApply,
    /// Откатить DNS к исходным/DHCP.
    DnsGuardRestore,
    /// Явно сбросить повреждённый `dns_backup.json`, когда guard доказанно
    /// не применён и релевантного loopback нет. DNS при этом не меняется и
    /// автоматический DHCP не выполняется.
    DnsGuardRepairBackup,
    /// Smart DNS Guard: прогнать диагностику подмены DNS.
    DnsGuardDiagnose,
    /// Telegram MTProto WS-прокси: текущее состояние.
    GetTelegramProxy,
    /// Включить/выключить Telegram-прокси и задать порт; секрет хранит daemon.
    SetTelegramProxy {
        /// Желаемое состояние прокси.
        enabled: bool,
        /// Порт локального listener-а на 127.0.0.1.
        port: u16,
    },
    /// Сгенерировать новый секрет Telegram-прокси; активные соединения закрываются.
    RegenerateTelegramProxySecret,
}

/// Ответ daemon на запрос gui.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PipeResponse {
    /// Успех с полезной нагрузкой.
    Ok {
        /// Данные ответа (снимок состояния, результаты теста, домены).
        data: ResponseData,
    },
    /// Ошибка обработки команды.
    Err {
        /// Человекочитаемое сообщение.
        message: String,
    },
}

/// Полезная нагрузка успешного ответа.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResponseData {
    /// Снимок текущего состояния daemon.
    Status(Box<StatusSnapshot>),
    /// Манифест правил.
    Manifest(Box<crate::manifest::Manifest>),
    /// Итоги параллельного теста стратегий.
    TestResults {
        /// Результат по каждой стратегии.
        results: Vec<TestOutcome>,
    },
    /// Тест принят daemon: идентификатор прогона и фактически проверяемый набор.
    TestStarted {
        /// Идентификатор именно этого прогона теста.
        test_run_id: u64,
        /// Выбранные стратегии в порядке манифеста; `None` — проверяются все.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selected_strategy_ids: Option<Vec<StrategyId>>,
        /// Подтверждение режима полной проверки без скрининга.
        /// `None` — старая служба режим не подтвердила.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        full_check: Option<bool>,
        /// Подтверждение быстрой проверки без полного подтверждения лидеров.
        /// `None` — старая служба режим не подтвердила.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quick_check: Option<bool>,
    },
    /// Итог точечной отмены теста.
    TestCancelResult {
        /// Идентификатор прогона, который просили отменить.
        test_run_id: u64,
        /// `true` — отмена применена к совпадающему прогону; `false` —
        /// совпадающего активного прогона нет и ничего не изменено.
        cancelled: bool,
    },
    /// Домены, найденные сниффером.
    SniffedDomains {
        /// Корневые домены (например, `googlevideo.com`).
        domains: Vec<String>,
    },
    /// Настройки самолечения (watchdog).
    Watchdog(Box<WatchdogConfig>),
    /// Настройки вариативной паузы для игр.
    Anticheat(Box<AnticheatConfig>),
    /// Желаемое состояние экспериментальных функций обхода.
    ExperimentalBypass(Box<ExperimentalBypassConfig>),
    /// Что daemon собирается записать в user-листы.
    DomainPlan(Box<DomainChangePlan>),
    /// Подтверждение применения доменов с данными для отката.
    DomainChangeApplied(Box<AppliedDomainChange>),
    /// Бэкапы, доступные для отката после перезапуска GUI.
    ///
    /// Именно struct-вариант: `#[serde(tag = "kind")]` не сериализует newtype
    /// с последовательностью («cannot serialize tagged newtype variant»), и
    /// ответ молча ломался бы.
    DomainBackups {
        /// Доступные бэкапы, свежие первыми.
        backups: Vec<AppliedDomainChange>,
    },
    /// Текущие домены в `list-general-user.txt`.
    UserDomains {
        /// Записи пользовательского списка (с `^`, если он там есть).
        domains: Vec<String>,
    },
    /// Сервис включён/выключен в обходе.
    ServiceEnabled {
        /// Итоговое состояние: `true` — сервис в обходе.
        enabled: bool,
        /// Сколько доменов добавлено в user-лист (их не было в базовых правилах).
        added: usize,
        /// Сколько доменов попало в исключения.
        excluded: usize,
        /// Были ли списки применены к работающему обходу.
        restarted: bool,
    },
    /// Содержимое всех файлов списков zapret.
    ZapretLists {
        /// Файлы в алфавитном порядке.
        lists: Vec<ZapretListFile>,
    },
    /// Сырой текст одного пользовательского списка для редактора.
    UserListContent {
        /// Какой список был прочитан.
        list: UserListKind,
        /// Содержимое файла (может быть пустым).
        content: String,
    },
    /// Итог очистки/правки/удаления доменов из пользовательских списков.
    UserListChanged(Box<UserListChanged>),
    /// История сбойных доменов, свежие первыми.
    FailedDomains {
        /// Записи журнала.
        domains: Vec<FailedDomain>,
    },
    /// Вердикт проверки конкретного домена через работающий обход.
    HostProbe(Box<HostProbe>),
    /// Результат проверки обновлений.
    UpdateInfo {
        /// Версия установленного приложения.
        current_version: String,
        /// Более новый подписанный релиз; `None` — обновлений нет.
        release: Option<crate::update::ReleaseManifest>,
    },
    /// Подписанные релизы, доступные для выбора, свежие первыми.
    ReleaseList {
        /// Версия установленного приложения.
        current_version: String,
        /// Только релизы с проверенной подписью `release.json`.
        releases: Vec<crate::update::ReleaseManifest>,
    },
    /// Релиз скачан, проверен и готов к установке.
    UpdateStaged {
        /// Версия скачанного релиза.
        version: String,
        /// Путь к проверенному exe в каталоге `updates`.
        path: String,
        /// `true`, если установка является откатом или переустановкой и
        /// граница защиты от отката временно понижена.
        #[serde(default)]
        downgrade: bool,
    },
    /// Деинсталляция подготовлена: обход остановлен, DNS возвращён.
    UninstallPrepared {
        /// Исходный `OTD-Bypass.exe`, если его путь был записан лаунчером.
        launcher_path: Option<String>,
        /// Размер исходного exe из sidecar лаунчера.
        #[serde(default)]
        launcher_size: Option<u64>,
        /// SHA-256 исходного exe из sidecar лаунчера: GUI запускает
        /// деинсталлятор только при совпадении отпечатка.
        #[serde(default)]
        launcher_sha256: Option<String>,
    },
    /// Доступное обновление подписанного бандла правил.
    RulesUpdateInfo {
        /// Установленная версия правил.
        current_rules_version: String,
        /// Более новый подписанный бандл; `None` — обновлений нет.
        update: Option<RulesBundleSummary>,
    },
    /// Настройки интерфейса (хоткей, буфер обмена, интервал проверки обновлений).
    UiSettings(Box<UiSettingsConfig>),
    /// Подтверждение (команда принята).
    Ack,
    /// Smart DNS Guard: настройки + диагностика (serde_json::Value).
    DnsGuard(serde_json::Value),
    /// Состояние встроенного Telegram MTProto WS-прокси.
    TelegramProxy(Box<TelegramProxyState>),
}

/// Состояние Telegram-прокси: желаемые настройки и фактический runtime.
///
/// `Debug` здесь ручной, а не производный: секрет и готовая ссылка (в ней тот
/// же секрет) не должны попадать в журнал от одного будущего `?state` в
/// трассировке. Сериализация при этом прежняя — GUI секрет по-прежнему нужен.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramProxyState {
    /// Включён ли прокси в настройках.
    pub enabled: bool,
    /// Порт локального listener-а на 127.0.0.1.
    pub port: u16,
    /// Секрет в hex без префикса `dd`; `None`, пока прокси ни разу не включали.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Слушает ли прокси порт прямо сейчас.
    pub running: bool,
    /// Последняя ошибка запуска/работы, если прокси не поднялся.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Число активных клиентских соединений.
    #[serde(default)]
    pub active_connections: usize,
    /// Готовая ссылка `tg://proxy...`; есть только при работающем прокси.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_link: Option<String>,
}

impl std::fmt::Debug for TelegramProxyState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramProxyState")
            .field("enabled", &self.enabled)
            .field("port", &self.port)
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("running", &self.running)
            .field("error", &self.error)
            .field("active_connections", &self.active_connections)
            .field(
                "proxy_link",
                &self.proxy_link.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// Какой пользовательский список `*-user.txt` редактируется.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserListKind {
    /// `list-general-user.txt` — домены в обходе.
    General,
    /// `list-exclude-user.txt` — исключения из обхода.
    Exclude,
}

/// Результат точечной правки пользовательских списков.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserListChanged {
    /// Были ли реально изменены файлы.
    pub changed: bool,
    /// Сколько строк/доменов затронуто.
    pub count: usize,
    /// Идентификатор бэкапа для отката (`rollback_domain_change`).
    pub backup_id: Option<String>,
    /// Применены ли изменения к работающему winws.
    pub restarted: bool,
}

/// Одна запись истории сбойных доменов.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedDomain {
    /// Нормализованный домен.
    pub host: String,
    /// Причина последнего сбоя.
    pub reason: String,
    /// Сколько раз домен не открывался.
    pub count: u32,
    /// Первая фиксация, Unix time в миллисекундах.
    pub first_seen_ms: u64,
    /// Последняя фиксация, Unix time в миллисекундах.
    pub last_seen_ms: u64,
}

/// Почему домен не попал в обход.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum DomainSkip {
    /// Имя домена не прошло валидацию.
    Invalid {
        /// Исходное значение из запроса.
        domain: String,
        /// Человекочитаемая причина.
        detail: String,
    },
    /// Домен уже есть в user-листе.
    AlreadyAdded {
        /// Нормализованный домен.
        domain: String,
    },
    /// Превышен лимит доменов за одну операцию.
    TooMany {
        /// Сколько доменов не вошло в план.
        count: usize,
    },
}

/// План записи найденных доменов в обход.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainChangePlan {
    /// Токен для `ApplyDomainChange` (действует до следующего preview).
    pub token: String,
    /// Домены, которые будут дописаны в `list-general-user.txt`.
    pub to_add: Vec<String>,
    /// Домены, которые будут убраны из `list-exclude-user.txt`.
    pub to_remove_from_exclude: Vec<String>,
    /// Отклонённые кандидаты с причиной.
    pub skipped: Vec<DomainSkip>,
    /// Предупреждения (например, активная стратегия не читает user-лист).
    pub warnings: Vec<String>,
}

/// Один файл из `zapret\lists` с его содержимым.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZapretListFile {
    /// Имя файла, например `list-general.txt`.
    pub file: String,
    /// Непустые строки файла в исходном порядке (с префиксом `^`, если он есть).
    pub entries: Vec<String>,
    /// Количество непустых строк в файле (может быть больше `entries.len()`,
    /// если список обрезан лимитом).
    pub total: usize,
}

/// Вердикт проверки одного домена через активный обход.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProbe {
    /// Нормализованный домен, который проверяли.
    pub host: String,
    /// Удалось ли разрешить имя (через DoH, затем системный DNS).
    pub resolved: bool,
    /// Каким резолвером получен ответ: `doh`, `system` или `none`.
    ///
    /// `system` при неудачной пробе — признак отравленного системного DNS:
    /// обход в этом случае не поможет.
    pub resolved_via: String,
    /// Проба не уложилась в бюджет: вердикт неизвестен, а не отрицательный.
    pub timed_out: bool,
    /// Работал ли обход в момент проверки.
    pub bypass_active: bool,
    /// Прошёл ли TLS-handshake и пришёл ли ответ.
    pub ok: bool,
    /// Сколько миллисекунд заняла проверка.
    pub latency_ms: u64,
    /// Человекочитаемая причина отказа.
    pub note: String,
}

/// Результат применения плана.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedDomainChange {
    /// Идентификатор резервной копии для `RollbackDomainChange`.
    pub backup_id: String,
    /// Реально добавленные домены.
    pub added: Vec<String>,
    /// Перезапущен ли работающий обход, чтобы подхватить список.
    pub restarted: bool,
}

/// Максимум доменов в одной операции (защита от случайного «всего» списка).
pub const MAX_DOMAIN_CHANGE_DOMAINS: usize = 64;

/// Короткое описание доступного бандла правил (для UI, без содержимого).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesBundleSummary {
    /// Версия правил в бандле.
    pub rules_version: String,
    /// Тег/commit вышестоящего репозитория Flowseal.
    pub upstream_ref: String,
    /// Дата сборки бандла.
    pub published_at: Option<String>,
    /// Заметки к обновлению.
    pub notes: String,
    /// Сколько файлов списков будет обновлено.
    pub file_count: usize,
}

/// Рекомендуемый интервал проверки самолечения.
pub const WATCHDOG_RECOMMENDED_INTERVAL_SECS: u64 = 2;
/// Рекомендуемое число подряд провалов до переключения стратегии.
pub const WATCHDOG_RECOMMENDED_FAIL_THRESHOLD: u32 = 2;
/// Минимальный интервал проверки.
pub const WATCHDOG_MIN_INTERVAL_SECS: u64 = 1;
/// Максимальный интервал проверки.
pub const WATCHDOG_MAX_INTERVAL_SECS: u64 = 60;
/// Минимальный порог провалов.
pub const WATCHDOG_MIN_FAIL_THRESHOLD: u32 = 1;
/// Максимальный порог провалов, чтобы не затянуть реакцию.
pub const WATCHDOG_MAX_FAIL_THRESHOLD: u32 = 5;

/// Настройки фонового самолечения (watchdog).
///
/// При рекомендованных значениях реакция на обрыв — единицы секунд,
/// а не 120 секунд, как в прежней фиксированной схеме.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogConfig {
    /// Включено ли самолечение.
    #[serde(default = "watchdog_default_enabled")]
    pub enabled: bool,
    /// Как часто проверять активную стратегию, секунды.
    #[serde(default = "watchdog_default_interval")]
    pub check_interval_secs: u64,
    /// Сколько подряд провальных проверок считают обход «отвалившимся».
    #[serde(default = "watchdog_default_threshold")]
    pub fail_threshold: u32,
}

const fn watchdog_default_enabled() -> bool {
    true
}

const fn watchdog_default_interval() -> u64 {
    WATCHDOG_RECOMMENDED_INTERVAL_SECS
}

const fn watchdog_default_threshold() -> u32 {
    WATCHDOG_RECOMMENDED_FAIL_THRESHOLD
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            enabled: watchdog_default_enabled(),
            check_interval_secs: watchdog_default_interval(),
            fail_threshold: watchdog_default_threshold(),
        }
    }
}

impl WatchdogConfig {
    /// Приводит значения к безопасному диапазону.
    pub fn clamped(self) -> Self {
        Self {
            enabled: self.enabled,
            check_interval_secs: self
                .check_interval_secs
                .clamp(WATCHDOG_MIN_INTERVAL_SECS, WATCHDOG_MAX_INTERVAL_SECS),
            fail_threshold: self
                .fail_threshold
                .clamp(WATCHDOG_MIN_FAIL_THRESHOLD, WATCHDOG_MAX_FAIL_THRESHOLD),
        }
    }

    /// Ориентировочное время реакции до переключения (без времени самой пробы).
    pub fn estimated_reaction_secs(self) -> u64 {
        self.check_interval_secs
            .saturating_mul(u64::from(self.fail_threshold))
    }
}

/// Желаемое состояние экспериментальных функций обхода.
///
/// Это только desired-настройки: daemon применяет их со следующего
/// prepare/start/restart обхода и отдельно сообщает applied-флаги в
/// `StatusSnapshot`. Работающий `winws2` при смене флагов не перезапускается.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentalBypassConfig {
    /// Пилот Lua-ротации резерва Топ-4 для новых General TCP 80/443.
    #[serde(default)]
    pub general_rotation_pilot: bool,
    /// Пассивный shadow-монитор googlevideo.com внутри GoogleVideoTcp.
    #[serde(default)]
    pub googlevideo_shadow: bool,
}

/// Хоткей по умолчанию: взять ссылку из буфера и открыть через обход.
/// Формат — `global-hotkey`: модификаторы + код клавиши (`ctrl+alt+KeyV`).
pub const UI_HOTKEY_DEFAULT: &str = "ctrl+alt+KeyV";
/// Максимальная длина строки хоткея (защита от мусора в конфиге).
pub const UI_HOTKEY_MAX_LEN: usize = 64;
/// Как часто по умолчанию проверять обновления приложения и правил.
pub const UI_UPDATE_CHECK_DEFAULT_SECS: u64 = 1800;
/// Минимальный интервал проверки обновлений.
pub const UI_UPDATE_CHECK_MIN_SECS: u64 = 60;
/// Максимальный интервал проверки обновлений (сутки).
pub const UI_UPDATE_CHECK_MAX_SECS: u64 = 86_400;
/// Задержка перед показом hover-подсказки: сколько курсор должен простоять.
pub const UI_HOVER_DELAY_DEFAULT_MS: u64 = 240;
/// Минимальная задержка hover-подсказки.
pub const UI_HOVER_DELAY_MIN_MS: u64 = 100;
/// Максимальная задержка hover-подсказки.
pub const UI_HOVER_DELAY_MAX_MS: u64 = 1_500;
/// Автоскрытие hover-подсказки по умолчанию: `0` — не скрывать автоматически.
pub const UI_HOVER_AUTO_HIDE_DEFAULT_SECS: u64 = 0;
/// Максимальное автоскрытие hover-подсказки.
pub const UI_HOVER_AUTO_HIDE_MAX_SECS: u64 = 30;
/// Максимум исключённых приложений для hover-подсказки.
pub const UI_HOVER_EXCLUDED_MAX: usize = 32;
/// Максимальная длина имени процесса в исключениях.
pub const UI_HOVER_EXCLUDED_NAME_MAX: usize = 64;

/// Где показывать мини-подсказку при наведении на ссылку.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoverTipScope {
    /// Только в окнах браузеров (Chrome, Edge, Firefox и др.).
    #[default]
    Browser,
    /// Во всех приложениях, которые публикуют ссылку через доступность Windows.
    Everywhere,
}

/// Что писать во второй строке подсказки: только домен или полный адрес.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoverUrlStyle {
    /// Короткий вид: домен без пути и параметров.
    #[default]
    Host,
    /// Полный адрес ссылки (в окне он обрезается по ширине).
    Full,
}

/// Настройки интерфейса, которые меняются в GUI и хранятся службой.
///
/// Служба — владелец `ProgramData`, поэтому GUI (без прав администратора)
/// не может писать эти файлы напрямую: только через `SetUiSettings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiSettingsConfig {
    /// Сочетание клавиш для «открыть ссылку из буфера через обход».
    #[serde(default = "ui_hotkey_default")]
    pub hotkey: String,
    /// Общий выключатель открытия ссылок (хоткей, плашка и подсказка).
    ///
    /// Меняется из меню трея и из настроек интерфейса. При `false` ни один из
    /// трёх способов не срабатывает, но сами настройки сохраняются — повторное
    /// включение возвращает прежний хоткей и режимы подсказок.
    #[serde(default = "ui_link_open_default")]
    pub link_open_enabled: bool,
    /// Показывать плашку «Открыть через обход?» при копировании ссылки.
    #[serde(default = "ui_clipboard_hint_default")]
    pub clipboard_hint: bool,
    /// Период фоновой проверки обновлений, секунды.
    #[serde(default = "ui_update_check_default")]
    pub update_check_interval_secs: u64,
    /// Показывать маленькую подсказку с кнопкой при наведении на ссылку.
    ///
    /// Определение ссылки идёт через UI Automation, без расширения браузера.
    /// По умолчанию выключено: опрос доступности на каждом движении мыши
    /// заметен на слабых машинах, поэтому функция включается осознанно.
    #[serde(default)]
    pub hover_tip: bool,
    /// Ограничение области применения подсказки.
    #[serde(default)]
    pub hover_scope: HoverTipScope,
    /// Экспериментальный широкий поиск ссылки в тексте и соседних элементах.
    ///
    /// По умолчанию выключен: обычный режим реагирует только на настоящую
    /// гиперссылку из дерева доступности и не цепляется к произвольному тексту.
    #[serde(default)]
    pub hover_experimental_scan: bool,
    /// Сколько миллисекунд курсор должен простоять на ссылке до появления окна.
    ///
    /// Больше значение — меньше ложных срабатываний при проезде мышью, но
    /// подсказка появляется позже. Старые конфиги получают прежние 240 мс.
    #[serde(default = "ui_hover_delay_default")]
    pub hover_delay_ms: u64,
    /// Вторая строка подсказки: короткий домен или полный адрес.
    #[serde(default)]
    pub hover_url_style: HoverUrlStyle,
    /// Через сколько секунд автоматически прятать подсказку (`0` — никогда).
    #[serde(default = "ui_hover_auto_hide_default")]
    pub hover_auto_hide_secs: u64,
    /// Имена процессов, в которых подсказка не показывается.
    ///
    /// Хранятся в нижнем регистре; допускается `chrome.exe` или `chrome`.
    #[serde(default)]
    pub hover_excluded_processes: Vec<String>,
}

fn ui_hotkey_default() -> String {
    UI_HOTKEY_DEFAULT.to_string()
}

const fn ui_link_open_default() -> bool {
    true
}

const fn ui_clipboard_hint_default() -> bool {
    true
}

const fn ui_update_check_default() -> u64 {
    UI_UPDATE_CHECK_DEFAULT_SECS
}

const fn ui_hover_delay_default() -> u64 {
    UI_HOVER_DELAY_DEFAULT_MS
}

const fn ui_hover_auto_hide_default() -> u64 {
    UI_HOVER_AUTO_HIDE_DEFAULT_SECS
}

impl Default for UiSettingsConfig {
    fn default() -> Self {
        Self {
            hotkey: UI_HOTKEY_DEFAULT.to_string(),
            link_open_enabled: true,
            clipboard_hint: true,
            update_check_interval_secs: UI_UPDATE_CHECK_DEFAULT_SECS,
            hover_tip: false,
            hover_scope: HoverTipScope::Browser,
            hover_experimental_scan: false,
            hover_delay_ms: UI_HOVER_DELAY_DEFAULT_MS,
            hover_url_style: HoverUrlStyle::Host,
            hover_auto_hide_secs: UI_HOVER_AUTO_HIDE_DEFAULT_SECS,
            hover_excluded_processes: Vec::new(),
        }
    }
}

/// Грубая проверка формата до регистрации в Tauri: хотя бы один модификатор и одна клавиша.
/// Полный парсинг всё равно делает `tauri-plugin-global-shortcut` при регистрации.
fn hotkey_is_plausible(hotkey: &str) -> bool {
    const MODIFIERS: &[&str] = &[
        "ctrl", "control", "alt", "option", "shift", "meta", "super", "cmd", "command",
    ];
    if hotkey.is_empty() || hotkey.len() > UI_HOTKEY_MAX_LEN {
        return false;
    }
    let mut has_modifier = false;
    let mut has_key = false;
    for part in hotkey.split('+') {
        if part.is_empty() || part.len() > 32 || !part.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
        let lower = part.to_ascii_lowercase();
        if MODIFIERS.contains(&lower.as_str()) {
            has_modifier = true;
        } else {
            has_key = true;
        }
    }
    has_modifier && has_key
}

impl UiSettingsConfig {
    /// Приводит значения к безопасному диапазону. Некорректный хоткей
    /// заменяется на значение по умолчанию, чтобы GUI всегда мог зарегистрировать сочетание.
    pub fn clamped(self) -> Self {
        let hotkey = self.hotkey.trim().to_string();
        let hotkey_ok = hotkey_is_plausible(&hotkey);
        Self {
            hotkey: if hotkey_ok {
                hotkey
            } else {
                UI_HOTKEY_DEFAULT.to_string()
            },
            link_open_enabled: self.link_open_enabled,
            clipboard_hint: self.clipboard_hint,
            update_check_interval_secs: self
                .update_check_interval_secs
                .clamp(UI_UPDATE_CHECK_MIN_SECS, UI_UPDATE_CHECK_MAX_SECS),
            hover_tip: self.hover_tip,
            hover_scope: self.hover_scope,
            hover_experimental_scan: self.hover_experimental_scan,
            hover_delay_ms: self
                .hover_delay_ms
                .clamp(UI_HOVER_DELAY_MIN_MS, UI_HOVER_DELAY_MAX_MS),
            hover_url_style: self.hover_url_style,
            hover_auto_hide_secs: self.hover_auto_hide_secs.min(UI_HOVER_AUTO_HIDE_MAX_SECS),
            hover_excluded_processes: normalize_excluded_processes(self.hover_excluded_processes),
        }
    }
}

/// Приводит исключения к имени процесса в нижнем регистре и убирает мусор.
///
/// Принимает `C:\Program Files\App\app.exe`, `app.exe` и `app`; отбрасывает
/// строки с недопустимыми символами, пустые и слишком длинные.
fn normalize_excluded_processes(raw: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in raw {
        let trimmed = value.trim().trim_matches('"');
        if trimmed.is_empty() {
            continue;
        }
        let name = trimmed
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if name.is_empty() || name.len() > UI_HOVER_EXCLUDED_NAME_MAX {
            continue;
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            continue;
        }
        if !out.iter().any(|existing| existing == &name) {
            out.push(name);
        }
        if out.len() >= UI_HOVER_EXCLUDED_MAX {
            break;
        }
    }
    out
}

/// Рекомендуемый интервал сканирования процессов античитов.
pub const ANTICHEAT_RECOMMENDED_INTERVAL_SECS: u64 = 3;
/// Минимальный интервал сканирования процессов.
pub const ANTICHEAT_MIN_INTERVAL_SECS: u64 = 1;
/// Максимальный интервал сканирования процессов.
pub const ANTICHEAT_MAX_INTERVAL_SECS: u64 = 30;
/// Максимальная задержка перед паузой для одного правила.
pub const ANTICHEAT_MAX_DELAY_SECS: u64 = 60;
/// Максимум пользовательских правил.
pub const ANTICHEAT_MAX_RULES: usize = 64;

/// Что делать с обходом при срабатывании правила.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnticheatPauseMode {
    /// Полная остановка `winws` — самый безопасный вариант для жёстких античитов.
    #[default]
    Full,
    /// Оставить TCP-обход, но убрать UDP/QUIC-блоки стратегии.
    Udp,
}

/// Одно правило паузы: имя процесса или путь к `.exe`, режим и задержка.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnticheatRule {
    /// Имя процесса (`vgc.exe`) или часть пути (`\\EasyAntiCheat\\`).
    pub process: String,
    /// Правило активно.
    #[serde(default = "anticheat_default_enabled")]
    pub enabled: bool,
    /// Режим паузы.
    #[serde(default)]
    pub mode: AnticheatPauseMode,
    /// Ждать столько секунд, подтверждая presence процесса, перед паузой.
    #[serde(default)]
    pub delay_secs: u64,
}

/// Вариативная конфигурация автопаузы для игр.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnticheatConfig {
    /// Включён ли мониторинг античитов.
    #[serde(default = "anticheat_config_default_enabled")]
    pub enabled: bool,
    /// Как часто сканировать процессы, секунды.
    #[serde(default = "anticheat_default_interval")]
    pub scan_interval_secs: u64,
    /// Правила (до `ANTICHEAT_MAX_RULES`).
    #[serde(default)]
    pub rules: Vec<AnticheatRule>,
    /// `true` — пользователь редактировал правила в GUI: манифест их не перезаписывает.
    #[serde(default)]
    pub custom_rules: bool,
}

const fn anticheat_default_enabled() -> bool {
    true
}

/// Мониторинг античитов по умолчанию выключен: пользователь включает его сам.
const fn anticheat_config_default_enabled() -> bool {
    false
}

const fn anticheat_default_interval() -> u64 {
    ANTICHEAT_RECOMMENDED_INTERVAL_SECS
}

impl Default for AnticheatConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            scan_interval_secs: ANTICHEAT_RECOMMENDED_INTERVAL_SECS,
            rules: Vec::new(),
            custom_rules: false,
        }
    }
}

impl AnticheatConfig {
    /// Приводит значения к безопасному диапазону, убирает пустые и повторные правила.
    pub fn clamped(self) -> Self {
        let mut seen: Vec<String> = Vec::new();
        let rules = self
            .rules
            .into_iter()
            .filter_map(|mut rule| {
                rule.process = rule.process.trim().to_string();
                if rule.process.is_empty()
                    || rule.process.len() > 260
                    || rule.process.chars().any(|c| c.is_control())
                {
                    return None;
                }
                let key = rule.process.to_ascii_lowercase();
                if seen.iter().any(|existing| existing == &key) {
                    return None;
                }
                seen.push(key);
                rule.delay_secs = rule.delay_secs.min(ANTICHEAT_MAX_DELAY_SECS);
                Some(rule)
            })
            .take(ANTICHEAT_MAX_RULES)
            .collect();
        Self {
            enabled: self.enabled,
            scan_interval_secs: self
                .scan_interval_secs
                .clamp(ANTICHEAT_MIN_INTERVAL_SECS, ANTICHEAT_MAX_INTERVAL_SECS),
            rules,
            custom_rules: self.custom_rules,
        }
    }
}

/// Причина паузы обхода.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseReason {
    /// Пауза по кнопке пользователя.
    Manual,
    /// Пауза из-за запущенного античита.
    Anticheat,
}

/// Прогресс идущего теста стратегий для интерфейса.
///
/// Процент считается службой по фактически выполненным этапам
/// (подготовка, контрольный прогон, группы стратегий, подтверждение
/// лидеров), а не по прошедшему времени, поэтому он не обещает точное
/// оставшееся время при медленной сети или последовательном перепроверe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestProgress {
    /// Выполненная доля работы, 0..=99 во время теста.
    pub percent: u8,
    /// Код этапа: `preparing`, `baseline`, `screening`, `recheck`,
    /// `full`, `confirmation` или `finishing`.
    pub stage: String,
    /// Сколько стратегий текущего этапа уже завершено.
    pub completed: u32,
    /// Сколько стратегий в текущем этапе; 0 — этап без стратегий.
    pub total: u32,
}

/// Событие daemon -> gui (пуш по pipe, без запроса).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DaemonEvent {
    /// Изменился статус обхода.
    StatusChanged {
        /// Новый статус.
        status: StrategyStatus,
    },
    /// Watchdog переключил стратегию.
    StrategySwitched {
        /// Предыдущая стратегия.
        from: StrategyId,
        /// Новая стратегия.
        to: StrategyId,
        /// Причина переключения.
        reason: String,
    },
    /// Обнаружен античит — обход на паузе.
    AnticheatDetected {
        /// Имя процесса античита.
        process: String,
        /// Применённый режим паузы.
        mode: AnticheatPauseMode,
    },
    /// Античит закрылся — обход вернулся в работу.
    AnticheatClosed,
    /// Готов список сбойных доменов от сниффера.
    SnifferDone {
        /// Корневые домены.
        domains: Vec<String>,
    },
    /// Завершился тест стратегий (даже если gui не ждал ответа).
    TestResultsReady {
        /// Итоговый набор результатов. После выборочной проверки daemon уже
        /// слил свежие итоги выбранных с прежними итогами остальных, поэтому
        /// GUI по-прежнему может заменять набор целиком и не терять старые.
        results: Vec<TestOutcome>,
        /// Какие стратегии реально проверялись в этом прогоне; `None` —
        /// проверялись все. Нужно GUI, чтобы сводка в уведомлении считала
        /// только этот прогон, а не сохранённые итоги остальных.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selected_strategy_ids: Option<Vec<StrategyId>>,
        /// Идентификатор завершённого прогона; отсутствует у старого daemon.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        test_run_id: Option<u64>,
        /// `Some(true)` — завершилась быстрая проверка: итоги кандидатов
        /// неподтверждены, а прежние подтверждённые результаты daemon уже
        /// сохранил при слиянии. Отсутствие поля — обычный, выборочный или
        /// полный тест, в том числе от старой службы.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quick_check: Option<bool>,
    },
    /// Тест отменён и смерть тестового winws2 подтверждена.
    TestCancelled {
        /// Идентификатор отменённого прогона.
        test_run_id: u64,
    },
    /// Прогресс идущего теста изменился (протокол 18).
    TestProgress {
        /// Идентификатор прогона, к которому относится прогресс.
        test_run_id: u64,
        /// Текущий этап и процент выполненной работы.
        progress: TestProgress,
    },
    /// Уведомление для пользователя.
    Notification {
        /// Заголовок.
        title: String,
        /// Текст.
        body: String,
        /// Стабильный код события для GUI. Отсутствует у старых daemon —
        /// поле опциональное и не ломает совместимость протокола.
        #[serde(default)]
        code: Option<String>,
    },
    /// Настройки интерфейса изменились (в том числе из меню трея).
    UiSettingsChanged {
        /// Уже сохранённые и клипуемые службой значения.
        config: Box<UiSettingsConfig>,
    },
    /// Smart DNS Guard: результат диагностики подмены DNS.
    ///
    /// Имя события сохранено для совместимости, но поля различают
    /// `Some(true)`, `Some(false)` и `None` (диагностика ещё не выполнена
    /// или её результат неизвестен), чтобы чистая диагностика снимала
    /// прежний banner, а не оставляла его sticky.
    DnsGuardSpoofed {
        /// Обнаружена ли подмена; `None` — результат неизвестен.
        #[serde(default)]
        spoofed: Option<bool>,
        /// Рекомендовано ли включить защиту DoH; `None` — неизвестно.
        #[serde(default)]
        recommend_doh: Option<bool>,
    },
    /// Telegram-прокси: состояние изменилось. Секрет и ссылка в событие не попадают.
    TelegramProxyStateChanged {
        /// Включён ли прокси в настройках.
        enabled: bool,
        /// Слушает ли прокси порт прямо сейчас.
        running: bool,
        /// Порт локального listener-а.
        port: u16,
        /// Последняя ошибка, если прокси не поднялся.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Smart DNS Guard: состояние защиты изменилось.
    DnsGuardStateChanged {
        /// Включён ли guard или его состояние fail-closed unknown.
        applied: bool,
        /// Фактическое состояние адаптера не подтверждено.
        #[serde(default)]
        state_unknown: bool,
        /// Loopback DNS имеет неизвестное происхождение.
        #[serde(default)]
        loopback_origin_unknown: bool,
        /// Исходный backup отсутствует/повреждён: откат ведёт на
        /// автоматический DNS/DHCP, а не на прежние статические серверы.
        #[serde(default)]
        backup_unknown: bool,
        /// Файл настроек повреждён или недоступен; `None` — старый daemon
        /// этого не сообщал, а не доказанное отсутствие проблемы.
        #[serde(default)]
        settings_unknown: Option<bool>,
        /// Файл настроек не описывает живое состояние guard.
        #[serde(default)]
        settings_diverged: Option<bool>,
        /// Здоровье DoH-прокси: `healthy`, `degraded`, `unhealthy`,
        /// `unknown` или `not_running`.
        #[serde(default = "default_dns_proxy_health")]
        proxy_health: String,
        /// Последний результат диагностики подмены, если известен.
        #[serde(default)]
        spoofed: Option<bool>,
        /// Последняя рекомендация включить DoH, если известна.
        #[serde(default)]
        recommend_doh: Option<bool>,
    },
}

fn default_dns_proxy_health() -> String {
    "unknown".to_string()
}

/// Полный снимок состояния daemon для gui.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    /// Версия протокола.
    pub protocol_version: u32,
    /// Версия установленного приложения (совпадает с версией релиза).
    #[serde(default)]
    pub app_version: String,
    /// Идентификатор запуска процесса daemon; меняется при перезапуске
    /// службы, поэтому интерфейс отличает перезапуск от временной ошибки
    /// чтения статуса. `None` — старый daemon этого поля не сообщал.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_boot_id: Option<String>,
    /// Текущий статус обхода.
    pub status: StrategyStatus,
    /// Активная стратегия (если обход запущен).
    pub active_strategy: Option<StrategyId>,
    /// Текущий режим обхода; отсутствие поля у старой службы означает
    /// единую стратегию.
    #[serde(default)]
    pub strategy_mode: StrategyMode,
    /// Фактический выбор групп адаптивного микса, если режим включён.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mix_selection: Option<MixStrategySelection>,
    /// Применена ли Lua-ротация Топ-4 в фактически запущенном `winws2`.
    ///
    /// Это applied-состояние живого процесса, а не desired-флаг из
    /// `ExperimentalBypassConfig`: при fallback или до следующего запуска
    /// значение остаётся `false`. Отсутствие поля у старой службы — `false`.
    #[serde(default)]
    pub general_rotation_applied: bool,
    /// Применён ли пассивный shadow-монитор googlevideo в фактически
    /// запущенном `winws2`. Отсутствие поля у старой службы — `false`.
    #[serde(default)]
    pub googlevideo_shadow_applied: bool,
    /// Определенный провайдер (ASN + имя).
    pub provider: Option<ProviderInfo>,
    /// Регион пользователя.
    pub region: Option<String>,
    /// Правила из последнего манифеста.
    pub rules_version: Option<String>,
    /// Время аптайма daemon в секундах.
    pub uptime_secs: u64,
    /// Причина паузы, если статус `paused` (или ограниченный обход).
    #[serde(default)]
    pub pause_reason: Option<PauseReason>,
    /// Режим паузы из-за античита: `full` — остановка, `udp` — только TCP.
    #[serde(default)]
    pub pause_mode: Option<AnticheatPauseMode>,
    /// Идентификатор идущего теста; `None` — тест не идёт или daemon старый.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_run_id: Option<u64>,
    /// Фактически проверяемые стратегии идущего теста. Для полного теста
    /// daemon перечисляет все стратегии манифеста, поэтому `None` означает
    /// неизвестный состав, а не «все».
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub testing_strategy_ids: Option<Vec<StrategyId>>,
    /// Прогресс идущего теста; `None` — тест не идёт или daemon старый.
    /// Поле нужно, чтобы заново открытое окно сразу показало процент,
    /// а не ждало следующего события прогресса.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_progress: Option<TestProgress>,
    /// Тест уже завершён или отменён, но смерть тестового winws2 не
    /// подтверждена: новые тесты запрещены, хотя активного прогона нет.
    #[serde(default)]
    pub test_winws_unconfirmed: bool,
}

/// Сведения о провайдере из ASN-детектора.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderInfo {
    /// Номер автономной системы, например `AS12389`.
    pub asn: String,
    /// Человекочитаемое имя.
    pub name: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_roundtrip() {
        let cmd = GuiCommand::Start {
            strategy_id: "yt-badseq".into(),
        };
        let json = serde_json::to_string(&cmd).unwrap();
        let back: GuiCommand = serde_json::from_str(&json).unwrap();
        assert_eq!(cmd, back);
    }

    #[test]
    fn experimental_bypass_protocol_roundtrip_and_defaults() {
        assert_eq!(ExperimentalBypassConfig::default(), ExperimentalBypassConfig {
            general_rotation_pilot: false,
            googlevideo_shadow: false,
        });
        let partial: ExperimentalBypassConfig =
            serde_json::from_str(r#"{"googlevideo_shadow":true}"#).unwrap();
        assert_eq!(partial, ExperimentalBypassConfig {
            general_rotation_pilot: false,
            googlevideo_shadow: true,
        });

        for cmd in [
            GuiCommand::GetExperimentalBypass,
            GuiCommand::SetExperimentalBypass { config: partial },
        ] {
            let json = serde_json::to_string(&cmd).unwrap();
            let back: GuiCommand = serde_json::from_str(&json).unwrap();
            assert_eq!(cmd, back);
        }

        let response = PipeResponse::Ok {
            data: ResponseData::ExperimentalBypass(Box::new(partial)),
        };
        let json = serde_json::to_string(&response).unwrap();
        let back: PipeResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(response, back);
    }

    #[test]
    fn telegram_proxy_state_debug_redacts_secret_and_link() {
        let state = TelegramProxyState {
            enabled: true,
            port: 1443,
            secret: Some("0123456789abcdef0123456789abcdef".into()),
            running: true,
            error: None,
            active_connections: 1,
            proxy_link: Some(
                "tg://proxy?server=127.0.0.1&port=1443&secret=dd0123456789abcdef0123456789abcdef"
                    .into(),
            ),
        };
        let debug = format!("{state:?}");
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains("0123456789abcdef"));
        assert!(!debug.contains("tg://proxy"));
    }

    #[test]
    fn cancel_test_roundtrip() {
        let cmd = GuiCommand::CancelTest { test_run_id: 42 };
        let json = serde_json::to_string(&cmd).unwrap();
        assert_eq!(json, r#"{"type":"cancel_test","test_run_id":42}"#);
        assert_eq!(serde_json::from_str::<GuiCommand>(&json).unwrap(), cmd);

        let resp = ResponseData::TestCancelResult {
            test_run_id: 42,
            cancelled: false,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert_eq!(serde_json::from_str::<ResponseData>(&json).unwrap(), resp);
    }

    #[test]
    fn cancel_uninstall_preparation_roundtrip() {
        let cmd = GuiCommand::CancelUninstallPreparation;
        let json = serde_json::to_string(&cmd).unwrap();
        assert_eq!(json, r#"{"type":"cancel_uninstall_preparation"}"#);
        assert_eq!(serde_json::from_str::<GuiCommand>(&json).unwrap(), cmd);
    }

    #[test]
    fn test_strategies_selection_roundtrip_and_legacy_default() {
        // Старый GUI не присылал поле: это по-прежнему тест всех стратегий.
        let legacy: GuiCommand = serde_json::from_str(r#"{"type":"test_strategies"}"#).unwrap();
        assert_eq!(
            legacy,
            GuiCommand::TestStrategies {
                strategy_ids: None,
                detailed_response: None,
                full_check: None,
                quick_check: None,
            }
        );
        let legacy_subscribe: GuiCommand = serde_json::from_str(r#"{"type":"subscribe"}"#).unwrap();
        assert_eq!(
            legacy_subscribe,
            GuiCommand::Subscribe {
                protocol_version: None
            }
        );
        assert_eq!(
            serde_json::to_string(&legacy_subscribe).unwrap(),
            r#"{"type":"subscribe"}"#
        );
        // Полный тест не добавляет поле, поэтому старая служба его понимает.
        assert_eq!(
            serde_json::to_string(&legacy).unwrap(),
            r#"{"type":"test_strategies"}"#
        );

        let selected = GuiCommand::TestStrategies {
            strategy_ids: Some(vec!["flowseal-alt7".into()]),
            detailed_response: Some(true),
            full_check: None,
            quick_check: None,
        };
        let json = serde_json::to_string(&selected).unwrap();
        assert_eq!(serde_json::from_str::<GuiCommand>(&json).unwrap(), selected);

        let full = GuiCommand::TestStrategies {
            strategy_ids: None,
            detailed_response: Some(true),
            full_check: Some(true),
            quick_check: None,
        };
        let json = serde_json::to_string(&full).unwrap();
        assert!(json.contains(r#""full_check":true"#), "{json}");
        assert_eq!(serde_json::from_str::<GuiCommand>(&json).unwrap(), full);

        let started = ResponseData::TestStarted {
            test_run_id: 9,
            selected_strategy_ids: None,
            full_check: Some(true),
            quick_check: None,
        };
        let json = serde_json::to_string(&started).unwrap();
        assert_eq!(
            serde_json::from_str::<ResponseData>(&json).unwrap(),
            started
        );

        let legacy_event: DaemonEvent =
            serde_json::from_str(r#"{"kind":"test_results_ready","results":[]}"#).unwrap();
        assert_eq!(
            legacy_event,
            DaemonEvent::TestResultsReady {
                results: Vec::new(),
                selected_strategy_ids: None,
                test_run_id: None,
                quick_check: None,
            }
        );

        let selected_event = DaemonEvent::TestResultsReady {
            results: Vec::new(),
            selected_strategy_ids: Some(vec!["flowseal-alt7".into()]),
            test_run_id: Some(7),
            quick_check: None,
        };
        let json = serde_json::to_string(&selected_event).unwrap();
        assert_eq!(
            serde_json::from_str::<DaemonEvent>(&json).unwrap(),
            selected_event
        );
    }

    #[test]
    fn quick_check_roundtrip() {
        let quick = GuiCommand::TestStrategies {
            strategy_ids: None,
            detailed_response: Some(true),
            full_check: None,
            quick_check: Some(true),
        };
        let json = serde_json::to_string(&quick).unwrap();
        assert!(json.contains(r#""quick_check":true"#), "{json}");
        assert_eq!(serde_json::from_str::<GuiCommand>(&json).unwrap(), quick);

        let started = ResponseData::TestStarted {
            test_run_id: 10,
            selected_strategy_ids: None,
            full_check: Some(false),
            quick_check: Some(true),
        };
        let json = serde_json::to_string(&started).unwrap();
        assert_eq!(
            serde_json::from_str::<ResponseData>(&json).unwrap(),
            started
        );

        let event = DaemonEvent::TestResultsReady {
            results: Vec::new(),
            selected_strategy_ids: None,
            test_run_id: Some(10),
            quick_check: Some(true),
        };
        let json = serde_json::to_string(&event).unwrap();
        assert_eq!(serde_json::from_str::<DaemonEvent>(&json).unwrap(), event);
    }

    #[test]
    fn service_enabled_roundtrip() {
        let cmd = GuiCommand::SetServiceEnabled {
            domains: vec!["twitch.tv".into(), "ttvnw.net".into()],
            enabled: false,
        };
        let json = serde_json::to_string(&cmd).unwrap();
        assert!(json.contains("set_service_enabled"), "{json}");
        assert_eq!(serde_json::from_str::<GuiCommand>(&json).unwrap(), cmd);

        let resp = ResponseData::ServiceEnabled {
            enabled: false,
            added: 0,
            excluded: 2,
            restarted: true,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("service_enabled"), "{json}");
        assert_eq!(serde_json::from_str::<ResponseData>(&json).unwrap(), resp);
    }

    #[test]
    fn list_variants_serialize_as_structs() {
        // internally tagged enum + newtype с последовательностью serde не умеет:
        // такие ответы молча ломались, поэтому все списки — struct-варианты.
        let user = ResponseData::UserDomains {
            domains: vec!["example.com".into(), "^dns.google".into()],
        };
        let json = serde_json::to_string(&user).unwrap();
        assert!(json.contains("user_domains"), "{json}");
        assert_eq!(serde_json::from_str::<ResponseData>(&json).unwrap(), user);

        let lists = ResponseData::ZapretLists {
            lists: vec![ZapretListFile {
                file: "list-general.txt".into(),
                entries: vec!["discord.com".into()],
                total: 1,
            }],
        };
        let json = serde_json::to_string(&lists).unwrap();
        assert!(json.contains("zapret_lists"), "{json}");
        assert_eq!(serde_json::from_str::<ResponseData>(&json).unwrap(), lists);

        let backups = ResponseData::DomainBackups {
            backups: vec![AppliedDomainChange {
                backup_id: "b1".into(),
                added: vec!["example.com".into()],
                restarted: true,
            }],
        };
        let json = serde_json::to_string(&backups).unwrap();
        assert!(json.contains("domain_backups"), "{json}");
        assert_eq!(
            serde_json::from_str::<ResponseData>(&json).unwrap(),
            backups
        );
    }

    #[test]
    fn probe_host_roundtrip() {
        let cmd = GuiCommand::ProbeHost {
            host: "www.speedtest.net".into(),
        };
        let json = serde_json::to_string(&cmd).unwrap();
        assert!(json.contains("probe_host"), "{json}");
        let back: GuiCommand = serde_json::from_str(&json).unwrap();
        assert_eq!(cmd, back);

        let resp = ResponseData::HostProbe(Box::new(HostProbe {
            host: "www.speedtest.net".into(),
            resolved: true,
            resolved_via: "doh".into(),
            timed_out: false,
            bypass_active: true,
            ok: true,
            latency_ms: 120,
            note: "получено 512 байт".into(),
        }));
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("host_probe"), "{json}");
        let back: ResponseData = serde_json::from_str(&json).unwrap();
        match back {
            ResponseData::HostProbe(probe) => {
                assert!(probe.ok);
                assert_eq!(probe.host, "www.speedtest.net");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn ui_settings_roundtrip() {
        let config = UiSettingsConfig {
            hotkey: "ctrl+alt+KeyV".into(),
            link_open_enabled: true,
            clipboard_hint: true,
            update_check_interval_secs: 1800,
            hover_tip: true,
            hover_scope: HoverTipScope::Everywhere,
            hover_experimental_scan: true,
            hover_delay_ms: 400,
            hover_url_style: HoverUrlStyle::Full,
            hover_auto_hide_secs: 8,
            hover_excluded_processes: vec!["game.exe".into(), "steam".into()],
        };
        let json = serde_json::to_string(&config).unwrap();
        let back: UiSettingsConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(config, back);

        // Старые конфиги без новых полей должны читаться с безопасными значениями.
        let legacy: UiSettingsConfig =
            serde_json::from_str(r#"{"hotkey":"ctrl+alt+KeyV"}"#).unwrap();
        assert!(!legacy.hover_tip);
        assert_eq!(legacy.hover_scope, HoverTipScope::Browser);
        // Широкий поиск раньше был единственным — после обновления он
        // возвращается только по явному включению.
        assert!(!legacy.hover_experimental_scan);
        // Новые поля старого конфига сохраняют прежнее поведение.
        assert_eq!(legacy.hover_delay_ms, UI_HOVER_DELAY_DEFAULT_MS);
        assert_eq!(legacy.hover_url_style, HoverUrlStyle::Host);
        assert_eq!(legacy.hover_auto_hide_secs, 0);
        assert!(legacy.hover_excluded_processes.is_empty());
        // Старые конфиги не знали про выключатель — функция остаётся включённой.
        assert!(legacy.link_open_enabled);

        let cmd = GuiCommand::SetUiSettings { config };
        let json = serde_json::to_string(&cmd).unwrap();
        assert!(json.contains("set_ui_settings"), "{json}");
        let back: GuiCommand = serde_json::from_str(&json).unwrap();
        assert_eq!(cmd, back);
    }

    #[test]
    fn ui_settings_clamps_bad_hotkeys() {
        for bad in ["", "abc", "++++", "ctrl", "ctrl+", "ctrl+alt"] {
            let config = UiSettingsConfig {
                hotkey: bad.into(),
                clipboard_hint: true,
                update_check_interval_secs: 1,
                ..UiSettingsConfig::default()
            }
            .clamped();
            assert_eq!(config.hotkey, UI_HOTKEY_DEFAULT, "hotkey {bad:?}");
            assert_eq!(config.update_check_interval_secs, UI_UPDATE_CHECK_MIN_SECS);
        }
        let ok = UiSettingsConfig {
            hotkey: "ctrl+shift+F5".into(),
            clipboard_hint: false,
            update_check_interval_secs: 999_999,
            ..UiSettingsConfig::default()
        }
        .clamped();
        assert_eq!(ok.hotkey, "ctrl+shift+F5");
        assert_eq!(ok.update_check_interval_secs, UI_UPDATE_CHECK_MAX_SECS);
    }

    #[test]
    fn ui_settings_clamps_hover_tuning() {
        let config = UiSettingsConfig {
            hover_delay_ms: 1,
            hover_auto_hide_secs: 999,
            hover_excluded_processes: vec![
                "  C:\\Games\\Game.EXE  ".into(),
                "game.exe".into(),
                "".into(),
                "плохое имя.exe".into(),
                "\"steam\"".into(),
            ],
            ..UiSettingsConfig::default()
        }
        .clamped();
        assert_eq!(config.hover_delay_ms, UI_HOVER_DELAY_MIN_MS);
        assert_eq!(config.hover_auto_hide_secs, UI_HOVER_AUTO_HIDE_MAX_SECS);
        // Путь превращается в имя файла, дубликат и мусор отбрасываются.
        assert_eq!(
            config.hover_excluded_processes,
            vec!["game.exe".to_string(), "steam".to_string()]
        );
    }

    #[test]
    fn rules_update_info_roundtrip() {
        let resp = ResponseData::RulesUpdateInfo {
            current_rules_version: "2026.11-flowseal-21".into(),
            update: Some(RulesBundleSummary {
                rules_version: "2026.11-flowseal-22".into(),
                upstream_ref: "1.10.4".into(),
                published_at: None,
                notes: "списки".into(),
                file_count: 5,
            }),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("rules_update_info"), "{json}");
        let back: ResponseData = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, back);
    }

    #[test]
    fn response_error_roundtrip() {
        let resp = PipeResponse::Err {
            message: "winws2.exe not found".into(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains(r#""status":"err""#));
        let back: PipeResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, back);
    }

    #[test]
    fn event_roundtrip() {
        let ev = DaemonEvent::AnticheatDetected {
            process: "vgc.exe".into(),
            mode: AnticheatPauseMode::Full,
        };
        let json = serde_json::to_string(&ev).unwrap();
        let back: DaemonEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(ev, back);
    }

    #[test]
    fn dns_guard_events_distinguish_true_false_and_unknown() {
        let clean = DaemonEvent::DnsGuardSpoofed {
            spoofed: Some(false),
            recommend_doh: Some(false),
        };
        let json = serde_json::to_string(&clean).unwrap();
        assert!(json.contains(r#""spoofed":false"#), "{json}");
        assert_eq!(serde_json::from_str::<DaemonEvent>(&json).unwrap(), clean);

        // Старый daemon слал только recommend_doh и только при подмене:
        // spoofed честно остаётся неизвестным на уровне протокола.
        let legacy: DaemonEvent =
            serde_json::from_str(r#"{"kind":"dns_guard_spoofed","recommend_doh":true}"#).unwrap();
        assert_eq!(
            legacy,
            DaemonEvent::DnsGuardSpoofed {
                spoofed: None,
                recommend_doh: Some(true),
            }
        );

        let state = DaemonEvent::DnsGuardStateChanged {
            applied: true,
            state_unknown: false,
            loopback_origin_unknown: false,
            backup_unknown: true,
            settings_unknown: Some(false),
            settings_diverged: Some(true),
            proxy_health: "degraded".to_string(),
            spoofed: Some(false),
            recommend_doh: Some(false),
        };
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(serde_json::from_str::<DaemonEvent>(&json).unwrap(), state);

        let legacy_state: DaemonEvent =
            serde_json::from_str(r#"{"kind":"dns_guard_state_changed","applied":true}"#).unwrap();
        assert_eq!(
            legacy_state,
            DaemonEvent::DnsGuardStateChanged {
                applied: true,
                state_unknown: false,
                loopback_origin_unknown: false,
                backup_unknown: false,
                settings_unknown: None,
                settings_diverged: None,
                proxy_health: "unknown".to_string(),
                spoofed: None,
                recommend_doh: None,
            }
        );
    }

    #[test]
    fn status_snapshot_roundtrip() {
        let snap = StatusSnapshot {
            protocol_version: 1,
            app_version: "1.0.0".into(),
            daemon_boot_id: Some("0123456789abcdef0123456789abcdef".into()),
            status: StrategyStatus::Running,
            active_strategy: Some("yt-badseq".into()),
            strategy_mode: StrategyMode::AdaptiveMix,
            mix_selection: Some(MixStrategySelection {
                youtube_google: "yt-badseq".into(),
                discord: "discord-general".into(),
                general: "flowseal-general".into(),
            }),
            general_rotation_applied: true,
            googlevideo_shadow_applied: true,
            provider: Some(ProviderInfo {
                asn: "AS12389".into(),
                name: "Ростелеком".into(),
            }),
            region: Some("RU-MOW".into()),
            rules_version: Some("2026.11".into()),
            uptime_secs: 42,
            pause_reason: Some(PauseReason::Anticheat),
            pause_mode: Some(AnticheatPauseMode::Udp),
            test_run_id: Some(7),
            testing_strategy_ids: Some(vec!["yt-badseq".into()]),
            test_progress: Some(TestProgress {
                percent: 42,
                stage: "screening".into(),
                completed: 8,
                total: 21,
            }),
            test_winws_unconfirmed: false,
        };
        let json = serde_json::to_string(&snap).unwrap();
        assert!(
            json.contains(r#""daemon_boot_id":"0123456789abcdef0123456789abcdef""#),
            "{json}"
        );
        let back: StatusSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(snap, back);
        assert_eq!(
            back.daemon_boot_id.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );

        // Старый daemon не присылал поле: это `None`, а не ошибка чтения.
        let legacy: StatusSnapshot = serde_json::from_str(
            r#"{"protocol_version":14,"status":"stopped","active_strategy":null,"provider":null,"region":null,"rules_version":null,"uptime_secs":0}"#,
        )
        .unwrap();
        assert_eq!(legacy.daemon_boot_id, None);
        assert_eq!(legacy.strategy_mode, StrategyMode::Single);
        assert_eq!(legacy.mix_selection, None);
        assert!(!legacy.general_rotation_applied);
        assert!(!legacy.googlevideo_shadow_applied);

        // `None` не сериализуется, чтобы не менять legacy-форму снимка.
        let legacy_json = serde_json::to_string(&legacy).unwrap();
        assert!(!legacy_json.contains("daemon_boot_id"), "{legacy_json}");
    }

    #[test]
    fn watchdog_config_roundtrip_and_defaults() {
        let cfg = WatchdogConfig::default();
        assert_eq!(cfg.check_interval_secs, WATCHDOG_RECOMMENDED_INTERVAL_SECS);
        assert_eq!(cfg.fail_threshold, WATCHDOG_RECOMMENDED_FAIL_THRESHOLD);
        assert!(cfg.enabled);

        // Старые/неполные конфиги должны читаться с рекомендованными значениями.
        let partial: WatchdogConfig = serde_json::from_str(r#"{"enabled":false}"#).unwrap();
        assert!(!partial.enabled);
        assert_eq!(
            partial.check_interval_secs,
            WATCHDOG_RECOMMENDED_INTERVAL_SECS,
        );
        assert_eq!(partial.fail_threshold, WATCHDOG_RECOMMENDED_FAIL_THRESHOLD);
    }

    #[test]
    fn anticheat_monitoring_is_disabled_by_default() {
        let cfg = AnticheatConfig::default();
        assert!(!cfg.enabled);

        // Отсутствующее поле в старом/неполном конфиге тоже не включает
        // мониторинг само по себе.
        let partial: AnticheatConfig = serde_json::from_str("{}").unwrap();
        assert!(!partial.enabled);

        // Отдельные правила из манифеста остаются включёнными: они начнут
        // работать, когда пользователь сам включит мониторинг.
        let rule: AnticheatRule = serde_json::from_str(r#"{"process":"vgc.exe"}"#).unwrap();
        assert!(rule.enabled);
    }
}
