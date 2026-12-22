//! OTD-Bypass: один exe, который распаковывает службу/GUI, регистрирует службу
//! и открывает окно. Привилегии требуются только этому лаунчеру.

use std::ffi::{OsStr, OsString, c_void};
use std::fs::{self, OpenOptions};
use std::io::{self, Cursor, Write};
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use shared::windows_paths::{program_data_dir, windows_dir};
use sysinfo::{ProcessesToUpdate, System};
use windows::Wdk::Storage::FileSystem::{
    FILE_RENAME_INFORMATION, FileRenameInformationEx, NtSetInformationFile,
};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GENERIC_ALL, GetLastError, HANDLE, STATUS_ACCESS_DENIED,
    STATUS_NOT_SAME_DEVICE, STATUS_OBJECT_NAME_COLLISION, STATUS_SHARING_VIOLATION, STATUS_SUCCESS,
};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FlushFileBuffers, GetFileInformationByHandle, MOVEFILE_DELAY_UNTIL_REBOOT,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING, WriteFile,
};
use windows::Win32::System::IO::IO_STATUS_BLOCK;
use windows::Win32::System::Threading::{CreateMutexW, GetCurrentProcess, OpenProcessToken};
use windows::Win32::System::WindowsProgramming::{
    FILE_RENAME_FLAG_POSIX_SEMANTICS, FILE_RENAME_FLAG_REPLACE_IF_EXISTS,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::PCWSTR;
use windows_service::Error as ServiceError;
use windows_service::service::{
    ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use zip::ZipArchive;

const SERVICE_NAME: &str = "OTDZapretFrame";
const SERVICE_DISPLAY: &str = "OTD-Bypass (service)";
/// Файл с путём к exe, через который пользователь изначально запустил программу.
/// Он лежит в защищённом ProgramData и используется, чтобы после обновления
/// заменить этот же exe на диске (например, на рабочем столе).
const LAUNCHER_SOURCE_FILE: &str = "launcher_source.json";
const MAX_LAUNCHER_BYTES: u64 = 64 * 1024 * 1024;
/// Право DELETE на дескриптор файла: без него NtSetInformationFile не
/// переименует уже открытый оригинал в `.old`.
const DELETE_ACCESS: u32 = 0x0001_0000;
/// После удаления каталога данных лог больше не пишем: `log()` создаёт
/// `logs/` заново и воскресил бы удалённое дерево ProgramData.
static LOG_DISABLED: AtomicBool = AtomicBool::new(false);
const PAYLOAD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/payload.zip"));
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const MAX_ENTRIES: usize = 512;
const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_COMPRESSION_RATIO: u64 = 200;

fn main() {
    if let Err(error) = run() {
        eprintln!("OTD-Bypass: {error}");
        log(&format!("ERROR: {error}"));
        eprintln!("Нажмите Enter, чтобы закрыть окно.");
        let _ = io::stdin().read_line(&mut String::new());
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let elevated_child = args.iter().any(|arg| arg == "--elevated");
    let apply_update = args.iter().any(|arg| arg == "--apply-update");
    let uninstall = args.iter().any(|arg| arg == "--uninstall");
    // По умолчанию сохраняем настройки и списки: полное удаление данных
    // требует явного --remove-data (приложение спрашивает об этом отдельно).
    let keep_data = !args.iter().any(|arg| arg == "--remove-data");
    let uninstall_temp = args.iter().any(|arg| arg == "--uninstall-temp");
    let uninstall_source = args
        .windows(2)
        .find(|pair| pair[0] == "--uninstall-source")
        .map(|pair| PathBuf::from(&pair[1]));
    let uninstall_source_sha256 = args
        .windows(2)
        .find(|pair| pair[0] == "--uninstall-source-sha256")
        .and_then(|pair| pair[1].to_str().map(str::to_string));
    if !is_elevated() {
        if elevated_child {
            return Err("дочерний процесс не получил права администратора".into());
        }
        let (action, parameters) = if uninstall {
            (
                "удаления приложения",
                if keep_data {
                    "--elevated --uninstall --keep-data"
                } else {
                    "--elevated --uninstall --remove-data"
                },
            )
        } else if apply_update {
            ("установки обновления", "--elevated --apply-update")
        } else {
            ("установки службы", "--elevated")
        };
        println!("OTD-Bypass запросит права администратора для {action}...");
        return elevate(parameters);
    }

    if uninstall && !uninstall_temp {
        // Запущенный exe нельзя удалить сам из себя, поэтому деинсталлятор
        // продолжает работу из временной копии, а оригинал завершается.
        return relaunch_uninstaller(keep_data);
    }
    let _install_guard = InstallGuard::acquire()?;
    log("=== launcher started (elevated) ===");
    if uninstall {
        // Payload для удаления не нужен, а проверка отката только помешала бы
        // удалить приложение старым exe.
        return uninstall_app(
            keep_data,
            uninstall_source.as_deref(),
            uninstall_source_sha256.as_deref(),
        );
    }
    if PAYLOAD.len() < 4 || &PAYLOAD[..2] != b"PK" {
        return Err("внутренний архив не встроен: пересоберите через package.ps1".into());
    }
    if !apply_update {
        check_downgrade()?;
    }

    let root_lexical = install_root()?;
    let install_dir_lexical = root_lexical.join("app");
    fs::create_dir_all(root_lexical.join("logs")).map_err(|e| e.to_string())?;
    // Путь фиксируется один раз в каноническом виде и проверяется на
    // junction/symlink. Все последующие шаги работают только с ним.
    let (root, install_dir) = secure_install_paths(&root_lexical, &install_dir_lexical)?;

    // Hardening выполняется ДО записи launcher_source.json. ProgramData по
    // умолчанию разрешает обычному пользователю создавать подкаталоги, поэтому
    // без этого вызова sidecar с путём к exe оставался бы недоверенным и
    // elevated-процесс мог бы заменить произвольный файл по подменённому пути.
    let data_base = root
        .parent()
        .ok_or_else(|| "у каталога данных нет родителя".to_string())?;
    harden_data_tree(data_base)?;
    prune_stale_replacement_temps(&root);

    // Запоминаем, откуда пользователь запустил exe. При обновлении именно этот
    // файл будет заменён новой версией; staged-копия в updates остаётся.
    if !apply_update && let Err(error) = record_launcher_source(&root) {
        log(&format!("launcher source not recorded: {error}"));
        eprintln!(
            "ВНИМАНИЕ: не удалось запомнить путь к этому exe: {error}. \
             После обновления его придётся заменить вручную."
        );
    }

    // Проверяем обновление до остановки службы: битый файл не должен
    // прерывать работающий обход.
    let mut update_state_snapshot = None;
    if apply_update {
        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let verified = verify_staged_update(&exe)?;
        update_state_snapshot = snapshot_update_state(&root)?;
        // Разрешение съедаем до остановки службы и установки: граница сразу
        // возвращается к настоящей, поэтому daemon выбранной старой версии
        // при старте не сможет навсегда понизить её своей схемой состояния.
        // При неудачной установке snapshot вернёт ещё не истёкшее окно.
        consume_update_authorization(&root, &verified)?;
    }

    // Guard создаётся до остановки: `stop_service()` может уже вызвать Stop
    // и только затем вернуть ошибку ожидания.
    let mut service_restart = ServiceRestartGuard { armed: true };
    let mut prepare_install = || -> Result<Option<PathBuf>, String> {
        if service_state()?.is_none() {
            // Службы ещё нет (первая установка) — поднимать нечего.
            service_restart.armed = false;
        }
        stop_service()?;
        kill_gui(&install_dir)?;
        if apply_update {
            backup_app(&root, &install_dir)
        } else {
            // Каталог приложения должен быть удалён или безопасно отведён до
            // распаковки: иначе старые файлы/junction могут пережить установку.
            remove_app_dir(&root, &install_dir)?;
            Ok(None)
        }
    };
    let backup = match prepare_install() {
        Ok(backup) => backup,
        Err(error) => {
            // Авторизация уже съедена: без восстановления snapshot окно
            // выбранной версии потерялось бы при ошибке ещё до установки.
            let mut message = error;
            if apply_update
                && let Err(problem) = restore_update_state(&root, update_state_snapshot.as_ref())
            {
                log(&format!("update state restore failed: {problem}"));
                message = format!("{message}; не удалось вернуть состояние обновления: {problem}");
            }
            return Err(message);
        }
    };

    match install_payload(&install_dir, &mut service_restart) {
        Ok(()) => {}
        Err(error) if apply_update => {
            log(&format!("update failed: {error}"));
            let rollback = rollback_app(&install_dir, backup.as_deref());
            let restore_problem = restore_update_state(&root, update_state_snapshot.as_ref()).err();
            if let Some(problem) = &restore_problem {
                log(&format!("update state restore failed: {problem}"));
            }
            match &rollback {
                Ok(()) => {
                    let _ = launch_gui(&install_dir);
                }
                Err(problem) => log(&format!("rollback failed: {problem}")),
            }
            let status = match rollback {
                Ok(()) => "прошлая версия возвращена".to_string(),
                Err(problem) => format!("откат не удался: {problem}"),
            };
            let status = if let Some(problem) = restore_problem {
                format!("{status}; не удалось вернуть состояние обновления: {problem}")
            } else {
                status
            };
            // Guard поднимет службу на выходе; здесь её не дублируем.
            return Err(format!(
                "установка обновления не удалась: {error}; {status}"
            ));
        }
        Err(error) => return Err(error),
    }

    prune_stale_app_dirs(&root);
    if apply_update {
        log("UPDATE: installed and service restarted");
        prune_app_backups(&root);
        // Старый exe, через который пользователь изначально обновился,
        // заменяется на новый по тому же пути. Ошибка здесь не откатывает
        // уже установленную службу — обход продолжает работать.
        if let Err(error) = replace_launcher_source(&root) {
            log(&format!("launcher source replacement failed: {error}"));
            eprintln!(
                "ВНИМАНИЕ: обновление установлено, но заменить исходный exe не удалось: {error}. \
                 Старый файл может отказать в запуске из-за защиты от отката; \
                 скачайте свежий OTD-Bypass.exe из GitHub Releases."
            );
        }
    }

    log("READY: service started, GUI launched");
    println!("OTD-Bypass готово. Служба запущена, окно приложения открыто.");
    Ok(())
}

/// Распаковка payload, подписанный manifest, служба и GUI.
fn install_payload(
    install_dir: &Path,
    service_restart: &mut ServiceRestartGuard,
) -> Result<(), String> {
    extract_payload(install_dir)?;
    let root = install_dir
        .parent()
        .ok_or_else(|| "у каталога установки нет родителя".to_string())?;
    // Stale-каталоги от прошлых rename-aside могут остаться с проблемными ACL;
    // чистим их до harden, иначе harden_private_tree может упасть на них.
    prune_stale_app_dirs(root);
    // Перед каждым чувствительным шагом перепроверяем исходный (неканонический)
    // путь: атакующий с правом создавать каталоги в ProgramData может подменить
    // junction между распаковкой и регистрацией службы/hardening.
    assert_lexical_install_safe()?;
    let base = root
        .parent()
        .ok_or_else(|| "у каталога данных нет родителя".to_string())?;
    harden_data_tree(base)?;
    if let Err(error) = install_manifest(install_dir) {
        // Manifest не должен мешать поднять службу: daemon умеет работать
        // на встроенных правилах, если локальный файл не установился.
        log(&format!("manifest: {error}"));
    }
    assert_lexical_install_safe()?;
    ensure_service(install_dir)?;
    start_service()?;
    // Служба уже поднята — guard больше не нужен. Ошибка запуска GUI не должна
    // вызывать повторный старт службы из Drop.
    service_restart.armed = false;
    launch_gui(install_dir)?;
    Ok(())
}

/// Закрывает дерево данных от записи обычным пользователям.
///
/// Служба SYSTEM запускает `daemon.exe` и `winws.exe` из этих каталогов, а
/// `C:\ProgramData` по умолчанию разрешает пользователю создавать подкаталоги.
/// Без явного DACL подмена файла даёт исполнение кода от SYSTEM. Установка
/// прерывается, если права применить не удалось: работать «как получилось»
/// здесь опаснее, чем не установиться.
fn harden_data_tree(base: &Path) -> Result<(), String> {
    let report = shared::security::harden_private_tree(base, true)?;
    log(&format!("data tree acl: {}", report.summary()));
    let blocking: Vec<_> = report
        .failures
        .iter()
        .filter(|(path, _)| !is_stale_app_path(path))
        .filter(|(path, _)| !is_stale_app_path(path))
        .collect();
    let ignored = report.failures.len() - blocking.len();
    if ignored > 0 {
        log(&format!(
            "data tree acl: ignored {ignored} stale-path failures"
        ));
    }
    if let Some((path, error)) = blocking.first() {
        return Err(format!("не удалось закрыть {}: {error}", path.display()));
    }
    Ok(())
}

/// Проверяет разрешение на установку явно выбранной версии.
///
/// Разрешение действует только для точной версии и точного SHA-256 и только
/// до срока: промежуточный подписанный релиз внутри окна не проходит.
fn selected_install_authorized(
    release_version: &str,
    release_sha256: &str,
    authorized_version: Option<&str>,
    authorized_sha256: Option<&str>,
    authorized_until: Option<u64>,
    now: u64,
) -> bool {
    matches!(
        shared::update::compare_versions(release_version, authorized_version.unwrap_or("")),
        Some(std::cmp::Ordering::Equal)
    ) && authorized_sha256.is_some_and(|sha| sha.eq_ignore_ascii_case(release_sha256))
        && authorized_until.is_some_and(|until| until > now)
}

/// Полное разрешение на установку явно выбранной версии из состояния.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectedAuthorization {
    version: String,
    sha256: String,
    until: u64,
    restore_highest_version: String,
}

/// Проверенный staged-релиз и разрешение, на которое он опирался.
struct VerifiedStagedUpdate {
    exe: PathBuf,
    version: String,
    size: u64,
    sha256: String,
    authorization: Option<SelectedAuthorization>,
}

/// Разбирает разрешение из `update_state.json` fail-closed.
///
/// Если хоть одно поле разрешения есть, обязаны быть все: частичное
/// состояние не должно превращаться в пониженную границу без срока и хэша.
fn parse_selected_authorization(
    state: &serde_json::Value,
    highest: &str,
) -> Result<Option<SelectedAuthorization>, String> {
    if !state.is_object() || shared::update::parse_version(highest).is_none() {
        return Err(
            "update_state.json повреждён: ожидался объект с валидной highest_version".into(),
        );
    }
    let fields = [
        "authorized_version",
        "authorized_sha256",
        "authorized_until",
        "restore_highest_version",
    ];
    if fields.iter().all(|field| state.get(*field).is_none()) {
        return Ok(None);
    }
    let incomplete =
        || "update_state.json повреждён: неполное разрешение на выбранную версию".to_string();
    let version = state
        .get("authorized_version")
        .and_then(|value| value.as_str())
        .ok_or_else(incomplete)?;
    let sha256 = state
        .get("authorized_sha256")
        .and_then(|value| value.as_str())
        .ok_or_else(incomplete)?;
    let until = state
        .get("authorized_until")
        .and_then(|value| value.as_u64())
        .filter(|until| *until > 0)
        .ok_or_else(incomplete)?;
    let restore = state
        .get("restore_highest_version")
        .and_then(|value| value.as_str())
        .ok_or_else(incomplete)?;
    if shared::update::parse_version(version).is_none()
        || shared::update::parse_version(restore).is_none()
        || sha256.len() != 64
        || !sha256.bytes().all(|b| b.is_ascii_hexdigit())
        || shared::update::predecessor_version(version).as_deref() != Some(highest)
        || shared::update::version_is_newer(version, restore)
    {
        return Err(incomplete());
    }
    Ok(Some(SelectedAuthorization {
        version: version.to_string(),
        sha256: sha256.to_string(),
        until,
        restore_highest_version: restore.to_string(),
    }))
}

/// Проверяет скачанный exe и sidecar-файлы перед установкой.
///
/// Подпись `release.json` проверяется вкомпилированным ключом, затем размер и
/// SHA-256 самого exe. Версия релиза обязана совпадать с версией этого exe.
fn verify_staged_update(exe: &Path) -> Result<VerifiedStagedUpdate, String> {
    if exe.file_name().and_then(|name| name.to_str()) != Some("OTD-Bypass.exe") {
        return Err("неожиданное имя файла обновления".into());
    }
    let dir = exe
        .parent()
        .ok_or_else(|| "у обновления нет каталога".to_string())?;
    let raw =
        fs::read(dir.join("release.json")).map_err(|e| format!("чтение release.json: {e}"))?;
    let sig = fs::read(dir.join("release.json.sig"))
        .map_err(|e| format!("чтение release.json.sig: {e}"))?;
    let release = shared::update::verify_release(&raw, &sig)?;
    if !release.is_compatible(shared::PROTOCOL_VERSION) {
        return Err(format!(
            "релиз {} требует протокол {}, а этот установщик поддерживает {}",
            release.version,
            release.min_protocol,
            shared::PROTOCOL_VERSION
        ));
    }
    if !matches!(
        shared::update::compare_versions(&release.version, env!("CARGO_PKG_VERSION")),
        Some(std::cmp::Ordering::Equal)
    ) {
        return Err(format!(
            "версия релиза {} не совпадает с версией файла {}",
            release.version,
            env!("CARGO_PKG_VERSION")
        ));
    }

    // Файл обязан лежать ровно в `updates\<version>` и совпадать с запущенным
    // exe: иначе UAC применит payload из чужого места, даже если подпись верна.
    let root = install_root()?;
    let expected = fs::canonicalize(
        root.join("updates")
            .join(&release.version)
            .join("OTD-Bypass.exe"),
    )
    .map_err(|e| format!("обновление не найдено в updates: {e}"))?;
    let actual = fs::canonicalize(exe).map_err(|e| format!("путь обновления: {e}"))?;
    if actual != expected {
        return Err(format!(
            "обновление лежит вне updates\\{}: {}",
            release.version,
            actual.display()
        ));
    }
    let running = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    if fs::canonicalize(&running).map_err(|e| format!("current_exe: {e}"))? != actual {
        return Err("установщик запущен не из каталога обновления".into());
    }

    // Защита от отката строгая: состояние обязано существовать и читаться.
    let state_path = root.join("update_state.json");
    let state_raw = fs::read(&state_path).map_err(|e| {
        format!(
            "нет {}: запустите OTD-Bypass.exe вручную ({e})",
            state_path.display()
        )
    })?;
    let state: serde_json::Value =
        serde_json::from_slice(&state_raw).map_err(|e| format!("update_state.json: {e}"))?;
    let highest = state
        .get("highest_version")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "в update_state.json нет highest_version".to_string())?;
    let (size, hash) =
        shared::update::file_sha256(exe).map_err(|e| format!("чтение обновления: {e}"))?;
    if size != release.size {
        return Err(format!(
            "размер обновления {size} не совпадает с подписанным {}",
            release.size
        ));
    }
    if !hash.eq_ignore_ascii_case(&release.sha256) {
        return Err("SHA-256 обновления не совпадает с подписанным".into());
    }

    // Если выдано разрешение на выбранную версию, проходит только она сама:
    // пониженная граница без точного совпадения версии и хэша не работает.
    // Настоящая граница на время окна хранится отдельно: релиз новее неё —
    // обычное обновление, и открытое окно отката его не блокирует.
    let authorization = parse_selected_authorization(&state, highest)?;
    let real_highest = authorization
        .as_ref()
        .map(|authorized| authorized.restore_highest_version.as_str())
        .unwrap_or(highest);
    if let Some(authorized) = &authorization {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0);
        if !shared::update::version_is_newer(&release.version, real_highest)
            && !selected_install_authorized(
                &release.version,
                &hash,
                Some(&authorized.version),
                Some(&authorized.sha256),
                Some(authorized.until),
                now,
            )
        {
            return Err(format!(
                "релиз {} не совпадает с явно выбранной версией или срок её установки истёк",
                release.version
            ));
        }
    } else if !shared::update::version_is_newer(&release.version, highest) {
        return Err(format!(
            "релиз {} не новее уже установленной {highest}",
            release.version
        ));
    }
    log(&format!(
        "update verified: version={} size={size}",
        release.version
    ));
    Ok(VerifiedStagedUpdate {
        exe: exe.to_path_buf(),
        version: release.version.clone(),
        size,
        sha256: hash,
        authorization,
    })
}

/// Читает `highest_version` из состояния fail-closed.
///
/// Корень обязан быть объектом, а версия — валидной: `[]`, строка или
/// число не должны выглядеть как отсутствие состояния.
fn update_state_highest(state: &serde_json::Value) -> Result<Option<&str>, String> {
    if !state.is_object() {
        return Err("update_state.json повреждён: ожидался объект".into());
    }
    let Some(value) = state.get("highest_version") else {
        let fields = [
            "authorized_version",
            "authorized_sha256",
            "authorized_until",
            "restore_highest_version",
        ];
        if fields.iter().any(|field| state.get(*field).is_some()) {
            return Err(
                "update_state.json повреждён: неполное разрешение на выбранную версию".into(),
            );
        }
        return Ok(None);
    };
    let highest = value
        .as_str()
        .ok_or_else(|| "update_state.json повреждён: highest_version не строка".to_string())?;
    if shared::update::parse_version(highest).is_none() {
        return Err("update_state.json повреждён: highest_version не является версией".into());
    }
    Ok(Some(highest))
}

/// Отказывает, если запускаемая сборка старее уже установленной.
///
/// Переустановка той же версии разрешена, откат на старую — нет: именно откат
/// возвращает уязвимую сборку. Ручной откат — удалить `update_state.json`.
fn check_downgrade() -> Result<(), String> {
    let state_path = install_root()?.join("update_state.json");
    let raw = match fs::read(&state_path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!("чтение {}: {error}", state_path.display()));
        }
    };
    let state: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|e| format!("битый {}: {e}", state_path.display()))?;
    let Some(highest) = update_state_highest(&state)? else {
        return Ok(());
    };
    let authorization = parse_selected_authorization(&state, highest)?;
    // На время окна выбранной версии highest_version понижена, поэтому
    // сравниваемся с настоящей границей: промежуточная сборка внутри окна
    // не должна проходить просто потому, что она новее предшественника.
    let real_highest = authorization
        .as_ref()
        .map(|authorized| authorized.restore_highest_version.as_str())
        .unwrap_or(highest);
    if matches!(
        shared::update::compare_versions(env!("CARGO_PKG_VERSION"), real_highest),
        Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
    ) {
        return Ok(());
    }
    // Ручной запуск старой сборки разрешён только внутри окна явно выбранной
    // версии и только для файла с разрешённым отпечатком.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let (_, hash) = shared::update::file_sha256(&exe).map_err(|e| format!("чтение exe: {e}"))?;
    if authorization.as_ref().is_some_and(|authorized| {
        selected_install_authorized(
            env!("CARGO_PKG_VERSION"),
            &hash,
            Some(&authorized.version),
            Some(&authorized.sha256),
            Some(authorized.until),
            now,
        )
    }) {
        return Ok(());
    }
    Err(format!(
        "эта сборка {} старее установленной {real_highest}: откат запрещён",
        env!("CARGO_PKG_VERSION")
    ))
}

/// Убирает текущий `app` в `updates\app-backup-<time>` перед распаковкой.
fn backup_app(root: &Path, install_dir: &Path) -> Result<Option<PathBuf>, String> {
    if !install_dir.exists() {
        return Ok(None);
    }
    let dir = root.join("updates");
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let backup = dir.join(format!("app-backup-{nanos}"));
    fs::rename(install_dir, &backup)
        .map_err(|e| format!("бэкап {}: {e}", install_dir.display()))?;
    log(&format!("app backup: {}", backup.display()));
    Ok(Some(backup))
}

/// Возвращает прошлый `app` после неудачной установки.
///
/// Перед заменой каталога останавливаем службу и GUI: иначе Windows держит
/// бинарники открытыми, `remove_dir_all`/`rename` молча проваливаются, а
/// пользователь получает ложное «откат выполнен». Любая ошибка — фатальная.
fn rollback_app(install_dir: &Path, backup: Option<&Path>) -> Result<(), String> {
    if let Err(error) = stop_service() {
        log(&format!("rollback: service stop failed: {error}"));
    }
    if let Err(error) = kill_gui(install_dir) {
        log(&format!("rollback: GUI kill failed: {error}"));
    }
    if fs::symlink_metadata(install_dir).is_ok() {
        fs::remove_dir_all(install_dir).map_err(|e| format!("удалить новый app: {e}"))?;
    }
    if let Some(backup) = backup {
        fs::rename(backup, install_dir).map_err(|e| format!("восстановить app: {e}"))?;
    }
    Ok(())
}

/// Читает `update_state.json` перед установкой обновления.
///
/// Отсутствующий файл — `None`, ошибка чтения — ошибка установки: иначе
/// rollback удалил бы состояние, которое просто не удалось прочитать.
fn snapshot_update_state(root: &Path) -> Result<Option<Vec<u8>>, String> {
    let path = root.join("update_state.json");
    match fs::read(&path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("чтение {}: {error}", path.display())),
    }
}

/// Съедает разрешение выбранной версии перед установкой.
///
/// Граница сразу возвращается к настоящей и поля разрешения очищаются,
/// поэтому старая выбранная версия после установки не понизит границу
/// навсегда. Состояние обязано совпадать с тем, что проверил
/// `verify_staged_update`: изменившееся окно установку не пропускает.
fn consume_update_authorization(
    root: &Path,
    verified: &VerifiedStagedUpdate,
) -> Result<(), String> {
    let (size, hash) = shared::update::file_sha256(&verified.exe)
        .map_err(|e| format!("чтение обновления: {e}"))?;
    if size != verified.size || !hash.eq_ignore_ascii_case(&verified.sha256) {
        return Err("обновление изменилось после проверки".into());
    }
    let path = root.join("update_state.json");
    let raw = fs::read(&path).map_err(|e| format!("чтение {}: {e}", path.display()))?;
    let mut state: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|e| format!("update_state.json: {e}"))?;
    let highest = state
        .get("highest_version")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "в update_state.json нет highest_version".to_string())?
        .to_string();
    let current = parse_selected_authorization(&state, &highest)?;
    match (&verified.authorization, &current) {
        (None, None) if shared::update::version_is_newer(&verified.version, &highest) => Ok(()),
        (None, None) => Err(
            "состояние обновления изменилось после проверки: скачайте обновление ещё раз".into(),
        ),
        (Some(expected), Some(actual)) if expected == actual => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0);
            if !shared::update::version_is_newer(
                &verified.version,
                &expected.restore_highest_version,
            ) && expected.until <= now
            {
                return Err("срок установки выбранной версии истёк".into());
            }
            let object = state
                .as_object_mut()
                .ok_or_else(|| "update_state.json повреждён: ожидался объект".to_string())?;
            object.insert(
                "highest_version".into(),
                serde_json::Value::String(expected.restore_highest_version.clone()),
            );
            for field in [
                "authorized_version",
                "authorized_sha256",
                "authorized_until",
                "restore_highest_version",
            ] {
                object.remove(field);
            }
            let raw = serde_json::to_vec(&state).map_err(|e| format!("update_state.json: {e}"))?;
            write_atomic(&path, &raw)
        }
        _ => Err(
            "состояние обновления изменилось после проверки: скачайте обновление ещё раз".into(),
        ),
    }
}

/// Возвращает `update_state.json` к снимку после неудачной установки.
fn restore_update_state(root: &Path, snapshot: Option<&Vec<u8>>) -> Result<(), String> {
    let path = root.join("update_state.json");
    match snapshot {
        Some(bytes) => write_atomic(&path, bytes),
        None => match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!("удаление {}: {error}", path.display())),
        },
    }
}

/// Оставляет только самый свежий бэкап предыдущей версии.
fn prune_app_backups(root: &Path) {
    let dir = root.join("updates");
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    let mut backups: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("app-backup-"))
        })
        .map(|entry| entry.path())
        .collect();
    backups.sort();
    let excess = backups.len().saturating_sub(1);
    for path in backups.into_iter().take(excess) {
        if let Err(error) = fs::remove_dir_all(&path) {
            log(&format!("cleanup backup {}: {error}", path.display()));
        }
    }
}

fn is_stale_app_path(path: &Path) -> bool {
    path.components().any(|component| {
        component
            .as_os_str()
            .to_str()
            .is_some_and(|name| name.starts_with("app.stale-"))
    })
}

/// Удаляет отложенные stale-каталоги приложения, оставшиеся после rename-aside.
/// Чистит и legacy-расположение в корне, и текущее — в updates.
fn prune_stale_app_dirs(root: &Path) {
    for dir in [root.to_path_buf(), root.join("updates")] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(|entry| entry.ok()) {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if !name.starts_with("app.stale-") {
                continue;
            }
            let path = entry.path();
            match fs::remove_dir_all(&path) {
                Ok(()) => log(&format!("cleaned stale {}", path.display())),
                Err(error) => log(&format!("cleanup stale {}: {error}", path.display())),
            }
        }
    }
}

/// Удаляет каталог приложения перед обычной установкой.
///
/// Целевой инвариант: `install_dir` либо удалён, либо безопасно отведён в
/// сторону до распаковки payload. Продолжать установку в существующий каталог
/// небезопасно: там могут остаться старые файлы или junction/symlink, через
/// которые запись пойдёт вне каталога установки.
///
/// При блокировке ACL пытается сбросить права и повторить удаление. Если
/// удалить нельзя, каталог переименовывается в `updates/app.stale-*`. Любой
/// оставшийся `install_dir` после всех попыток — фатальная ошибка.
fn remove_app_dir(root: &Path, install_dir: &Path) -> Result<(), String> {
    // symlink_metadata различает отсутствие и висячую symlink: `exists()`
    // вернул бы false для последней и пропустил бы проверку.
    match fs::symlink_metadata(install_dir) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("проверка {}: {error}", install_dir.display())),
    }

    if try_remove_dir(install_dir) {
        return Ok(());
    }

    log(&format!(
        "remove_dir_all failed for {}; trying to reset ACLs",
        install_dir.display()
    ));
    let acl_problem = match reset_dir_acls(install_dir) {
        Ok(()) => None,
        Err(error) => {
            log(&format!("ACL reset unavailable: {error}"));
            Some(error)
        }
    };
    std::thread::sleep(Duration::from_millis(300));
    if try_remove_dir(install_dir) {
        return Ok(());
    }

    log(&format!(
        "remove_dir_all retry failed for {}; trying rename-aside",
        install_dir.display()
    ));
    let updates = root.join("updates");
    fs::create_dir_all(&updates).map_err(|e| format!("create {}: {e}", updates.display()))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stale = updates.join(format!("app.stale-{nanos}"));
    if let Err(error) = fs::rename(install_dir, &stale) {
        // Гонка: каталог мог исчезнуть между проверкой и rename — тогда
        // инвариант уже выполнен и это не ошибка.
        if matches!(
            fs::symlink_metadata(install_dir),
            Err(ref problem) if problem.kind() == io::ErrorKind::NotFound
        ) {
            log(&format!("app disappeared before rename: {error}"));
            return Ok(());
        }
        let acl_note = acl_problem
            .map(|problem| format!("; сброс ACL не сработал: {problem}"))
            .unwrap_or_default();
        return Err(format!(
            "не удалось удалить или отвести каталог {}: {error}.{acl_note} \
             Очистите каталог вручную и запустите установщик снова.",
            install_dir.display()
        ));
    }
    log(&format!("moved stale app to {}", stale.display()));
    if let Err(error) = fs::remove_dir_all(&stale) {
        log(&format!("cleanup stale {}: {error}", stale.display()));
    }
    Ok(())
}

fn try_remove_dir(dir: &Path) -> bool {
    match fs::remove_dir_all(dir) {
        Ok(()) => true,
        Err(error) => {
            log(&format!("remove_dir_all {}: {error}", dir.display()));
            false
        }
    }
}

/// Внешние утилиты (icacls/attrib) не всегда принимают префикс `\\?\`.
fn tool_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_string()
}

/// Сбрасывает ACL/атрибуты заблокированного каталога.
///
/// Утилиты берутся из System32 по абсолютному пути: `PATH` наследуется от
/// не-elevated родителя при self-elevation, и подмена `icacls.exe` дала бы
/// выполнение кода с правами администратора.
fn reset_dir_acls(dir: &Path) -> Result<(), String> {
    let system32 = windows_dir()?.join("System32");
    let path_str = tool_path(dir);
    let mut problems = Vec::new();

    match Command::new(system32.join("icacls.exe"))
        .args([path_str.as_str(), "/reset", "/T", "/C", "/Q", "/L"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) if out.status.success() => {
            log(&format!("icacls /reset ok: {}", dir.display()));
        }
        Ok(out) => {
            let message = format!(
                "icacls /reset failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            log(&message);
            problems.push(message);
        }
        Err(error) => {
            let message = format!("icacls /reset spawn failed: {error}");
            log(&message);
            problems.push(message);
        }
    }

    let wildcard = format!("{path_str}\\*");
    match Command::new(system32.join("attrib.exe"))
        .args(["-R", "-S", "-H", "/S", "/D", "/L", wildcard.as_str()])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let message = format!(
                "attrib failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            log(&message);
            problems.push(message);
        }
        Err(error) => {
            let message = format!("attrib spawn failed: {error}");
            log(&message);
            problems.push(message);
        }
    }

    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// Дескриптор файла/каталога, который обязательно закрывается при выходе.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: дескриптор открыт через CreateFileW и ещё не закрыт.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

///Mutex живёт до выхода из run(), в том числе при ошибке до ожидания Enter.
struct InstallGuard(HANDLE);

impl InstallGuard {
    fn acquire() -> Result<Self, String> {
        let name = wide(r"Global\OTD-Bypass-Launcher");
        // SAFETY: name — NUL-терминированный UTF-16, initial owner true.
        let mutex = unsafe { CreateMutexW(None, true, PCWSTR(name.as_ptr())) }
            .map_err(|e| format!("CreateMutexW: {e}"))?;
        // SAFETY: GetLastError читается сразу после вызова CreateMutexW.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            // SAFETY: дескриптор только что создан CreateMutexW и ещё не закрыт.
            let _ = unsafe { CloseHandle(mutex) };
            return Err("уже запущен другой установщик OTD-Bypass".into());
        }
        Ok(Self(mutex))
    }
}

impl Drop for InstallGuard {
    fn drop(&mut self) {
        // SAFETY: дескриптор создан в acquire() и ещё не закрыт.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Страховка: если установка прервалась после остановки службы, поднять её
/// обратно. Успешная установка снимает guard — службу уже запустил `install_payload`.
struct ServiceRestartGuard {
    armed: bool,
}

impl Drop for ServiceRestartGuard {
    fn drop(&mut self) {
        if self.armed
            && let Err(error) = start_service()
        {
            log(&format!("service restart after failed install: {error}"));
        }
    }
}

/// Повторный запуск себя же с verb `runas`; текущий процесс завершается.
fn elevate(parameters: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let operation = wide("runas");
    let file = wide(exe.as_os_str());
    let parameters = wide(parameters);
    let empty = wide("");

    // SAFETY: все строки NUL-терминированы и живут до конца вызова; hwnd=None.
    let instance = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(operation.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(parameters.as_ptr()),
            PCWSTR(empty.as_ptr()),
            SW_SHOWNORMAL,
        )
    };

    let code = instance.0 as isize;
    if code == 1223 {
        Err("запрос прав администратора отклонён (UAC)".into())
    } else if code > 32 {
        Ok(())
    } else {
        Err(format!("ShellExecuteW вернул код {code}"))
    }
}

/// Точная проверка elevated-токена (IsUserAnAdmin устарел и может врать при UAC).
fn is_elevated() -> bool {
    // SAFETY: все вызовы ниже работают с дескриптором текущего процесса;
    // токен закрывается после GetTokenInformation, буферы живут до вызовов.
    unsafe {
        let mut token = HANDLE::default();
        // SAFETY: получаем токен текущего процесса, дескриптор проверен на ошибку.
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }

        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0u32;
        // SAFETY: буфер TOKEN_ELEVATION живёт до конца вызова, размер передан верно.
        let result = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        // SAFETY: OpenProcessToken вернул валидный дескриптор, закрываем один раз.
        let _ = CloseHandle(token);
        result.is_ok()
            && returned as usize == size_of::<TOKEN_ELEVATION>()
            && elevation.TokenIsElevated != 0
    }
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value
        .as_ref()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Один и тот же корень данных для лаунчера, службы и GUI.
fn install_root() -> Result<PathBuf, String> {
    Ok(program_data_dir()?
        .join("OTD Production")
        .join("Zapret Frame"))
}

/// Проверяет исходный путь установки: ни сам ProgramData/ корень, ни каталог
/// `app` не должны быть junction/symlink. Вызывается перед каждым шагом,
/// где elevated-процесс пишет файлы, меняет ACL или регистрирует службу.
fn assert_lexical_install_safe() -> Result<(), String> {
    let root = install_root()?;
    let base = program_data_dir()?;
    if is_reparse_point(&base)
        || path_has_reparse_ancestor(&base, &root)
        || is_reparse_point(&root.join("app"))
    {
        return Err(format!(
            "путь установки {} изменён через reparse point/junction",
            root.display()
        ));
    }
    Ok(())
}

/// Фиксирует канонические пути один раз на всю установку.
fn secure_install_paths(root: &Path, install_dir: &Path) -> Result<(PathBuf, PathBuf), String> {
    assert_lexical_install_safe()?;
    fs::create_dir_all(root).map_err(|e| format!("create root: {e}"))?;
    fs::create_dir_all(install_dir).map_err(|e| format!("create app: {e}"))?;
    assert_lexical_install_safe()?;
    let canonical_root = fs::canonicalize(root).map_err(|e| format!("canonicalize root: {e}"))?;
    let canonical_app =
        fs::canonicalize(install_dir).map_err(|e| format!("canonicalize app: {e}"))?;
    if !canonical_app.starts_with(&canonical_root) {
        return Err("каталог app оказался вне корня данных".into());
    }
    Ok((canonical_root, canonical_app))
}

/// Ставит встроенный manifest в ProgramData, если локальный устарел или бит.
///
/// Подпись обязательна: `assets\manifest.sig` проверяется вкомпилированным
/// ключом манифеста, иначе установка прерывается. Файлы пишутся в порядке
/// `sig` → `manifest` → `commit`, чтобы daemon видел только согласованную пару.
/// Локальный manifest остаётся только если его `rules_version` не старше
/// встроенного и его собственная подпись проходит проверку тем же ключом:
/// равная версия со старой подписью не считается актуальной.
fn install_manifest(install_dir: &Path) -> Result<(), String> {
    let src = install_dir.join("assets").join("manifest.json");
    if !src.is_file() {
        return Ok(());
    }

    let builtin = fs::read(&src).map_err(|e| format!("чтение manifest: {e}"))?;
    let sig_src = install_dir.join("assets").join("manifest.sig");
    let sig = fs::read(&sig_src)
        .map_err(|e| format!("чтение manifest.sig: {e}. Пересоберите через package.ps1"))?;
    shared::update::verify_manifest(&builtin, &sig)
        .map_err(|e| format!("подпись manifest.sig: {e}"))?;
    let Some(builtin_rules) = manifest_rules(&builtin) else {
        return Err("во встроенном manifest.json нет rules_version".into());
    };

    let root = install_root()?;
    let dst = root.join("manifest.json");
    if keep_local_manifest(&root, &dst, &builtin)? {
        log("manifest: local is up to date");
        return Ok(());
    }

    // Порядок sig -> manifest -> commit: daemon замечает разорванную пару и
    // не применяет неподписанный файл.
    write_atomic(&root.join("manifest.sig"), &sig)?;
    write_atomic(&dst, &builtin)?;
    write_atomic(
        &root.join("manifest.commit"),
        &shared::update::pair_digest(&builtin, &sig),
    )?;
    log(&format!("manifest installed: rules {builtin_rules}"));
    Ok(())
}

/// Атомарная запись через уникальный tmp в том же каталоге.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("у {} нет каталога", path.display()))?;
    fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let tmp = parent.join(format!(".{name}.tmp-{}-{nanos}", std::process::id()));
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()));
    if let Err(e) = written {
        fs::remove_file(&tmp).ok();
        return Err(format!("запись {}: {e}", path.display()));
    }
    // fs::rename на Windows не гарантирует замену уже существующего файла:
    // manifest.sig/manifest.json/manifest.commit при обновлении всегда есть.
    // MOVEFILE_REPLACE_EXISTING делает замену одной операцией ядра.
    let from = wide(&tmp);
    let to = wide(path);
    // SAFETY: обе строки NUL-терминированы и живут до конца вызова; исходный
    // файл записан и закрыт, tmp находится в том же каталоге, что и цель.
    if let Err(e) = unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR(to.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } {
        fs::remove_file(&tmp).ok();
        return Err(format!("замена {}: {e}", path.display()));
    }
    Ok(())
}

/// Файл с путём к exe, через который пользователь изначально запустил программу.
fn launcher_source_file(root: &Path) -> PathBuf {
    root.join(LAUNCHER_SOURCE_FILE)
}

/// Проверяет сам путь и всех родителей на junction/symlink.
fn path_has_reparse_ancestor_any(path: &Path) -> bool {
    path.ancestors().any(is_reparse_point)
}

/// Исходный exe: путь плюс отпечаток, чтобы заметить подмену файла между запуском
/// и обновлением.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LauncherSource {
    path: PathBuf,
    size: u64,
    sha256: String,
}

/// Запоминаем исходный exe, чтобы после обновления заменить его на новый.
fn record_launcher_source(root: &Path) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let canonical = fs::canonicalize(&exe).map_err(|e| format!("canonicalize launcher: {e}"))?;
    if canonical.starts_with(root) || path_has_reparse_ancestor_any(&canonical) {
        // Запуск из нашего каталога или через junction — не пользовательский exe.
        log(&format!("launcher source skipped: {}", canonical.display()));
        return Ok(());
    }
    if !is_expected_launcher_name(&canonical) {
        log(&format!(
            "launcher source skipped (unexpected name): {}",
            canonical.display()
        ));
        return Ok(());
    }
    let Some(path) = canonical.to_str() else {
        return Err(format!(
            "путь {} не представляется в UTF-8",
            canonical.display()
        ));
    };
    let (size, sha256) =
        shared::update::file_sha256(&canonical).map_err(|e| format!("sha256 launcher: {e}"))?;
    if size > MAX_LAUNCHER_BYTES {
        return Err(format!("исходный exe слишком большой: {size} байт"));
    }
    let json = serde_json::json!({
        "path": path,
        "version": env!("CARGO_PKG_VERSION"),
        "size": size,
        "sha256": sha256,
    });
    write_atomic(&launcher_source_file(root), json.to_string().as_bytes())?;
    log(&format!("launcher source: {}", canonical.display()));
    Ok(())
}

/// Читает сохранённый путь. Отсутствие файла — норма (обновление без записи источника).
fn read_launcher_source(root: &Path) -> Result<Option<LauncherSource>, String> {
    let file = launcher_source_file(root);
    let raw = match fs::read(&file) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("чтение {}: {e}", file.display())),
    };
    let value: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|e| format!("битый {}: {e}", file.display()))?;
    let Some(text) = value.get("path").and_then(serde_json::Value::as_str) else {
        return Err(format!("в {} нет поля path", file.display()));
    };
    if text.is_empty() {
        return Err(format!("в {} пустой path", file.display()));
    }
    // Sidecar от предыдущей сборки не содержит отпечатка: просто не меняем exe.
    let Some(size) = value.get("size").and_then(serde_json::Value::as_u64) else {
        log("launcher source has no size, skip replacement");
        return Ok(None);
    };
    let Some(sha256) = value
        .get("sha256")
        .and_then(serde_json::Value::as_str)
        .filter(|hash| !hash.is_empty() && hash.len() <= 128)
    else {
        log("launcher source has no sha256, skip replacement");
        return Ok(None);
    };
    let sha256 = sha256.to_owned();
    Ok(Some(LauncherSource {
        path: PathBuf::from(text),
        size,
        sha256,
    }))
}

/// Заменяемый файл должен быть тем самым exe, через который запускали программу.
/// Ограничение имени дополнительно усложняет подмену sidecar'а произвольным путём.
fn is_expected_launcher_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("OTD-Bypass.exe"))
}

/// Возвращает безопасный пользовательский путь к exe.
///
/// Отвергаем относительные пути, реparse-точки и всё, что лежит внутри нашего
/// ProgramData: обновление не должно перезаписывать собственные managed-файлы.
fn safe_external_launcher_path(root: &Path, path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() || !is_expected_launcher_name(path) {
        return None;
    }
    let canonical = fs::canonicalize(path).ok()?;
    if !canonical.is_file() || canonical.starts_with(root) {
        return None;
    }
    // Даже при доверенном sidecar не даём elevated-процессу писать в Windows:
    // это дополнительная граница на случай каталога с жёсткими ACL.
    if windows_dir()
        .map(|windows| canonical.starts_with(windows))
        .unwrap_or(false)
    {
        return None;
    }
    if path_has_reparse_ancestor_any(path) || path_has_reparse_ancestor_any(&canonical) {
        return None;
    }
    Some(canonical)
}

/// Открывает каталог как объект, чтобы привязать последующее переименование
/// именно к нему, даже если путь будет подменён между проверкой и записью.
fn open_directory_handle(path: &Path) -> Result<OwnedHandle, String> {
    let path_wide = wide(path);
    // SAFETY: path_wide NUL-терминирован и жив до возврата из CreateFileW;
    // FILE_FLAG_BACKUP_SEMANTICS разрешает открывать каталог как файл.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path_wide.as_ptr()),
            GENERIC_ALL.0,
            // Без FILE_SHARE_DELETE: пользователь не сможет переименовать
            // каталог между проверкой дескриптора и переименованием файла.
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(|e| format!("открытие каталога {}: {e}", path.display()))?;
    Ok(OwnedHandle(handle))
}

/// Открывает сам файл, не разыменовывая symlink: так можно проверить, что
/// заменяемый объект — обычный файл, а не ссылка на защищённый файл.
fn open_existing_file_handle(
    path: &Path,
    desired_access: u32,
    share: FILE_SHARE_MODE,
) -> Result<OwnedHandle, String> {
    let path_wide = wide(path);
    // SAFETY: path_wide NUL-терминирован и жив до возврата из CreateFileW.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path_wide.as_ptr()),
            desired_access,
            share,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(|e| format!("открытие файла {}: {e}", path.display()))?;
    Ok(OwnedHandle(handle))
}

/// Проверяет уже открытый объект, а не путь: между проверкой строки и открытием
/// дескриптора путь мог быть подменён.
fn handle_is_reparse(handle: HANDLE) -> Result<bool, String> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: info инициализирован, дескриптор открыт и жив до конца вызова.
    unsafe { GetFileInformationByHandle(handle, &mut info) }
        .map_err(|e| format!("GetFileInformationByHandle: {e}"))?;
    Ok(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0)
}

/// Пишет новый exe во временный файл рядом с целевым exe и НЕ закрывает его:
/// дескриптор сразу идёт в rename, поэтому подменить содержимое между записью
/// и переименованием нельзя. Один том с целью обязателен: `NtSetInformationFile`
/// не умеет переименовывать между томами.
fn write_replacement_temp(dir: &Path, bytes: &[u8]) -> Result<(PathBuf, OwnedHandle), String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let path = dir.join(format!(
        ".launcher-replace-{}-{nanos}.tmp",
        std::process::id()
    ));
    let path_wide = wide(&path);
    // SAFETY: path_wide NUL-терминирован и жив до возврата из CreateFileW;
    // CREATE_NEW не даёт перехватить заранее созданный файл с этим именем.
    // FILE_SHARE_READ без WRITE/DELETE запирает файл от записи другими процессами
    // с момента создания — ещё до того, как туда попадут байты.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path_wide.as_ptr()),
            GENERIC_ALL.0,
            FILE_SHARE_READ,
            None,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|e| format!("создание {}: {e}", path.display()))?;
    let handle = OwnedHandle(handle);
    let mut written = 0u32;
    // SAFETY: handle открыт на запись, bytes жив до конца вызова, written валиден.
    let result = unsafe {
        WriteFile(handle.as_raw(), Some(bytes), Some(&mut written), None)
            .and_then(|()| FlushFileBuffers(handle.as_raw()))
    };
    if let Err(error) = result {
        drop(handle);
        fs::remove_file(&path).ok();
        return Err(format!("запись {}: {e}", path.display(), e = error));
    }
    if written as usize != bytes.len() {
        drop(handle);
        fs::remove_file(&path).ok();
        return Err(format!(
            "запись {}: записано {written} из {} байт",
            path.display(),
            bytes.len()
        ));
    }
    Ok((path, handle))
}

/// Переименовывает уже открытый temp-файл в `name` внутри `dir` через ntdll.
///
/// `SetFileInformationByHandle(FileRenameInfo)` отвергает ненулевой
/// `RootDirectory` (0x80070057), поэтому используется напрямую
/// `NtSetInformationFile(FileRenameInformationEx)`. `RootDirectory` привязывает
/// результат к открытому каталогу: подмена пути junction-ом не влияет на то,
/// куда будет записан файл.
fn rename_handle_into_dir(
    file: HANDLE,
    dir: HANDLE,
    name: &OsStr,
    replace: bool,
) -> Result<(), String> {
    // Имя без NUL: FileNameLength — число байт, завершающий NUL не нужен.
    let name_wide: Vec<u16> = name.encode_wide().collect();
    let header = offset_of!(FILE_RENAME_INFORMATION, FileName);
    let buffer_size = header + name_wide.len() * size_of::<u16>();
    // Vec<u64> даёт выравнивание 8, достаточное для FILE_RENAME_INFORMATION.
    let mut storage = vec![0u64; buffer_size.div_ceil(size_of::<u64>())];
    let bytes = storage.as_mut_ptr().cast::<u8>();
    let mut io_status = IO_STATUS_BLOCK::default();

    // SAFETY: storage достаточно велик и выровнен; все поля инициализированы,
    // name_wide жив до конца вызова; дескрипторы открыты и не закрываются здесь.
    let status = unsafe {
        let info = bytes.cast::<FILE_RENAME_INFORMATION>();
        (*info).Anonymous.Flags = if replace {
            FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS
        } else {
            Default::default()
        };
        (*info).RootDirectory = dir;
        (*info).FileNameLength = (name_wide.len() * size_of::<u16>()) as u32;
        ptr::copy_nonoverlapping(
            name_wide.as_ptr(),
            bytes.add(header).cast::<u16>(),
            name_wide.len(),
        );
        NtSetInformationFile(
            file,
            &mut io_status,
            bytes.cast(),
            buffer_size as u32,
            FileRenameInformationEx,
        )
    };
    if status != STATUS_SUCCESS {
        let detail = match status {
            STATUS_ACCESS_DENIED => "отказано в доступе",
            STATUS_SHARING_VIOLATION => "файл занят другим процессом",
            STATUS_OBJECT_NAME_COLLISION => "имя уже занято",
            STATUS_NOT_SAME_DEVICE => "разные тома",
            _ => "неизвестная ошибка NT",
        };
        return Err(format!(
            "NtSetInformationFile: 0x{:08X} ({detail})",
            status.0
        ));
    }
    Ok(())
}

/// Атомарная замена через уже открытые дескрипторы: каталог и оба файла
/// проверяются как объекты, а не как строки путей.
fn replace_source_atomically(
    target: &Path,
    temp: &Path,
    staged: OwnedHandle,
) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| format!("у {} нет каталога", target.display()))?;
    if temp.parent() != Some(parent) || path_has_reparse_ancestor_any(temp) {
        return Err("временный файл вне каталога цели".into());
    }
    if !parent.is_dir() || path_has_reparse_ancestor_any(parent) {
        return Err(format!("небезопасный каталог {}", parent.display()));
    }
    let name = target
        .file_name()
        .ok_or_else(|| format!("у {} нет имени файла", target.display()))?;

    let dir = open_directory_handle(parent)?;
    if handle_is_reparse(dir.as_raw())? {
        return Err(format!("каталог {} — reparse point", parent.display()));
    }
    let existing = open_existing_file_handle(
        target,
        DELETE_ACCESS | FILE_READ_ATTRIBUTES.0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )?;
    if handle_is_reparse(existing.as_raw())? {
        return Err(format!("{} — symlink/junction", target.display()));
    }
    // Дескриптор пришёл прямо из write_replacement_temp: файл был создан с
    // CREATE_NEW и открыт только на чтение для других процессов, поэтому его
    // содержимое не могло измениться с момента записи.
    if handle_is_reparse(staged.as_raw())? {
        return Err("временный файл — symlink/junction".into());
    }

    // Схема обновления: оригинал переименовывается в `.old`, на его место
    // встаёт новый exe, и только после этого старый удаляется. Если новый
    // не встал, оригинал возвращается на своё имя тем же дескриптором.
    let mut old_name = name.to_os_string();
    old_name.push(".old");
    if parent.join(&old_name).exists() {
        // Остаток от прерванного обновления не затираем вслепую.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        old_name.push(format!("-{nanos}"));
    }
    rename_handle_into_dir(existing.as_raw(), dir.as_raw(), &old_name, false)?;
    if let Err(error) = rename_handle_into_dir(staged.as_raw(), dir.as_raw(), name, false) {
        return match rename_handle_into_dir(existing.as_raw(), dir.as_raw(), name, false) {
            Ok(()) => Err(error),
            Err(rollback) => Err(format!(
                "{error}; оригинал остался как {} ({rollback})",
                parent.join(&old_name).display()
            )),
        };
    }
    drop(existing);
    let old_path = parent.join(&old_name);
    match fs::remove_file(&old_path) {
        Ok(()) => log(&format!("old launcher removed: {}", old_path.display())),
        // Новый exe уже на месте: неудавшаяся уборка `.old` не повод
        // повторять всю замену и переименовывать уже новый файл.
        Err(error) => log(&format!(
            "old launcher {} not removed: {error}",
            old_path.display()
        )),
    }
    Ok(())
}

/// Заменяет исходный exe новой версией после успешной установки.
///
/// Staged-копия в `updates\<version>` остаётся на месте — она уже прошла
/// проверку подписи и используется для самого обновления.
fn replace_launcher_source(root: &Path) -> Result<(), String> {
    let Some(saved) = read_launcher_source(root)? else {
        return Err("путь исходного exe не записан".into());
    };
    let Some(target) = safe_external_launcher_path(root, &saved.path) else {
        return Err(format!(
            "исходный exe отсутствует или лежит по небезопасному пути: {}",
            saved.path.display()
        ));
    };
    // Sidecar защищён harden'ом, но файл мог исчезнуть или замениться: в
    // таком случае лучше оставить старый exe, чем писать не туда.
    let (actual_size, actual_hash) = shared::update::file_sha256(&target)
        .map_err(|error| format!("отпечаток исходного exe: {error}"))?;
    if actual_size != saved.size || !actual_hash.eq_ignore_ascii_case(&saved.sha256) {
        return Err("исходный exe изменился с момента записи отпечатка".into());
    }

    let new_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let size = fs::metadata(&new_exe)
        .map_err(|e| format!("metadata нового exe: {e}"))?
        .len();
    if size > MAX_LAUNCHER_BYTES {
        return Err(format!("новый exe слишком большой: {size} байт"));
    }
    let bytes = fs::read(&new_exe).map_err(|e| format!("чтение нового exe: {e}"))?;
    if bytes.len() < 2 || &bytes[..2] != b"MZ" {
        return Err("новый exe не похож на PE-файл".into());
    }
    let parent = target
        .parent()
        .ok_or_else(|| format!("у {} нет каталога", target.display()))?;
    prune_stale_replacement_temps(parent);
    // Остатки `.old` от прошлых замен убираем только при совпадении с
    // записанным отпечатком предыдущей версии.
    if let Some(previous) = read_previous_launcher_fingerprint(root) {
        let name = target.file_name().unwrap_or_default();
        let (removed, _) = remove_verified_old_launchers(parent, name, Some(&previous));
        if removed > 0 {
            log(&format!("removed {removed} verified old launcher files"));
        }
    }

    // Файл может быть ещё занят только что закрывшимся старым процессом.
    let mut last = String::new();
    for attempt in 0..3 {
        let (temp, staged) = match write_replacement_temp(parent, &bytes) {
            Ok(pair) => pair,
            Err(error) => {
                last = error;
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(300));
                }
                continue;
            }
        };
        match replace_source_atomically(&target, &temp, staged) {
            Ok(()) => {
                log(&format!("launcher replaced: {}", target.display()));
                // Отпечаток в sidecar обязан описывать уже новый файл, иначе
                // следующее обновление решит, что exe подменили, и пропустит
                // замену.
                match target.to_str() {
                    Some(path) => {
                        let json = serde_json::json!({
                            "path": path,
                            "version": env!("CARGO_PKG_VERSION"),
                            "size": bytes.len() as u64,
                            "sha256": shared::update::sha256_hex(&bytes),
                            "previous_size": saved.size,
                            "previous_sha256": saved.sha256,
                        });
                        write_atomic(&launcher_source_file(root), json.to_string().as_bytes())
                            .map_err(|error| {
                                format!(
                                    "exe заменён, но отпечаток не обновлён: {error}; следующее обновление может пропустить замену"
                                )
                            })?;
                    }
                    None => {
                        return Err(
                            "exe заменён, но его путь не представляется в UTF-8: отпечаток не обновлён, следующее обновление может пропустить замену"
                                .into(),
                        );
                    }
                }
                return Ok(());
            }
            Err(error) => {
                fs::remove_file(&temp).ok();
                last = error;
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(300));
                }
            }
        }
    }
    Err(format!("замена {} не удалась: {last}", target.display()))
}

/// Отпечаток предыдущей версии исходного exe из sidecar, если записан.
fn read_previous_launcher_fingerprint(root: &Path) -> Option<(u64, String)> {
    let raw = fs::read(launcher_source_file(root)).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    Some((
        value.get("previous_size")?.as_u64()?,
        value.get("previous_sha256")?.as_str()?.to_string(),
    ))
}

/// Удаляет соседние `.old` и `.old-<nanos>` только при совпадении отпечатка.
///
/// Возвращает (удалено, оставлено): файл без доказанного отпечатка не трогаем.
fn remove_verified_old_launchers(
    parent: &Path,
    exe_name: &std::ffi::OsStr,
    previous: Option<&(u64, String)>,
) -> (usize, usize) {
    let prefix = format!("{}.old", exe_name.to_string_lossy());
    let Ok(entries) = fs::read_dir(parent) else {
        return (0, 0);
    };
    let mut removed = 0;
    let mut kept = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(text) = name.to_str() else {
            continue;
        };
        if !text.starts_with(&prefix) {
            continue;
        }
        let path = entry.path();
        let is_plain_file = fs::symlink_metadata(&path)
            .map(|meta| meta.is_file() && !meta.file_type().is_symlink())
            .unwrap_or(false);
        if !is_plain_file {
            kept += 1;
            continue;
        }
        let verified = previous.is_some_and(|(size, sha)| {
            shared::update::file_sha256(&path)
                .map(|(actual_size, actual_sha)| {
                    actual_size == *size && actual_sha.eq_ignore_ascii_case(sha)
                })
                .unwrap_or(false)
        });
        if verified && fs::remove_file(&path).is_ok() {
            removed += 1;
        } else {
            kept += 1;
        }
    }
    (removed, kept)
}

/// Убирает временные файлы от прежних версий, которые писались в ProgramData.
fn prune_stale_replacement_temps(root: &Path) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(text) = name.to_str() else {
            continue;
        };
        if text.starts_with(".launcher-replace-") && text.ends_with(".tmp") {
            fs::remove_file(entry.path()).ok();
        }
    }
}

/// Оставляет локальный manifest только если он не старше встроенного и пара
/// `manifest.json` + `manifest.sig` проходит проверку вкомпилированным ключом.
///
/// Равная или даже более новая версия с битой/старой подписью не сохраняется:
/// daemon такой файл игнорирует и берёт встроенные правила, поэтому launcher
/// заменяет его встроенным. Если подпись валидна, а commit-маркер потерян или
/// устарел, маркер ремонтируется на месте без понижения версии правил.
fn keep_local_manifest(root: &Path, dst: &Path, builtin: &[u8]) -> Result<bool, String> {
    if !manifest_is_current(dst, builtin) {
        return Ok(false);
    }
    let Ok(local) = fs::read(dst) else {
        return Ok(false);
    };
    let Ok(sig) = fs::read(root.join("manifest.sig")) else {
        return Ok(false);
    };
    if shared::update::verify_manifest(&local, &sig).is_err() {
        return Ok(false);
    }
    let commit_path = root.join("manifest.commit");
    let expected = shared::update::pair_digest(&local, &sig);
    let committed =
        fs::read(&commit_path).is_ok_and(|commit| commit.as_slice() == expected.as_slice());
    if !committed {
        write_atomic(&commit_path, &expected)?;
        log("manifest: commit marker repaired");
    }
    Ok(true)
}

/// Оставляет локальный manifest, если его `rules_version` не старше встроенного.
fn manifest_is_current(dst: &Path, builtin: &[u8]) -> bool {
    let Some(builtin_rules) = manifest_rules(builtin) else {
        return false;
    };
    let Some(local_rules) = fs::read(dst).ok().and_then(|bytes| manifest_rules(&bytes)) else {
        return false;
    };
    rules_rank(&local_rules) >= rules_rank(&builtin_rules)
}

/// Читает `rules_version`, если файл разбирается в схему и не пуст.
///
/// Пустой/битый по схеме manifest нельзя оставлять даже при равной версии:
/// daemon без публичного ключа читает его как есть.
fn manifest_rules(bytes: &[u8]) -> Option<String> {
    let manifest: shared::Manifest = serde_json::from_slice(bytes).ok()?;
    if manifest.strategies.is_empty() {
        return None;
    }
    Some(manifest.rules_version)
}

/// Числовой «вес» `rules_version`: все группы цифр по порядку.
///
/// `"2026.11-flowseal-21"` -> `[2026, 11, 21]`,
/// `"2026.11-flowseal-full"` -> `[2026, 11]`.
/// `[2026, 10]` больше `[2026, 9]`: группы сравниваются как числа.
fn rules_rank(rules: &str) -> Vec<u64> {
    let mut rank = Vec::new();
    let mut current = String::new();
    for ch in rules.chars() {
        if ch.is_ascii_digit() {
            current.push(ch);
        } else if !current.is_empty() {
            if let Ok(number) = current.parse::<u64>() {
                rank.push(number);
            }
            current.clear();
        }
    }
    if let Ok(number) = current.parse::<u64>() {
        rank.push(number);
    }
    rank
}

/// Безопасная распаковка: `enclosed_name()` отсекает `..` и абсолютные пути,
/// лимиты защищают от бомб сжатия.
fn extract_payload(target: &Path) -> Result<(), String> {
    let mut archive =
        ZipArchive::new(Cursor::new(PAYLOAD)).map_err(|e| format!("payload zip: {e}"))?;
    if archive.is_empty() {
        return Err("payload zip пуст".into());
    }
    if archive.len() > MAX_ENTRIES {
        return Err(format!("слишком много файлов в payload: {}", archive.len()));
    }

    // Путь уже зафиксирован в каноническом виде; перепроверяем и исходный
    // путь на случай подмены junction между шагами установки. Каталог мог быть
    // удалён remove_app_dir/backup_app — создаём его заново до проверки.
    assert_lexical_install_safe()?;
    fs::create_dir_all(target).map_err(|e| format!("создание каталога установки: {e}"))?;
    let target_meta =
        fs::symlink_metadata(target).map_err(|e| format!("проверка каталога установки: {e}"))?;
    if metadata_is_reparse_point(&target_meta) {
        return Err(format!(
            "каталог установки {} является reparse point/junction",
            target.display()
        ));
    }
    let root = fs::canonicalize(target).map_err(|e| format!("canonicalize target: {e}"))?;
    if root != target {
        return Err("каталог установки изменился после проверки".into());
    }
    let mut total = 0u64;

    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|e| format!("payload entry {index}: {e}"))?;
        if entry.is_symlink() {
            continue;
        }
        let size = entry.size();
        let compressed = entry.compressed_size();
        if size > MAX_ENTRY_BYTES {
            return Err(format!("слишком большой файл в payload: {size} байт"));
        }
        total = total
            .checked_add(size)
            .ok_or_else(|| "переполнение размера payload".to_string())?;
        if total > MAX_TOTAL_BYTES {
            return Err("payload распаковывается слишком большой".into());
        }
        if compressed > 0 && size / compressed > MAX_COMPRESSION_RATIO {
            return Err(format!("подозрительное сжатие в payload: entry {index}"));
        }

        let Some(name) = entry.enclosed_name() else {
            let raw = entry
                .name()
                .map(|value| value.into_owned())
                .unwrap_or_else(|_| format!("entry {index}"));
            log(&format!("SKIP unsafe entry: {raw}"));
            continue;
        };
        let path = root.join(&name);
        if !path.starts_with(&root) {
            log(&format!("SKIP entry outside target: {}", path.display()));
            continue;
        }
        if path_has_reparse_ancestor(&root, &path) {
            return Err(format!(
                "отказ записи {}: в пути есть reparse point/junction",
                path.display()
            ));
        }
        if entry.is_dir() {
            fs::create_dir_all(&path).map_err(|e| format!("create dir {}: {e}", path.display()))?;
            continue;
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }
        if path_has_reparse_ancestor(&root, &path) {
            return Err(format!(
                "отказ записи {}: в пути есть reparse point/junction",
                path.display()
            ));
        }
        let mut output =
            fs::File::create(&path).map_err(|e| format!("create file {}: {e}", path.display()))?;
        io::copy(&mut entry, &mut output).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    Ok(())
}

fn path_has_reparse_ancestor(root: &Path, path: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(root) else {
        return true;
    };
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if is_reparse_point(&cur) {
            return true;
        }
    }
    false
}

fn is_reparse_point(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(metadata) => metadata_is_reparse_point(&metadata),
        Err(_) => false,
    }
}

fn metadata_is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    // FILE_ATTRIBUTE_REPARSE_POINT
    metadata.file_type().is_symlink() || (metadata.file_attributes() & 0x0400 != 0)
}

fn ensure_service(install_dir: &Path) -> Result<(), String> {
    // Регистрация службы идёт от SYSTEM: путь не должен вести через junction.
    if is_reparse_point(install_dir) {
        return Err(format!(
            "каталог {} является reparse point/junction",
            install_dir.display()
        ));
    }
    let daemon = install_dir.join("daemon.exe");
    if is_reparse_point(&daemon) {
        return Err("daemon.exe является reparse point/junction".into());
    }
    if !daemon.is_file() {
        return Err(format!("daemon.exe не найден в {}", install_dir.display()));
    }
    if service_state()?.is_some() {
        let info = ServiceInfo {
            name: OsString::from(SERVICE_NAME),
            display_name: OsString::from(SERVICE_DISPLAY),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: daemon.clone(),
            launch_arguments: vec![OsString::from("run-as-service")],
            dependencies: vec![],
            account_name: None,
            account_password: None,
        };
        match open_service(ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS)? {
            Some(service) => service
                .change_config(&info)
                .map_err(|e| format!("change_config: {e}"))?,
            None => return Err("служба исчезла между проверками".into()),
        }
        log("service config updated");
        configure_recovery();
    } else {
        // pin: запускаем абсолютным путём, без поиска в PATH.
        let output = Command::new(&daemon)
            .arg("install")
            .current_dir(install_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("daemon install: {e}"))?;
        if !output.success() {
            return Err(format!("daemon install завершился с кодом {}", output));
        }
        log("service installed");
    }
    Ok(())
}

/// Включает автоперезапуск службы после падения (5/15/60 с).
///
/// Нужен и при обновлении уже установленной службы: `daemon install` тогда не
/// вызывается, поэтому SCM-настройки иначе остались бы пустыми.
fn configure_recovery() {
    match shared::windows_paths::configure_service_recovery(SERVICE_NAME) {
        Ok(()) => log("service recovery configured"),
        Err(e) => log(&format!("WARN: recovery is not set: {e}")),
    }
}

fn start_service() -> Result<(), String> {
    if matches!(service_state()?, Some(ServiceState::Running)) {
        log("service already running");
        return Ok(());
    }
    if let Some(service) = open_service(ServiceAccess::START | ServiceAccess::QUERY_STATUS)? {
        service
            .start::<&OsStr>(&[])
            .map_err(|e| format!("service start: {e}"))?;
    }
    for _ in 0..40 {
        if matches!(service_state()?, Some(ServiceState::Running)) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err("служба не перешла в Running за 10 секунд".into())
}

fn stop_service() -> Result<(), String> {
    if !matches!(service_state()?, Some(state) if state != ServiceState::Stopped) {
        return Ok(());
    }

    // Pending-состояния не принимают Stop: сначала ждём стабилизации.
    for _ in 0..40 {
        match service_state()? {
            Some(ServiceState::Running) | Some(ServiceState::Stopped) | None => break,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    }
    if let Some(service) = open_service(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)? {
        service.stop().map_err(|e| format!("service stop: {e}"))?;
    }
    for _ in 0..40 {
        match service_state()? {
            Some(ServiceState::Stopped) | None => return Ok(()),
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    }
    Err("служба не остановилась за 10 секунд, файлы не перезаписаны".into())
}

/// Статус через SCM: ни парсинга локализованного `sc`, ни PATH.
fn service_state() -> Result<Option<ServiceState>, String> {
    let service = open_service(ServiceAccess::QUERY_STATUS)?;
    service
        .map(|service| {
            service
                .query_status()
                .map(|status| status.current_state)
                .map_err(|e| e.to_string())
        })
        .transpose()
}

fn open_service(
    access: ServiceAccess,
) -> Result<Option<windows_service::service::Service>, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| e.to_string())?;
    match manager.open_service(SERVICE_NAME, access) {
        Ok(service) => Ok(Some(service)),
        Err(ServiceError::Winapi(error))
            if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) =>
        {
            Ok(None)
        }
        Err(error) => Err(error.to_string()),
    }
}

/// GUI не должен наследовать elevated-токен: запускаем через системный Explorer.
fn launch_gui(install_dir: &Path) -> Result<(), String> {
    let gui = install_dir.join("gui.exe");
    if !gui.is_file() {
        return Err(format!("gui.exe не найден в {}", install_dir.display()));
    }
    Command::new(windows_dir()?.join("explorer.exe"))
        .arg(&gui)
        .spawn()
        .map_err(|e| format!("запуск GUI: {e}"))?;
    Ok(())
}

/// Приводит путь к единому виду для сравнения с путями процессов: sysinfo
/// возвращает обычный путь, а канонические пути установки несут префикс `\\?\`.
fn path_for_gui_match(path: &Path) -> String {
    let text = path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned()
}

/// Только наши GUI: `app\gui.exe` и `updates\app.stale-*\gui.exe`. Граница
/// каталога обязательна, иначе соседний `Zapret Frame Backup` тоже пройдёт.
fn is_our_gui_path(path: &Path, install_dir: &Path) -> bool {
    let Some(root) = install_dir.parent() else {
        return false;
    };
    let mut prefix = path_for_gui_match(root);
    if !prefix.ends_with('\\') {
        prefix.push('\\');
    }
    path_for_gui_match(path).starts_with(&prefix)
}

/// Закрываем свой GUI (включая каталоги `*.stale`) и ждём выхода, чтобы
/// файлы точно были свободны.
fn kill_gui(install_dir: &Path) -> Result<(), String> {
    let Ok(mut system) = System::new_all() else {
        return Err("не удалось перечислить процессы".into());
    };
    let mut pending = Vec::new();
    for (pid, process) in system.processes() {
        if !process.name().eq_ignore_ascii_case("gui.exe") {
            continue;
        }
        let Some(path) = process.exe() else {
            continue;
        };
        if is_our_gui_path(path, install_dir) {
            log(&format!("kill old GUI pid={} path={}", pid, path.display()));
            let _ = process.kill();
            pending.push(*pid);
        }
    }

    for _ in 0..20 {
        if pending.is_empty() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
        system.refresh_processes(ProcessesToUpdate::All, true);
        pending.retain(|pid| system.process(*pid).is_some());
    }
    if pending.is_empty() {
        Ok(())
    } else {
        Err(format!("не удалось закрыть старый GUI: {:?}", pending))
    }
}

/// Копирует деинсталлятор во временный каталог и запускает его оттуда.
///
/// Только так можно удалить исходный `OTD-Bypass.exe`: Windows не даёт
/// удалить запущенный образ, а переименовать и оставить `.old` после
/// деинсталляции — мусор, а не удаление.
fn relaunch_uninstaller(keep_data: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let bytes = fs::read(&exe).map_err(|e| format!("чтение деинсталлятора: {e}"))?;
    if bytes.len() < 2 || &bytes[..2] != b"MZ" {
        return Err("деинсталлятор не похож на PE-файл".into());
    }
    let sha256 = shared::update::sha256_hex(&bytes);
    // Временная копия живёт не в пользовательском Temp, а в закрытом дереве
    // данных: обычный пользователь не может подменить файл между записью и
    // запуском с повышением. Каталог рядом с корнем данных, а не внутри:
    // деинсталлятор удаляет корень, а запущенный образ удалить нельзя.
    let root = install_root()?;
    let base = root
        .parent()
        .ok_or_else(|| "у каталога данных нет родителя".to_string())?;
    let dir = base.join("uninstall-temp");
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    harden_data_tree(base)?;
    if path_has_reparse_ancestor_any(&dir) {
        return Err(format!("небезопасный каталог {}", dir.display()));
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let temp = dir.join(format!(
        "OTD-Bypass-uninstall-{}-{nanos}.exe",
        std::process::id()
    ));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|e| format!("копия деинсталлятора {}: {e}", temp.display()))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("копия деинсталлятора {}: {e}", temp.display()))?;
    }
    // Дескриптор только на чтение для остальных: до spawn файл нельзя ни
    // перезаписать, ни удалить. Хэш сверяем уже под этим дескриптором.
    let lock = open_existing_file_handle(&temp, FILE_READ_ATTRIBUTES.0, FILE_SHARE_READ)?;
    let (size, hash) = shared::update::file_sha256(&temp)
        .map_err(|e| format!("отпечаток копии деинсталлятора: {e}"))?;
    if size != bytes.len() as u64 || !hash.eq_ignore_ascii_case(&sha256) {
        return Err("копия деинсталлятора изменилась после записи".into());
    }
    Command::new(&temp)
        .args([
            "--elevated",
            "--uninstall",
            "--uninstall-temp",
            if keep_data {
                "--keep-data"
            } else {
                "--remove-data"
            },
        ])
        .arg("--uninstall-source")
        .arg(&exe)
        .arg("--uninstall-source-sha256")
        .arg(&sha256)
        .spawn()
        .map_err(|e| format!("запуск деинсталлятора: {e}"))?;
    drop(lock);
    Ok(())
}

fn remove_dir_robust(dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("проверка {}: {error}", dir.display())),
    }
    if try_remove_dir(dir) {
        return Ok(());
    }
    let _ = reset_dir_acls(dir);
    std::thread::sleep(Duration::from_millis(300));
    fs::remove_dir_all(dir).map_err(|e| format!("удаление {}: {e}", dir.display()))
}

fn delete_service() -> Result<(), String> {
    if let Some(service) = open_service(ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS)? {
        service
            .delete()
            .map_err(|e| format!("service delete: {e}"))?;
        // SCM уберёт службу только после закрытия всех ручек.
        drop(service);
    }
    // SCM помечает службу к удалению и убирает её, когда закроются ручки.
    for _ in 0..20 {
        if service_state()?.is_none() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(
        "служба помечена к удалению, но SCM ещё не убрал её: перезагрузите компьютер и повторите удаление"
            .into(),
    )
}

/// Добивает наши бинарники из каталога данных после остановки службы:
/// зависший winws2 держал бы файлы и удаление каталога провалилось бы.
fn kill_our_binaries(root: &Path) {
    let Ok(system) = System::new_all() else {
        return;
    };
    let mut prefix = path_for_gui_match(root);
    if !prefix.ends_with('\\') {
        prefix.push('\\');
    }
    let mut killed = false;
    for process in system.processes().values() {
        let name = process.name();
        if !name.eq_ignore_ascii_case("winws2.exe")
            && !name.eq_ignore_ascii_case("winws.exe")
            && !name.eq_ignore_ascii_case("daemon.exe")
        {
            continue;
        }
        if process
            .exe()
            .is_some_and(|path| path_for_gui_match(path).starts_with(&prefix))
        {
            let _ = process.kill();
            killed = true;
        }
    }
    if killed {
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn schedule_delete_on_reboot(path: &Path) {
    let from = wide(path);
    // SAFETY: from NUL-терминирован и жив до конца вызова; NULL-цель с
    // MOVEFILE_DELAY_UNTIL_REBOOT означает удаление при перезагрузке.
    let _ = unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR::null(),
            MOVEFILE_DELAY_UNTIL_REBOOT,
        )
    };
}

/// Деинсталляция из приложения.
///
/// DNS Guard и winws2 к этому моменту уже выключила служба по команде
/// `PrepareUninstall` — лаунчер не знает, какой DNS был у адаптера до нас,
/// и не должен угадывать. Здесь остаются служба, файлы и исходный exe.
/// `keep_data` сохраняет настройки, списки и правила для будущей установки;
/// бинарники, обновления, логи и граница защиты от отката убираются всегда,
/// иначе свежая установка старой версии была бы запрещена.
fn uninstall_app(
    keep_data: bool,
    source: Option<&Path>,
    source_sha256: Option<&str>,
) -> Result<(), String> {
    let root = install_root()?;
    assert_lexical_install_safe()?;
    let canonical_root = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
    let saved = read_launcher_source(&root).ok().flatten();
    let original = source
        .map(Path::to_path_buf)
        .or_else(|| saved.as_ref().map(|saved| saved.path.clone()));
    let previous_fingerprint = read_previous_launcher_fingerprint(&root);

    // Исходный exe проверяем до любых разрушающих шагов: удалять можно
    // только файл с отпечатком из sidecar или с хэшем, который передала
    // повышенная копия, сделанная из этого же файла.
    let verified_original = match original.as_deref() {
        Some(path) => {
            let target = safe_external_launcher_path(&canonical_root, path).ok_or_else(|| {
                format!(
                    "исходный exe отсутствует или лежит по небезопасному пути: {}; удаление не запущено",
                    path.display()
                )
            })?;
            let expected_sha = source_sha256
                .map(str::to_string)
                .or_else(|| saved.as_ref().map(|saved| saved.sha256.clone()))
                .ok_or_else(|| {
                    "отпечаток исходного exe не записан: запустите OTD-Bypass.exe один раз вручную и повторите удаление"
                        .to_string()
                })?;
            let (size, hash) = shared::update::file_sha256(&target)
                .map_err(|e| format!("отпечаток исходного exe: {e}; удаление не запущено"))?;
            if !hash.eq_ignore_ascii_case(&expected_sha)
                || saved
                    .as_ref()
                    .is_some_and(|saved| saved.size != size && source_sha256.is_none())
            {
                return Err(
                    "исходный OTD-Bypass.exe не совпал с записанным отпечатком; удаление не запущено"
                        .into(),
                );
            }
            Some(target)
        }
        None => None,
    };

    stop_service()?;
    kill_gui(&root.join("app"))?;
    kill_our_binaries(&root);
    delete_service()?;
    log("uninstall: service removed");
    // Дальше лог только воскресил бы удаляемое дерево.
    LOG_DISABLED.store(true, Ordering::Release);

    if keep_data {
        for dir in ["app", "updates", "logs"] {
            remove_dir_robust(&root.join(dir))?;
        }
        remove_dir_robust(&root.join("zapret").join("bin"))?;
        for file in [LAUNCHER_SOURCE_FILE, "update_state.json", "run_state.json"] {
            let _ = fs::remove_file(root.join(file));
        }
    } else {
        remove_dir_robust(&root)?;
        if let Some(parent) = root.parent() {
            // Только если пуст: рядом может лежать что-то ещё наше.
            let _ = fs::remove_dir(parent);
        }
    }

    let mut note = String::new();
    if let Some(target) = verified_original.as_deref() {
        // `.old` удаляем только при совпадении с отпечатком предыдущей
        // версии: чужой файл с похожим именем трогать нельзя.
        if let Some(parent) = target.parent()
            && let Some(name) = target.file_name()
        {
            let (_, kept) =
                remove_verified_old_launchers(parent, name, previous_fingerprint.as_ref());
            if kept > 0 {
                note.push_str(&format!(
                    " Файлы {}.old* не удалены: их отпечаток не записан.",
                    target.display()
                ));
            }
        }
        // Оригинал, запустивший временную копию, может ещё завершаться.
        let mut removed = false;
        for _ in 0..20 {
            if fs::remove_file(target).is_ok() || !target.exists() {
                removed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        if !removed {
            schedule_delete_on_reboot(target);
            note = format!(
                " Файл {} занят и удалится после перезагрузки.",
                target.display()
            );
        }
    }
    if let Ok(me) = std::env::current_exe() {
        schedule_delete_on_reboot(&me);
    }
    println!(
        "OTD-Bypass удалён.{}{note}",
        if keep_data {
            " Настройки и списки сохранены для будущей установки."
        } else {
            ""
        }
    );
    Ok(())
}

fn log(message: &str) {
    if LOG_DISABLED.load(Ordering::Acquire) {
        return;
    }
    let Ok(root) = install_root() else {
        return;
    };
    let dir = root.join("logs");
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("launcher.log"))
    else {
        return;
    };
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let _ = writeln!(file, "[{seconds}] {message}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("otd-launcher-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn manifest(rules: &str) -> Vec<u8> {
        format!(
            "{{\"version\":1,\"rules_version\":\"{rules}\",\"strategies\":[{{\"id\":\"general\",\"title\":\"General\",\"args\":[\"--new\"]}}]}}"
        )
        .into_bytes()
    }

    #[test]
    fn selected_install_requires_exact_version_hash_and_window() {
        let sha = "aabbcc";
        assert!(selected_install_authorized(
            "2.0.1",
            sha,
            Some("2.0.1"),
            Some("AABBCC"),
            Some(200),
            100
        ));
        // Промежуточная версия внутри окна не проходит.
        assert!(!selected_install_authorized(
            "2.0.1-beta.1",
            sha,
            Some("2.0.1"),
            Some(sha),
            Some(200),
            100
        ));
        assert!(!selected_install_authorized(
            "2.0.1",
            "ddeeff",
            Some("2.0.1"),
            Some(sha),
            Some(200),
            100
        ));
        assert!(!selected_install_authorized(
            "2.0.1",
            sha,
            Some("2.0.1"),
            Some(sha),
            Some(100),
            100
        ));
        assert!(!selected_install_authorized(
            "2.0.1", sha, None, None, None, 100
        ));
    }

    #[test]
    fn update_state_root_and_highest_are_fail_closed() {
        assert!(update_state_highest(&serde_json::json!([])).is_err());
        assert!(update_state_highest(&serde_json::json!("x")).is_err());
        assert!(update_state_highest(&serde_json::json!(123)).is_err());
        assert!(update_state_highest(&serde_json::json!({"highest_version": "garbage"})).is_err());
        assert_eq!(update_state_highest(&serde_json::json!({})).unwrap(), None);
        assert_eq!(
            update_state_highest(&serde_json::json!({"highest_version": "2.0.2"})).unwrap(),
            Some("2.0.2")
        );
    }

    #[test]
    fn incomplete_authorization_is_rejected() {
        let partial = serde_json::json!({
            "highest_version": "2.0.0",
            "authorized_version": "2.0.1",
        });
        assert!(parse_selected_authorization(&partial, "2.0.0").is_err());
        let complete = serde_json::json!({
            "highest_version": "2.0.0",
            "authorized_version": "2.0.1",
            "authorized_sha256": "a".repeat(64),
            "authorized_until": 200,
            "restore_highest_version": "2.0.2",
        });
        let parsed = parse_selected_authorization(&complete, "2.0.0")
            .unwrap()
            .unwrap();
        assert_eq!(parsed.restore_highest_version, "2.0.2");
    }

    #[test]
    fn consume_authorization_restores_real_boundary() {
        let root = temp_dir("consume-auth");
        let exe = root.join("OTD-Bypass.exe");
        let bytes = b"MZtest";
        std::fs::write(&exe, bytes).unwrap();
        let sha256 = shared::update::sha256_hex(bytes);
        let state = serde_json::json!({
            "highest_version": "2.0.0",
            "authorized_version": "2.0.1",
            "authorized_sha256": sha256,
            "authorized_until": 4_102_444_800u64,
            "restore_highest_version": "2.0.2",
        });
        std::fs::write(
            root.join("update_state.json"),
            serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();
        let verified = VerifiedStagedUpdate {
            exe,
            version: "2.0.1".into(),
            size: bytes.len() as u64,
            sha256: sha256.clone(),
            authorization: Some(SelectedAuthorization {
                version: "2.0.1".into(),
                sha256,
                until: 4_102_444_800,
                restore_highest_version: "2.0.2".into(),
            }),
        };
        consume_update_authorization(&root, &verified).unwrap();
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.join("update_state.json")).unwrap())
                .unwrap();
        assert_eq!(saved["highest_version"], "2.0.2");
        assert!(saved.get("authorized_version").is_none());
        assert!(saved.get("restore_highest_version").is_none());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn snapshot_distinguishes_missing_from_unreadable() {
        let root = temp_dir("snapshot-state");
        assert_eq!(snapshot_update_state(&root).unwrap(), None);
        std::fs::create_dir_all(root.join("update_state.json")).unwrap();
        assert!(snapshot_update_state(&root).is_err());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn gui_match_accepts_our_dirs_and_rejects_lookalikes() {
        let root = Path::new(r"\\?\C:\ProgramData\OTD Production\Zapret Frame");
        let install = root.join("app");
        assert!(is_our_gui_path(&install.join("gui.exe"), &install));
        assert!(is_our_gui_path(
            &root.join("updates").join("app.stale-1").join("gui.exe"),
            &install
        ));
        // Соседний каталог с похожим именем не должен становиться нашей целью.
        let sibling = root.with_file_name("Zapret Frame Backup").join("app");
        assert!(!is_our_gui_path(&sibling.join("gui.exe"), &install));
        // Подстрока с именем проекта вне каталога установки тоже не подходит.
        assert!(!is_our_gui_path(
            Path::new(r"D:\work\otd-zapret-frame\dist\gui.exe"),
            &install
        ));
        assert!(!is_our_gui_path(Path::new(r"C:\Other\gui.exe"), &install));
        // Прямые слеши из sysinfo тоже должны приводиться к нашему виду.
        assert!(is_our_gui_path(
            Path::new("C:/ProgramData/OTD Production/Zapret Frame/app/gui.exe"),
            Path::new(r"C:\ProgramData\OTD Production\Zapret Frame\app")
        ));
    }

    #[test]
    fn parses_rules_version() {
        assert_eq!(
            manifest_rules(&manifest("2026.11-flowseal-21")),
            Some("2026.11-flowseal-21".to_string())
        );
        assert_eq!(manifest_rules(b"not json"), None);
        assert_eq!(manifest_rules(b"{\"version\":1}"), None);
        assert_eq!(
            manifest_rules(b"{\"version\":1,\"rules_version\":\"2026.11\",\"strategies\":[]}"),
            None
        );
    }

    #[test]
    fn rank_compares_groups_numerically() {
        assert!(rules_rank("2026.10-flowseal-1") > rules_rank("2026.9-flowseal-99"));
        assert!(rules_rank("2026.11-flowseal-21") > rules_rank("2026.11-flowseal-full"));
        assert!(rules_rank("2026.11-flowseal-3") > rules_rank("2026.11-flowseal-2"));
    }

    #[test]
    fn missing_manifest_is_replaced() {
        let dir = temp_dir("missing");
        assert!(!manifest_is_current(
            &dir.join("manifest.json"),
            &manifest("2026.11-flowseal-21")
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn broken_json_is_replaced() {
        let dir = temp_dir("broken");
        let dst = dir.join("manifest.json");
        std::fs::write(&dst, b"{truncated").unwrap();
        assert!(!manifest_is_current(&dst, &manifest("2026.11-flowseal-21")));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn older_rules_are_replaced() {
        let dir = temp_dir("older");
        let dst = dir.join("manifest.json");
        for rules in ["2026.11-flowseal-full", "2026.10-flowseal-9"] {
            std::fs::write(&dst, manifest(rules)).unwrap();
            assert!(!manifest_is_current(&dst, &manifest("2026.11-flowseal-21")));
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn update_requires_expected_file_name() {
        let dir = temp_dir("update-name");
        let exe = dir.join("setup.exe");
        std::fs::write(&exe, b"not a release").unwrap();
        assert!(verify_staged_update(&exe).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn update_without_signature_sidecar_is_rejected() {
        let dir = temp_dir("update-nosidecar");
        let exe = dir.join("OTD-Bypass.exe");
        std::fs::write(&exe, b"not a release").unwrap();
        assert!(verify_staged_update(&exe).is_err());
        // Подложенный рядом файл без валидной подписи тоже не принимается.
        std::fs::write(dir.join("release.json"), b"{\"version\":\"99.0.0\"}").unwrap();
        std::fs::write(dir.join("release.json.sig"), [0u8; 64]).unwrap();
        assert!(verify_staged_update(&exe).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn equal_rules_are_kept() {
        let dir = temp_dir("equal");
        let dst = dir.join("manifest.json");
        let bytes = manifest("2026.11-flowseal-21");
        std::fs::write(&dst, &bytes).unwrap();
        assert!(manifest_is_current(&dst, &bytes));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn newer_rules_are_kept() {
        let dir = temp_dir("newer");
        let dst = dir.join("manifest.json");
        std::fs::write(&dst, manifest("2027.01-flowseal-999")).unwrap();
        assert!(manifest_is_current(&dst, &manifest("2026.11-flowseal-21")));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn equal_rules_with_bad_signature_are_replaced() {
        let dir = temp_dir("equal-bad-sig");
        let dst = dir.join("manifest.json");
        let bytes = manifest("2026.11-flowseal-21");
        std::fs::write(&dst, &bytes).unwrap();
        std::fs::write(dir.join("manifest.sig"), [7u8; 64]).unwrap();
        std::fs::write(
            dir.join("manifest.commit"),
            shared::update::pair_digest(&bytes, &[7u8; 64]),
        )
        .unwrap();
        assert!(!keep_local_manifest(&dir, &dst, &bytes).unwrap());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn valid_equal_rules_are_kept_and_commit_repaired() {
        let dir = temp_dir("equal-valid");
        let dst = dir.join("manifest.json");
        let builtin = include_bytes!("../../../assets/manifest.json");
        let sig = include_bytes!("../../../assets/manifest.sig");
        std::fs::write(&dst, builtin).unwrap();
        std::fs::write(dir.join("manifest.sig"), sig).unwrap();
        assert!(keep_local_manifest(&dir, &dst, builtin).unwrap());
        let commit = std::fs::read(dir.join("manifest.commit")).unwrap();
        assert_eq!(
            commit.as_slice(),
            shared::update::pair_digest(builtin, sig).as_slice()
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn launcher_source_roundtrip() {
        let dir = temp_dir("source-roundtrip");
        let exe = dir.join("OTD-Bypass.exe");
        fs::write(&exe, b"MZtest").unwrap();
        let (size, hash) = shared::update::file_sha256(&exe).unwrap();
        let json = serde_json::json!({
            "path": exe.to_string_lossy(),
            "version": env!("CARGO_PKG_VERSION"),
            "size": size,
            "sha256": hash,
        });
        write_atomic(&launcher_source_file(&dir), json.to_string().as_bytes()).unwrap();
        let saved = read_launcher_source(&dir).unwrap().unwrap();
        assert_eq!(saved.path, exe);
        assert_eq!(saved.size, size);
        assert_eq!(saved.sha256, hash);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn launcher_source_without_fingerprint_is_skipped() {
        let dir = temp_dir("source-nofp");
        let json = serde_json::json!({
            "path": "C:\\Users\\user\\Desktop\\OTD-Bypass.exe",
            "version": env!("CARGO_PKG_VERSION"),
        });
        write_atomic(&launcher_source_file(&dir), json.to_string().as_bytes()).unwrap();
        assert_eq!(read_launcher_source(&dir).unwrap(), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_launcher_source_is_ok() {
        let dir = temp_dir("source-missing");
        assert_eq!(read_launcher_source(&dir).unwrap(), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn launcher_source_rejects_managed_and_relative_paths() {
        // В проде root уже канонический; в тесте temp_dir может быть симлинком.
        let dir = fs::canonicalize(temp_dir("source-safe")).unwrap();
        let managed = dir.join("updates").join("1.0.2").join("OTD-Bypass.exe");
        fs::create_dir_all(managed.parent().unwrap()).unwrap();
        fs::write(&managed, b"MZ").unwrap();
        assert!(safe_external_launcher_path(&dir, &managed).is_none());

        // Внешний путь должен быть вне root — иначе это уже наш managed-каталог.
        let desktop = dir
            .parent()
            .unwrap()
            .join(format!("otd-launcher-desktop-{}", std::process::id()));
        fs::create_dir_all(&desktop).unwrap();
        let outside = desktop.join("OTD-Bypass.exe");
        fs::write(&outside, b"MZ").unwrap();
        assert_eq!(
            safe_external_launcher_path(&dir, &outside),
            Some(fs::canonicalize(&outside).unwrap())
        );

        assert!(safe_external_launcher_path(&dir, Path::new("relative.exe")).is_none());
        let renamed = desktop.join("another.exe");
        fs::write(&renamed, b"MZ").unwrap();
        assert!(safe_external_launcher_path(&dir, &renamed).is_none());
        std::fs::remove_dir_all(&desktop).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rename_handle_into_dir_replaces_existing_file() {
        let dir = fs::canonicalize(temp_dir("rename-handle")).unwrap();
        let temp = dir.join("temp.bin");
        let target = dir.join("OTD-Bypass.exe");
        fs::write(&temp, b"NEW").unwrap();
        fs::write(&target, b"OLD").unwrap();

        let dir_handle = open_directory_handle(&dir).unwrap();
        let temp_handle = open_existing_file_handle(&temp, GENERIC_ALL.0, FILE_SHARE_READ).unwrap();
        assert!(!handle_is_reparse(dir_handle.as_raw()).unwrap());
        assert!(!handle_is_reparse(temp_handle.as_raw()).unwrap());
        rename_handle_into_dir(
            temp_handle.as_raw(),
            dir_handle.as_raw(),
            OsStr::new("OTD-Bypass.exe"),
            true,
        )
        .unwrap();
        drop(temp_handle);
        drop(dir_handle);

        assert_eq!(fs::read(&target).unwrap(), b"NEW");
        assert!(!temp.exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}
