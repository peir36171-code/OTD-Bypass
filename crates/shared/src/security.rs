//! Защита каталогов, из которых служба SYSTEM запускает бинарники.
//!
//! В `C:\ProgramData` обычный пользователь наследует право создавать
//! подкаталоги, поэтому установленный файл не защищён по умолчанию от записи
//! тем же пользователем. Служба работает от SYSTEM и запускает `winws.exe`
//! из `zapret\bin`, а лаунчер — `daemon.exe` из `app`: без явного DACL это
//! путь к повышению прав (подмена файла → исполнение от SYSTEM/администратора).
//!
//! Политика для дерева данных:
//! `O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)`
//! — владелец `Administrators`, наследование отключено, SYSTEM и администраторы
//! имеют полный доступ, `Users` — только чтение/исполнение. Владелец изменён
//! намеренно: владелец файла всегда может переписать DACL, поэтому оставлять
//! владельцем интерактивного пользователя бессмысленно.

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SetFileSecurityW,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FileDispositionInfo, GetFileInformationByHandle, OPEN_EXISTING, SetFileInformationByHandle,
};
use windows::core::PCWSTR;

/// SDDL дерева данных: пользователи читают и запускают, но не меняют.
pub const PRIVATE_TREE_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)";

/// SDDL каталога и файла с секретом Telegram-прокси: только SYSTEM и
/// Administrators. `BU` здесь нет даже на чтение: секрет нельзя отдавать
/// всем локальным пользователям.
pub const SECRET_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Имя отдельного private-каталога внутри корня данных.
pub const TELEGRAM_PROXY_PRIVATE_DIR: &str = "telegram-proxy-private";

/// Имя файла настроек с секретом Telegram-прокси.
pub const TELEGRAM_PROXY_CONFIG_FILE: &str = "telegram_proxy.json";

/// Право `DELETE` на дескриптор: нужно, чтобы удалить сам reparse point,
/// не следуя за ним к цели.
const DELETE_ACCESS: u32 = 0x0001_0000;

/// Открытый обычный каталог, проверенный как не-reparse.
///
/// Дескриптор открыт без `FILE_SHARE_DELETE`: пока guard жив, каталог нельзя
/// переименовать или удалить и подменить ссылкой между проверкой и работой
/// с его содержимым.
pub struct DirectoryGuard {
    _handle: OwnedHandle,
    path: PathBuf,
}

impl DirectoryGuard {
    /// Путь открытого каталога.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn raw(&self) -> HANDLE {
        self.0
    }

    fn into_file(self) -> File {
        let handle = self.0;
        std::mem::forget(self);
        // SAFETY: дескриптор получен из CreateFileW, владение передаётся File
        // ровно один раз; Drop OwnedHandle подавлен через forget.
        unsafe { File::from_raw_handle(handle.0) }
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: дескриптор получен из CreateFileW и закрывается один раз.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// `true`, если метаданные описывают symlink/junction/другой reparse point.
pub fn metadata_is_reparse(metadata: &std::fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

fn attributes_are_reparse(attributes: u32) -> bool {
    attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

fn handle_attributes(handle: HANDLE) -> Result<u32, String> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: info инициализирован, дескриптор открыт и жив до конца вызова.
    unsafe { GetFileInformationByHandle(handle, &mut info) }
        .map_err(|e| format!("GetFileInformationByHandle: {e}"))?;
    Ok(info.dwFileAttributes)
}

/// Открывает сам объект по пути, не разыменовывая reparse point.
fn open_path_no_follow(
    path: &Path,
    desired_access: u32,
    directory: bool,
) -> Result<OwnedHandle, String> {
    let path_wide = wide(path.as_os_str());
    let flags = if directory {
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    } else {
        FILE_FLAG_OPEN_REPARSE_POINT
    };
    // SAFETY: path_wide NUL-терминирован и жив до возврата из CreateFileW;
    // FILE_FLAG_OPEN_REPARSE_POINT открывает саму ссылку, а не её цель.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path_wide.as_ptr()),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
    }
    .map_err(|e| format!("открытие {}: {e}", path.display()))?;
    Ok(OwnedHandle(handle))
}

/// Открывает каталог только если он существует и не является reparse point.
///
/// `Ok(None)` — каталога нет. Ссылка и объект другого типа — ошибка:
/// вызывающий не должен читать или писать через подменённый компонент пути.
pub fn open_directory_no_reparse(path: &Path) -> Result<Option<DirectoryGuard>, String> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("проверка {}: {e}", path.display())),
    };
    if metadata_is_reparse(&metadata) {
        return Err(format!(
            "{} является symlink/junction/reparse point",
            path.display()
        ));
    }
    if !metadata.is_dir() {
        return Err(format!("{} не является каталогом", path.display()));
    }
    let handle = open_path_no_follow(path, FILE_READ_ATTRIBUTES.0, true)?;
    let attributes = handle_attributes(handle.raw())?;
    if attributes_are_reparse(attributes) {
        return Err(format!(
            "{} является symlink/junction/reparse point",
            path.display()
        ));
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
        return Err(format!("{} не является каталогом", path.display()));
    }
    Ok(Some(DirectoryGuard {
        _handle: handle,
        path: path.to_path_buf(),
    }))
}

/// Открывает обычный файл для чтения только если он не reparse point.
///
/// Проверка делается по уже открытому дескриптору: если путь подменили
/// ссылкой между `symlink_metadata` и открытием, `FILE_FLAG_OPEN_REPARSE_POINT`
/// даст дескриптор самой ссылки и чтение цели не произойдёт.
pub fn open_regular_file_no_reparse(path: &Path) -> Result<Option<File>, String> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("проверка {}: {e}", path.display())),
    };
    if metadata_is_reparse(&metadata) {
        return Err(format!(
            "{} является symlink/junction/reparse point",
            path.display()
        ));
    }
    if !metadata.is_file() {
        return Err(format!("{} не является файлом", path.display()));
    }
    let handle = open_path_no_follow(path, GENERIC_READ.0, false)?;
    let attributes = handle_attributes(handle.raw())?;
    if attributes_are_reparse(attributes) {
        return Err(format!(
            "{} является symlink/junction/reparse point",
            path.display()
        ));
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        return Err(format!("{} не является файлом", path.display()));
    }
    Ok(Some(handle.into_file()))
}

/// `true`, если по пути сейчас лежит reparse point; отсутствие — `false`.
pub fn path_is_reparse_point(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Ok(metadata_is_reparse(&metadata)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("проверка {}: {e}", path.display())),
    }
}

/// Удаляет сам reparse point по открытому дескриптору, не трогая цель.
///
/// `Ok(false)` — объекта нет или он не ссылка: обычный файл/каталог здесь
/// никогда не удаляется. Если объект подменили между проверкой пути и
/// открытием, атрибуты дескриптора это покажут и удаление не состоится.
pub fn remove_reparse_point(path: &Path) -> Result<bool, String> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("проверка {}: {e}", path.display())),
    };
    if !metadata_is_reparse(&metadata) {
        return Ok(false);
    }
    let directory = metadata.file_attributes() & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
    let handle = open_path_no_follow(path, DELETE_ACCESS | FILE_READ_ATTRIBUTES.0, directory)?;
    let attributes = handle_attributes(handle.raw())?;
    if !attributes_are_reparse(attributes) {
        return Err(format!(
            "{} изменился во время проверки и не был удалён",
            path.display()
        ));
    }
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: handle открыт с DELETE и FILE_FLAG_OPEN_REPARSE_POINT, то есть
    // disposition применяется к самой ссылке; info жив до конца вызова.
    unsafe {
        SetFileInformationByHandle(
            handle.raw(),
            FileDispositionInfo,
            &info as *const FILE_DISPOSITION_INFO as *const c_void,
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(|e| format!("удаление ссылки {}: {e}", path.display()))?;
    drop(handle);
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Ok(_) => Err(format!(
            "ссылка {} помечена к удалению, но ещё существует",
            path.display()
        )),
        Err(e) => Err(format!(
            "проверка {} после удаления ссылки: {e}",
            path.display()
        )),
    }
}

/// Максимальная глубина обхода: защита от зацикленных каталогов.
const MAX_DEPTH: usize = 24;

/// Применяет защищённый DACL к дереву `root` (рекурсивно).
///
/// С `set_owner` дополнительно ставит владельцем `Administrators`.
///
/// Symlink/junction-компоненты пропускаются: по ним нельзя идти, иначе можно
/// изменить права произвольного каталога. Ошибки отдельных файлов не
/// прерывают обход, но попадают в итоговый список — вызывающий решает, что с
/// ними делать.
pub fn harden_private_tree(root: &Path, set_owner: bool) -> Result<HardenReport, String> {
    let descriptor = Descriptor::new()?;
    let secret_descriptor = Descriptor::secret()?;
    let mut report = HardenReport::default();

    let mut stack = vec![(root.to_path_buf(), 0usize, is_secret_path(root))];
    while let Some((dir, depth, secret_subtree)) = stack.pop() {
        let metadata = match std::fs::symlink_metadata(&dir) {
            Ok(metadata) => metadata,
            Err(e) => {
                report
                    .failures
                    .push((dir.clone(), format!("symlink_metadata: {e}")));
                continue;
            }
        };
        if metadata_is_reparse(&metadata) {
            // По ссылке не идём и DACL цели не меняем. Для secret-путей это
            // не «пропущено», а явная неудача защиты: конфиг по такой ссылке
            // daemon обязан отвергнуть, а не молча использовать.
            if secret_subtree || is_secret_path(&dir) {
                report.failures.push((
                    dir.clone(),
                    "symlink/junction/reparse point в защищаемом дереве не обходится и не получает DACL"
                        .into(),
                ));
            } else {
                report.skipped_links += 1;
            }
            continue;
        }
        if !metadata.is_dir() {
            report
                .failures
                .push((dir.clone(), "ожидался каталог".into()));
            continue;
        }
        // Secret-поддерево никогда не получает обратно BU GRGX от общего
        // дерева. Владельца меняет только вызывающий с set_owner
        // (установщик): служба SYSTEM переустанавливает DACL, а созданные
        // ею secret-пути и так принадлежат SYSTEM; корень данных с BU GRGX
        // не даёт обычному пользователю заранее создать там свой каталог.
        let active = if secret_subtree {
            &secret_descriptor
        } else {
            &descriptor
        };
        match active.apply(&dir, set_owner) {
            Ok(()) => report.protected += 1,
            Err(e) => report.failures.push((dir.clone(), e)),
        }
        if depth >= MAX_DEPTH {
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                report
                    .failures
                    .push((dir.clone(), format!("read_dir: {e}")));
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let metadata = match std::fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(e) => {
                    report
                        .failures
                        .push((path, format!("symlink_metadata: {e}")));
                    continue;
                }
            };
            let child_secret = secret_subtree || is_secret_path(&path);
            if metadata_is_reparse(&metadata) {
                if child_secret {
                    report.failures.push((
                        path,
                        "symlink/junction/reparse point в защищаемом дереве не обходится и не получает DACL"
                            .into(),
                    ));
                } else {
                    report.skipped_links += 1;
                }
                continue;
            }
            if metadata.is_dir() {
                stack.push((path, depth + 1, child_secret));
            } else {
                let active = if child_secret {
                    &secret_descriptor
                } else {
                    &descriptor
                };
                match active.apply(&path, set_owner) {
                    Ok(()) => report.protected += 1,
                    Err(e) => report.failures.push((path, e)),
                }
            }
        }
    }
    Ok(report)
}

/// `true` для private-каталога Telegram-прокси, его конфига и tmp-файлов
/// атомарной записи этого конфига.
pub fn is_secret_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    name == TELEGRAM_PROXY_PRIVATE_DIR
        || name == TELEGRAM_PROXY_CONFIG_FILE
        || name.starts_with("telegram_proxy.json.tmp-")
}

/// Применяет secret-DACL (только SYSTEM и Administrators) к одному пути.
/// Используется для private-каталога и для временного файла до записи в
/// него секрета. Владелец здесь не меняется: daemon создаёт эти пути от
/// SYSTEM, а установщик при harden дерева ставит Administrators.
pub fn harden_secret_path(path: &Path) -> Result<(), String> {
    Descriptor::secret()?.apply(path, false)
}

/// Итог применения прав.
#[derive(Debug, Default)]
pub struct HardenReport {
    /// Сколько путей получили DACL.
    pub protected: usize,
    /// Symlink/junction, пропущенные без изменения.
    pub skipped_links: usize,
    /// Неудачи: путь и причина.
    pub failures: Vec<(PathBuf, String)>,
}

impl HardenReport {
    /// Короткое описание для журнала.
    pub fn summary(&self) -> String {
        format!(
            "protected={} links={} failed={}",
            self.protected,
            self.skipped_links,
            self.failures.len()
        )
    }
}

struct Descriptor(PSECURITY_DESCRIPTOR);

// SAFETY: дескриптор принадлежит LocalAlloc и освобождается один раз в Drop;
// структура не копируется между потоками (Send не реализуется вручную).
impl Descriptor {
    fn new() -> Result<Self, String> {
        Self::from_sddl(PRIVATE_TREE_SDDL)
    }

    fn secret() -> Result<Self, String> {
        Self::from_sddl(SECRET_SDDL)
    }

    fn from_sddl(sddl_text: &str) -> Result<Self, String> {
        let sddl = wide(sddl_text);
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl` — NUL-терминированная UTF-16 строка с временем жизни
        // дольше вызова; `descriptor` — валидный out-параметр.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .map_err(|e| format!("ConvertStringSecurityDescriptorToSecurityDescriptor: {e}"))?;
        Ok(Self(descriptor))
    }

    /// `set_owner` нужен при установке (администратор), чтобы владелец не мог
    /// переписать DACL. Служба SYSTEM переустанавливает только DACL: свои
    /// права `SYSTEM: Full` она выдала себе сама и WRITE_DAC у неё есть.
    fn apply(&self, path: &Path, set_owner: bool) -> Result<(), String> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata_is_reparse(&metadata) => {
                return Err(format!(
                    "{} является symlink/junction/reparse point; DACL по ссылке не применяется",
                    path.display()
                ));
            }
            Ok(_) => {}
            Err(e) => return Err(format!("проверка {}: {e}", path.display())),
        }
        let path = wide(path.as_os_str());
        let mut info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        if set_owner {
            info |= OWNER_SECURITY_INFORMATION;
        }
        // SAFETY: путь — валидная NUL-терминированная строка, дескриптор живёт
        // в `self` и освобождается только после последнего применения.
        let ok = unsafe { SetFileSecurityW(PCWSTR(path.as_ptr()), info, self.0) };
        if ok.as_bool() {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().to_string())
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: дескриптор получен из ConvertStringSecurityDescriptor...,
        // освобождается ровно один раз.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0.0)));
        }
    }
}

fn wide(value: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    value.as_ref().encode_wide().chain(Some(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_sddl_parses() {
        // Формат SDDL должен быть валиден на любой машине: иначе защита
        // каталогов молча не применяется.
        match Descriptor::new() {
            Ok(descriptor) => drop(descriptor),
            Err(error) => panic!("SDDL is invalid: {error}"),
        }
    }

    #[test]
    fn sddl_keeps_users_read_only() {
        assert!(PRIVATE_TREE_SDDL.starts_with("O:BA"));
        assert!(PRIVATE_TREE_SDDL.contains("D:P"));
        assert!(PRIVATE_TREE_SDDL.contains("GRGX;;;BU"));
        assert!(!PRIVATE_TREE_SDDL.contains("(A;OICI;FA;;;BU)"));
    }

    #[test]
    fn secret_sddl_has_no_builtin_users() {
        assert!(SECRET_SDDL.starts_with("O:BA"));
        assert!(SECRET_SDDL.contains("D:P"));
        assert!(SECRET_SDDL.contains("FA;;;SY"));
        assert!(SECRET_SDDL.contains("FA;;;BA"));
        assert!(!SECRET_SDDL.contains("BU"));
        match Descriptor::secret() {
            Ok(descriptor) => drop(descriptor),
            Err(error) => panic!("secret SDDL is invalid: {error}"),
        }
    }

    #[test]
    fn regular_file_opens_without_reparse_and_is_not_removed() {
        use std::io::Read as _;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "otd-security-regular-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.json");
        std::fs::write(&file, b"{}").unwrap();

        let mut opened = open_regular_file_no_reparse(&file).unwrap().unwrap();
        let mut text = String::new();
        opened.read_to_string(&mut text).unwrap();
        assert_eq!(text, "{}");
        assert!(!remove_reparse_point(&file).unwrap());
        assert!(file.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn secret_paths_are_recognized() {
        assert!(is_secret_path(Path::new(
            "C:\\ProgramData\\app\\telegram-proxy-private"
        )));
        assert!(is_secret_path(Path::new(
            "C:\\ProgramData\\app\\telegram-proxy-private\\telegram_proxy.json"
        )));
        assert!(is_secret_path(Path::new(
            "C:\\ProgramData\\app\\telegram_proxy.json.tmp-1-2-3"
        )));
        assert!(!is_secret_path(Path::new(
            "C:\\ProgramData\\app\\manifest.json"
        )));
    }
}
