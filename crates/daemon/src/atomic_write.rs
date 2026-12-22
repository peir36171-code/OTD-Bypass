//! Безопасная атомарная запись файлов в ProgramData от имени SYSTEM.
//!
//! Служба работает с высокими правами, поэтому предсказуемые `.tmp`-файлы
//! нельзя использовать: злоумышленник может подменить их символической
//! ссылкой. Имя tmp уникально, файл создаётся через `create_new`, а замена
//! целевого файла идёт через `rename` без окна, когда файла нет.

use std::io::{ErrorKind, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{DaemonError, Result};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Записывает `bytes` в `path` через уникальный tmp + rename.
pub fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    write_inner(path, bytes, false, true)
}

/// Как `write`, но для секретов: DACL только SYSTEM/Administrators ставится
/// на временный файл до того, как в него попадёт хоть один байт.
///
/// Порядок здесь и есть защита. Если сначала записать секрет, а потом
/// закрывать права, файл успевает побыть читаемым под наследованным DACL
/// каталога; если закрывать только каталог, повторный harden дерева или
/// ручная правка прав каталога снова открыли бы сам файл. `rename` сохраняет
/// DACL временного файла, поэтому целевой файл никогда не существует с
/// чужими правами. Ошибка установки прав — отказ записи, а не «записали как
/// получилось»: секрет под неизвестными правами хуже, чем незаписанный.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    write_inner(path, bytes, true, true)
}

/// Как `write_private` по проверкам reparse point, но без secret-DACL.
///
/// Нужна только внутренним тестам ремонта ссылки: в проде секрет всегда
/// пишется через `write_private`, иначе файл мог бы остаться читаемым.
pub(crate) fn write_checked_without_dacl(path: &Path, bytes: &[u8]) -> Result<()> {
    write_inner(path, bytes, true, false)
}

fn write_inner(path: &Path, bytes: &[u8], private: bool, harden_dacl: bool) -> Result<()> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| DaemonError::Io(std::io::Error::new(ErrorKind::InvalidInput, "bad path")))?;
    let parent = path
        .parent()
        .ok_or_else(|| DaemonError::Io(std::io::Error::new(ErrorKind::InvalidInput, "bad path")))?;
    // Для секрета родительский каталог обязан быть обычным каталогом, а не
    // junction/symlink: иначе tmp и rename писали бы в цель ссылки. Guard
    // держит каталог от переименования/удаления на время записи.
    let _parent_guard = if private {
        match shared::security::open_directory_no_reparse(parent) {
            Ok(Some(guard)) => Some(guard),
            Ok(None) => {
                return Err(DaemonError::TelegramProxy(format!(
                    "каталог файла секрета отсутствует: {}",
                    parent.display()
                )));
            }
            Err(e) => {
                return Err(DaemonError::TelegramProxy(format!(
                    "небезопасный каталог файла секрета: {e}"
                )));
            }
        }
    } else {
        None
    };
    if private {
        match std::fs::symlink_metadata(path) {
            Ok(metadata)
                if !shared::security::metadata_is_reparse(&metadata) && metadata.is_dir() =>
            {
                return Err(DaemonError::TelegramProxy(format!(
                    "файл секрета является каталогом: {}",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(
        "{file_name}.tmp-{}-{nanos}-{seq}",
        std::process::id()
    ));

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    if private {
        match file.metadata() {
            Ok(metadata) if shared::security::metadata_is_reparse(&metadata) => {
                drop(file);
                let _ = std::fs::remove_file(&tmp);
                return Err(DaemonError::TelegramProxy(
                    "временный файл секрета оказался ссылкой".to_string(),
                ));
            }
            Ok(_) => {}
            Err(e) => {
                drop(file);
                let _ = std::fs::remove_file(&tmp);
                return Err(e.into());
            }
        }
    }
    if private
        && harden_dacl
        && let Err(e) = shared::security::harden_secret_path(&tmp)
    {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(DaemonError::Sync(format!(
            "не удалось закрыть права файла секрета: {e}"
        )));
    }
    if let Err(e) = file
        .write_all(bytes)
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    drop(file);

    if private {
        // Повторная проверка перед rename: родитель не должен успеть стать
        // ссылкой, а целевой reparse point заменяется как сама ссылка, без
        // записи в её цель и без удаления цели.
        match shared::security::path_is_reparse_point(parent) {
            Ok(true) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(DaemonError::TelegramProxy(format!(
                    "каталог файла секрета является ссылкой: {}",
                    parent.display()
                )));
            }
            Ok(false) => {}
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(DaemonError::TelegramProxy(e));
            }
        }
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if shared::security::metadata_is_reparse(&metadata) => {
                match shared::security::remove_reparse_point(path) {
                    Ok(true) => {}
                    Ok(false) => {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(DaemonError::TelegramProxy(format!(
                            "файл секрета изменился во время записи: {}",
                            path.display()
                        )));
                    }
                    Err(e) => {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(DaemonError::TelegramProxy(format!(
                            "не удалось безопасно заменить ссылку файла секрета: {e}"
                        )));
                    }
                }
            }
            Ok(metadata) if metadata.is_dir() => {
                let _ = std::fs::remove_file(&tmp);
                return Err(DaemonError::TelegramProxy(format!(
                    "файл секрета является каталогом: {}",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(e.into());
            }
        }
    }

    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    if private {
        match std::fs::symlink_metadata(path) {
            Ok(metadata)
                if !shared::security::metadata_is_reparse(&metadata) && metadata.is_file() => {}
            Ok(_) => {
                return Err(DaemonError::TelegramProxy(format!(
                    "файл секрета после записи не является обычным файлом: {}",
                    path.display()
                )));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::symlink_dir;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("otd-atomic-{name}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn private_write_replaces_reparse_destination_without_touching_target() {
        let root = temp_dir("destination-link");
        let target = root.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("keep.txt"), b"keep").unwrap();
        let destination = root.join("config.json");
        if symlink_dir(&target, &destination).is_err() {
            let _ = std::fs::remove_dir_all(root);
            return;
        }

        write_inner(&destination, b"secret", true, false).unwrap();

        assert!(!shared::security::path_is_reparse_point(&destination).unwrap());
        assert_eq!(std::fs::read(&destination).unwrap(), b"secret");
        assert_eq!(std::fs::read(target.join("keep.txt")).unwrap(), b"keep");
        assert!(!target.join("config.json").exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn private_write_rejects_reparse_parent() {
        let root = temp_dir("parent-link");
        let target = root.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let parent = root.join("private");
        if symlink_dir(&target, &parent).is_err() {
            let _ = std::fs::remove_dir_all(root);
            return;
        }

        let result = write_inner(&parent.join("config.json"), b"secret", true, false);

        assert!(result.is_err());
        assert!(!target.join("config.json").exists());
        let _ = shared::security::remove_reparse_point(&parent);
        let _ = std::fs::remove_dir_all(root);
    }
}
