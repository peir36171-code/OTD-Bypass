//! Каталоги данных daemon: ProgramData для манифестов/списков, доставка zapret
//! из assets рядом с бинарником при первом запуске (bootstrap).

use std::path::{Path, PathBuf};

use crate::error::{DaemonError, Result};

/// Корень данных OTD-Bypass в ProgramData.
pub fn data_dir() -> Result<PathBuf> {
    let base = shared::windows_paths::program_data_dir().map_err(DaemonError::Windows)?;
    let dir = base.join("OTD Production").join("Zapret Frame");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Каталог с бинарниками zapret (`winws2.exe`, WinDivert.dll, *.bin).
pub fn zapret_bin_dir() -> Result<PathBuf> {
    let dir = data_dir()?.join("zapret").join("bin");
    if !dir.exists() {
        return Err(DaemonError::ZapretMissing(dir));
    }
    Ok(dir)
}

/// Каталог со списками доменов/IP (list-general.txt, ipset-all.txt, ...).
pub fn lists_dir() -> Result<PathBuf> {
    let dir = data_dir()?.join("zapret").join("lists");
    if !dir.exists() {
        return Err(DaemonError::ZapretMissing(dir));
    }
    Ok(dir)
}

/// Каталог с Lua-скриптами движка zapret2 (`zapret-lib.lua`, `zapret-antidpi.lua`, ...).
///
/// Скрипты грузятся через `--lua-init=@{LUA}...` и лежат отдельно от `bin`,
/// поэтому плейсхолдер `{LUA}` резолвится в этот каталог.
pub fn lua_dir() -> Result<PathBuf> {
    let dir = data_dir()?.join("zapret").join("lua");
    if !dir.exists() {
        return Err(DaemonError::ZapretMissing(dir));
    }
    Ok(dir)
}

/// Путь к `winws2.exe` (движок zapret2).
pub fn winws_path() -> Result<PathBuf> {
    let p = zapret_bin_dir()?.join("winws2.exe");
    if !p.exists() {
        return Err(DaemonError::ZapretMissing(p));
    }
    Ok(p)
}

/// Путь к файлу манифеста.
pub fn manifest_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("manifest.json"))
}

/// Путь к файлу подписи манифеста.
pub fn manifest_signature_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("manifest.sig"))
}

/// Каталог скачанных, но ещё не установленных релизов.
pub fn updates_dir() -> Result<PathBuf> {
    let dir = data_dir()?.join("updates");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Путь к файлу логов.
pub fn log_dir() -> Result<PathBuf> {
    let dir = data_dir()?.join("logs");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Bootstrap: копирует zapret (bin + lists) и манифест из `assets` рядом с
/// бинарником daemon в ProgramData, если их там еще нет.
///
/// Существующие файлы не перезаписываются: обновления приходят только через
/// подписанный updater. Функция блокирующая — вызывать из `spawn_blocking`.
pub fn bootstrap_from_assets() -> Result<()> {
    let exe = std::env::current_exe()?;
    let Some(exe_dir) = exe.parent().map(PathBuf::from) else {
        return Ok(());
    };
    let assets = exe_dir.join("assets");
    if !assets.exists() {
        tracing::debug!(assets = %assets.display(), "assets not found, skip bootstrap");
        return Ok(());
    }

    let data = data_dir()?;

    // manifest.json — обновляем, только если локальной копии нет или она не
    // подписана, а вкомпилированная в assets новее. Подписанный updater-ом
    // манифест (рядом есть manifest.sig) не трогаем.
    let manifest_src = assets.join("manifest.json");
    let manifest_dst = data.join("manifest.json");
    let manifest_sig = data.join("manifest.sig");
    // Ошибку manifest-а не считаем фатальной: наличия zapret/bin и списков
    // важнее, иначе первый запуск останется без winws.exe.
    if manifest_src.exists() && should_update_manifest(&manifest_src, &manifest_dst, &manifest_sig)?
    {
        // tmp + rename: обрыв записи не оставит обрезанный manifest.json, иначе
        // повторный запуск не обновит файл из-за проверки `!exists()`.
        let result = std::fs::read(&manifest_src)
            .map_err(crate::error::DaemonError::Io)
            .and_then(|bytes| crate::atomic_write::write(&manifest_dst, &bytes));
        match result {
            Ok(()) => tracing::info!(path = %manifest_dst.display(), "manifest bootstrapped"),
            Err(error) => {
                tracing::warn!(error = %error, "manifest bootstrap failed; using embedded rules")
            }
        }
    }

    // zapret/bin + zapret/lists — копируем только отсутствующие файлы.
    let zapret_src = assets.join("zapret");
    let zapret_dst = data.join("zapret");
    if zapret_src.exists() {
        copy_dir_missing(&zapret_src, &zapret_dst)?;
        tracing::info!(path = %zapret_dst.display(), "zapret bootstrapped");
    }

    Ok(())
}

/// Рекурсивное копирование каталога без перезаписи существующих файлов.
fn copy_dir_missing(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_missing(&entry.path(), &to)?;
        } else if !to.exists() {
            std::fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

fn should_update_manifest(src: &Path, dst: &Path, sig: &Path) -> Result<bool> {
    if !dst.exists() {
        return Ok(true);
    }
    if sig.exists() {
        return Ok(false);
    }
    let src_time = std::fs::metadata(src)?.modified().ok();
    let dst_time = std::fs::metadata(dst)?.modified().ok();
    Ok(matches!((src_time, dst_time), (Some(src), Some(dst)) if src > dst))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dir_is_absolute() {
        let dir = data_dir().unwrap();
        assert!(dir.is_absolute());
        assert!(dir.ends_with(r"OTD Production\Zapret Frame"));
    }

    #[test]
    fn bootstrap_without_assets_is_ok() {
        // В тестовом окружении assets рядом с бинарником нет — просто не падаем.
        assert!(bootstrap_from_assets().is_ok());
    }

    #[test]
    fn copy_missing_does_not_overwrite() {
        let base = std::env::temp_dir().join(format!("otd-paths-{}", std::process::id()));
        let src = base.join("src");
        let dst = base.join("dst");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(src.join("a.txt"), b"new").unwrap();
        std::fs::write(dst.join("a.txt"), b"old").unwrap();

        copy_dir_missing(&src, &dst).unwrap();
        assert_eq!(std::fs::read(dst.join("a.txt")).unwrap(), b"old");

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn manifest_updates_when_missing() {
        let base =
            std::env::temp_dir().join(format!("otd-manifest-missing-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let src = base.join("src.json");
        let dst = base.join("dst.json");
        let sig = base.join("dst.sig");
        std::fs::write(&src, b"{}").unwrap();

        assert!(should_update_manifest(&src, &dst, &sig).unwrap());

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn signed_manifest_is_kept() {
        let base = std::env::temp_dir().join(format!("otd-manifest-signed-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let src = base.join("src.json");
        let dst = base.join("dst.json");
        let sig = base.join("dst.sig");
        std::fs::write(&src, b"{\"version\":2}").unwrap();
        std::fs::write(&dst, b"{\"version\":1}").unwrap();
        std::fs::write(&sig, b"sig").unwrap();

        assert!(!should_update_manifest(&src, &dst, &sig).unwrap());

        std::fs::remove_dir_all(&base).ok();
    }
}
