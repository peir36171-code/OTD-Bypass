//! Системные каталоги Windows без доверия к окружению процесса.
//!
//! Env-переменные (`PROGRAMDATA`, `PATH`) наследуются от непроизвольного
//! пользователя при self-elevation, поэтому лаунчер, служба и GUI должны
//! получать пути через системные API.

use std::ffi::{OsString, c_void};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::SystemInformation::GetWindowsDirectoryW;
use windows::Win32::UI::Shell::FOLDERID_ProgramData;
use windows::core::GUID;

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(
        rfid: *const GUID,
        dwflags: u32,
        htoken: *mut c_void,
        ppszpath: *mut *mut u16,
    ) -> i32;
}

/// Возвращает путь `%ProgramData%` через Known Folders API.
/// Буфер освобождается и при ошибке, чтобы не течь память в elevated-процессе.
pub fn program_data_dir() -> Result<PathBuf, String> {
    let mut raw: *mut u16 = std::ptr::null_mut();
    // SAFETY: GUID статичен, out-указатель живёт до конца вызова.
    let hr =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, std::ptr::null_mut(), &mut raw) };

    let result = if hr >= 0 && !raw.is_null() {
        // SAFETY: shell32 вернул NUL-терминированную UTF-16 строку.
        let len = unsafe { (0..).take_while(|&index| *raw.add(index) != 0).count() };
        // SAFETY: указатель валиден для len элементов и живёт до CoTaskMemFree.
        let wide = unsafe { std::slice::from_raw_parts(raw, len) };
        Ok(PathBuf::from(OsString::from_wide(wide)))
    } else {
        Err(format!("SHGetKnownFolderPath: HRESULT {hr:#x}"))
    };

    // SAFETY: буфер выделен shell32; освобождаем в любом случае.
    unsafe { CoTaskMemFree(Some(raw.cast())) };
    result
}

/// Возвращает каталог установки Windows (не System32 — там нет explorer.exe).
pub fn windows_dir() -> Result<PathBuf, String> {
    let mut buffer = [0u16; 260];
    // SAFETY: буфер доступен для записи, длина передана корректно.
    let len = unsafe { GetWindowsDirectoryW(Some(&mut buffer)) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err("не удалось получить каталог Windows".into());
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..len])))
}

/// Включает автоперезапуск службы после падения: через 5, 15 и 60 секунд.
///
/// `sc.exe` берётся из системного каталога Windows, а не из `SystemRoot`
/// окружения: при self-elevation среда наследуется от непривилегированного
/// родителя, и подмена переменной дала бы запуск произвольного бинарника с
/// правами администратора. Ожидание ограничено 5 секундами, чтобы зависший
/// SCM не блокировал запуск лаунчера.
pub fn configure_service_recovery(service: &str) -> Result<(), String> {
    run_sc(&[
        "failure",
        service,
        "reset=",
        "86400",
        "actions=",
        "restart/5000/restart/15000/restart/60000",
    ])?;
    // Без failureflag SCM применяет действия только к «жёсткому» падению,
    // а не к выходу процесса с ненулевым кодом.
    run_sc(&["failureflag", service, "1"])
}

/// Запускает `sc.exe` с ограничением ожидания 5 секунд.
///
/// На таймауте и на любой ошибке ожидания процесс добивается, иначе в системе
/// остаётся висящий `sc.exe` с открытым хендлом.
fn run_sc(args: &[&str]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// Флаг `CreateProcess`: не показывать консольное окно `sc.exe`.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const TIMEOUT: Duration = Duration::from_secs(5);

    let sc = windows_dir()?.join("System32").join("sc.exe");
    let mut child = Command::new(sc)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("sc.exe spawn: {e}"))?;

    let deadline = Instant::now() + TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => return Err(format!("sc {:?} завершился: {status}", args[0])),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("sc {:?} не ответил за 5 секунд", args[0]));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("sc wait: {e}"));
            }
        }
    }
}
