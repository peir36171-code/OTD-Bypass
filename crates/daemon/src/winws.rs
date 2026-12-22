//! Управление жизненным циклом `winws2.exe`: запуск в Job Object, отслеживание смерти,
//! смена стратегии.
//!
//! Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) гарантирует: при аварийном
//! завершении daemon ядро Windows убьет дочерний `winws2.exe` и выгрузит драйвер,
//! исключая «зависшие» процессы.

use std::io::{BufRead, BufReader};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use shared::Strategy;

use crate::error::{DaemonError, Result};

use windows::Win32::Foundation::{CloseHandle, ERROR_BAD_LENGTH, ERROR_NO_MORE_FILES, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows::Win32::System::Threading::{
    GetProcessIdOfThread, OpenThread, ResumeThread, THREAD_QUERY_LIMITED_INFORMATION,
    THREAD_SUSPEND_RESUME,
};
use windows::core::{HRESULT, PCWSTR};

/// Флаг `CREATE_NO_WINDOW`: не показывать консольное окно `winws.exe`.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Флаг `CREATE_SUSPENDED`: процесс не выполняет код, пока не попадёт в Job Object.
const CREATE_SUSPENDED: u32 = 0x0000_0004;

/// RAII-хендл Job Object: закрытие хендла убивает дочерние процессы.
struct JobGuard(HANDLE);

impl Drop for JobGuard {
    fn drop(&mut self) {
        // SAFETY: Drop выполняется один раз; CloseHandle корректен для валидного хендла,
        // результат можно игнорировать — KILL_ON_JOB_CLOSE применяется самим ядром.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Запущенный `winws2.exe` вместе с Job Object.
pub struct WinwsProcess {
    child: Child,
    /// RAII Job Object: закрытие хендла убивает winws2.exe и его потомков.
    /// Option нужен, чтобы закрыть job до join потока stderr.
    job: Option<JobGuard>,
    strategy_id: String,
    /// Поток, дренирующий stderr winws2 в журнал daemon. Без него причина
    /// «exited early» терялась, а заполненный pipe мог заблокировать winws2.
    stderr_thread: Option<JoinHandle<()>>,
    /// Поток, дренирующий stdout winws2: ищет сигнал готовности захвата.
    stdout_thread: Option<JoinHandle<()>>,
    /// winws2 сообщил `windivert initialized. capture is started.`
    ready: Arc<AtomicBool>,
    /// Смерть процесса уже подтверждена: повторный shutdown из Drop не должен
    /// заново ждать дедлайны.
    shutdown_complete: bool,
}

// SAFETY: владение процессом и Job Object не разделяется между потоками;
// HANDLE — сырой указатель, но доступ сериализован владением WinwsProcess,
// а Win32-функции для хендлов потокобезопасны.
unsafe impl Send for WinwsProcess {}

/// PID всех запущенных `winws2.exe`/`winws.exe` в системе.
///
/// Тестер стратегий обязан отказаться от измерения, если чужой экземпляр
/// уже захватывает трафик: его широкий фильтр обработает пробы всех
/// стратегий и даст ложно одинаковый счёт, который не исправит даже
/// последовательный перепровер.
pub fn running_winws_pids() -> Result<Vec<u32>> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

    let mut system =
        System::new().map_err(|e| DaemonError::Winws(format!("process scan failed: {e}")))?;
    let refresh = ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet);
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
    let mut pids: Vec<u32> = system
        .processes()
        .values()
        .filter_map(|process| {
            let name = process.name().to_string_lossy().into_owned();
            if name.eq_ignore_ascii_case("winws2.exe") || name.eq_ignore_ascii_case("winws.exe") {
                Some(process.pid().as_u32())
            } else {
                None
            }
        })
        .collect();
    pids.sort_unstable();
    Ok(pids)
}

/// Ожидание завершения дочернего процесса с жёстким дедлайном.
fn wait_child_with_deadline(child: &mut Child, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(None) => {
                return Err(DaemonError::Winws(format!(
                    "winws2 did not exit within {}s after kill",
                    timeout.as_secs()
                )));
            }
            Err(e) => return Err(DaemonError::Winws(format!("wait after kill: {e}"))),
        }
    }
}

impl WinwsProcess {
    /// Запускает `winws2.exe` с аргументами стратегии внутри Job Object.
    ///
    /// Плейсхолдеры `{BIN}`, `{LISTS}` и `{LUA}` в аргументах заменяются на реальные
    /// пути каталогов zapret в ProgramData.
    pub fn spawn(strategy: &Strategy) -> Result<Self> {
        Self::spawn_inner(strategy)
    }

    /// Отдельным коротким запуском просит winws2 сохранить итоговый фильтр.
    ///
    /// `--wf-save` нельзя добавлять в боевой запуск: winws2 записывает файл и
    /// сразу завершается. Здесь это именно то, что нужно, — проверка до проб,
    /// что конструктор действительно включил изоляцию в итоговый фильтр.
    pub fn save_filter(strategy: &Strategy, path: &Path) -> Result<String> {
        let exe = crate::paths::winws_path()?;
        let mut args = resolve_placeholders(
            &strategy.args,
            &crate::paths::zapret_bin_dir()?,
            &crate::paths::lists_dir()?,
            &crate::paths::lua_dir()?,
        );
        // Глобальная опция фильтра должна стоять до шаблонов и профилей:
        // пресет заканчивается на --new, и опция в конце попала бы не туда.
        args.insert(0, format!("--wf-save={}", path.display()));
        // stderr пишем в файл, а не в pipe: зависший процесс нельзя ждать
        // через Command::output(), а pipe без читателя мог бы его заблокировать.
        let stderr_path = path.with_extension("stderr.txt");
        // create_new: заранее подброшенный файл или symlink не должен
        // truncat-иться и не должен подменять доказательство фильтра.
        let stderr_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stderr_path)
            .map_err(|e| {
                DaemonError::Winws(format!("wf-save stderr {}: {e}", stderr_path.display()))
            })?;
        let job = create_kill_on_close_job()?;
        let mut cmd = Command::new(&exe);
        cmd.current_dir(
            exe.parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".")),
        )
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| DaemonError::Winws(format!("wf-save spawn {}: {e}", exe.display())))?;
        // Процесс создан приостановленным: сначала Job Object, только потом
        // resume. Потомки до назначения job появиться не могут.
        if let Err(e) =
            assign_suspended_to_job(&child, &job).and_then(|()| resume_suspended_child(&child))
        {
            let _ = child.kill();
            let _ = wait_child_with_deadline(&mut child, Duration::from_secs(2));
            drop(job);
            let _ = std::fs::remove_file(&stderr_path);
            return Err(e);
        }
        // Жёсткий дедлайн: зависший preflight не должен вешать тест и отмену.
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = wait_child_with_deadline(&mut child, Duration::from_secs(2));
                    drop(job);
                    let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
                    let _ = std::fs::remove_file(&stderr_path);
                    return Err(DaemonError::Winws(format!(
                        "wf-save timed out after 5s: {}",
                        stderr.trim()
                    )));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = wait_child_with_deadline(&mut child, Duration::from_secs(2));
                    drop(job);
                    let _ = std::fs::remove_file(&stderr_path);
                    return Err(DaemonError::Winws(format!("wf-save wait: {e}")));
                }
            }
        };
        drop(job);
        let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        let _ = std::fs::remove_file(&stderr_path);
        if !status.success() {
            return Err(DaemonError::Winws(format!(
                "wf-save exited with {status}: {}",
                stderr.trim()
            )));
        }
        std::fs::read_to_string(path)
            .map_err(|e| DaemonError::Winws(format!("wf-save read {}: {e}", path.display())))
    }

    fn spawn_inner(strategy: &Strategy) -> Result<Self> {
        let exe = crate::paths::winws_path()?;
        let bin_dir = crate::paths::zapret_bin_dir()?;
        let lists_dir = crate::paths::lists_dir()?;
        let lua_dir = crate::paths::lua_dir()?;

        let args = resolve_placeholders(&strategy.args, &bin_dir, &lists_dir, &lua_dir);

        // Job Object создаем до spawn: если он не создастся, процесс не запустится.
        let job = create_kill_on_close_job()?;

        let mut cmd = Command::new(&exe);
        cmd.current_dir(
            exe.parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".")),
        )
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
        }

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => return Err(DaemonError::Winws(format!("spawn {}: {e}", exe.display()))),
        };

        // Процесс создан приостановленным и ещё не выполнял код: назначаем
        // Job Object до resume, чтобы потомки не ушли из-под kill-on-close.
        if let Err(e) = assign_suspended_to_job(&child, &job) {
            let _ = child.kill();
            let _ = wait_child_with_deadline(&mut child, Duration::from_secs(2));
            drop(job);
            return Err(e);
        }

        let ready = Arc::new(AtomicBool::new(false));
        let ready_flag = Arc::clone(&ready);
        let stdout_thread = child.stdout.take().map(|stdout| {
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines() {
                    match line {
                        Ok(line) => {
                            if line.contains("windivert initialized")
                                && line.contains("capture is started")
                            {
                                ready_flag.store(true, Ordering::Release);
                            }
                            if !line.trim().is_empty() {
                                tracing::info!(target: "winws2", "{line}");
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
        });

        let stderr_thread = child.stderr.take().map(|stderr| {
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines() {
                    match line {
                        Ok(line) if !line.trim().is_empty() => {
                            tracing::warn!(target: "winws2", "{line}");
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            })
        });

        // Читатель stderr уже запущен, процесс всё ещё в Job Object и только
        // теперь получает право выполнять код.
        if let Err(e) = resume_suspended_child(&child) {
            let _ = child.kill();
            let _ = wait_child_with_deadline(&mut child, Duration::from_secs(2));
            drop(job);
            return Err(e);
        }

        Ok(Self {
            child,
            job: Some(job),
            strategy_id: strategy.id.clone(),
            stderr_thread,
            stdout_thread,
            ready,
            shutdown_complete: false,
        })
    }

    /// Идентификатор стратегии, на которой работает процесс.
    pub fn strategy(&self) -> &str {
        &self.strategy_id
    }

    /// PID `winws2.exe`.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Подтвердил ли winws2 старт захвата WinDivert сигналом в stdout.
    ///
    /// Сигнал может не дойти из-за буферизации pipe, поэтому отсутствие
    /// сигнала само по себе не ошибка: вызывающий код ждёт его ограниченное
    /// время и дальше полагается на живость процесса, честно логируя fallback.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Завершился ли процесс (без блокировки).
    pub fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>> {
        self.child
            .try_wait()
            .map_err(|e| DaemonError::Winws(e.to_string()))
    }

    /// Остановка процесса с жёсткими дедлайнами.
    ///
    /// Обычный `wait`/`join` без таймаута мог навсегда повесить отмену теста
    /// и диспетчер daemon, если процесс или потомок с унаследованным stderr
    /// pipe не завершался. После первого дедлайна закрываем Job Object:
    /// ядро убивает весь job, затем даём короткое время на подтверждение.
    pub fn kill(&mut self) -> Result<()> {
        if !self.shutdown_complete {
            return self.shutdown();
        }
        // Первая попытка не подтвердила смерть и закрыла job: повторная
        // остановка обязана перепроверить процесс, а не вернуть ложный Ok.
        match self.try_wait()? {
            Some(_) => Ok(()),
            None => {
                let _ = self.child.kill();
                self.wait_with_deadline(Duration::from_secs(2))
            }
        }
    }

    fn shutdown(&mut self) -> Result<()> {
        if self.shutdown_complete {
            return Ok(());
        }
        // Если процесс уже завершился, kill может вернуть ошибку — это не проблема.
        let _ = self.child.kill();
        let mut result = self.wait_with_deadline(Duration::from_secs(5));
        if result.is_err() {
            drop(self.job.take());
            result = self.wait_with_deadline(Duration::from_secs(2));
        }
        // Job закрываем до join: потомок, унаследовавший stderr pipe, будет
        // убит ядром и не сможет навсегда удержать поток чтения.
        drop(self.job.take());
        for thread in [self.stderr_thread.take(), self.stdout_thread.take()]
            .into_iter()
            .flatten()
        {
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = thread.join();
                let _ = done_tx.send(());
            });
            if done_rx.recv_timeout(Duration::from_secs(2)).is_err() {
                tracing::warn!(
                    strategy = self.strategy_id.as_str(),
                    "winws2 output thread did not finish within 2s"
                );
            }
        }
        // Повторный shutdown из Drop не должен заново ждать те же дедлайны,
        // даже если первая попытка не подтвердила смерть процесса.
        self.shutdown_complete = true;
        result
    }

    fn wait_with_deadline(&mut self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return Ok(()),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Ok(None) => {
                    return Err(DaemonError::Winws(format!(
                        "winws2 did not exit within {}s after kill",
                        timeout.as_secs()
                    )));
                }
                Err(e) => {
                    return Err(DaemonError::Winws(format!("wait after kill: {e}")));
                }
            }
        }
    }
}

impl Drop for WinwsProcess {
    fn drop(&mut self) {
        // Drop может случиться на Tokio worker при abort/panic future:
        // не ждём здесь дедлайны shutdown. Kill + закрытие Job Object
        // неблокирующие, а подтверждение смерти делают обычные stop-пути
        // и последующий scan winws2.
        let _ = self.child.kill();
        drop(self.job.take());
        let _ = self.stderr_thread.take();
        let _ = self.stdout_thread.take();
    }
}

/// Возвращает путь с завершающим разделителем: плейсхолдеры в манифесте
/// подставляются сразу перед именем файла (`{BIN}file.bin`).
fn with_trailing_separator(path: &Path) -> String {
    let mut value = path.to_string_lossy().into_owned();
    if !value.ends_with(std::path::MAIN_SEPARATOR) {
        value.push(std::path::MAIN_SEPARATOR);
    }
    value
}

/// Подставляет реальные каталоги вместо `{BIN}`, `{LISTS}` и `{LUA}` в аргументах.
fn resolve_placeholders(
    args: &[String],
    bin_dir: &Path,
    lists_dir: &Path,
    lua_dir: &Path,
) -> Vec<String> {
    let bin = with_trailing_separator(bin_dir);
    let lists = with_trailing_separator(lists_dir);
    let lua = with_trailing_separator(lua_dir);
    args.iter()
        .map(|arg| {
            arg.replace("{BIN}", &bin)
                .replace("{LISTS}", &lists)
                .replace("{LUA}", &lua)
        })
        .collect()
}

/// Создает анонимный Job Object с `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
fn create_kill_on_close_job() -> Result<JobGuard> {
    // SAFETY: оборачиваем хендл в JobGuard сразу после создания — даже если
    // SetInformationJobObject упадёт, хендл будет закрыт. Для самого вызова
    // job.0 — валидный хендл, принадлежащий JobGuard и живой до конца блока;
    // info полностью инициализирована, живёт до возврата вызова, её указатель
    // выровнен по типу JOBOBJECT_EXTENDED_LIMIT_INFORMATION, а размер передан
    // ровно size_of этого типа. Null-имя создаёт анонимный Job Object.
    unsafe {
        let raw = CreateJobObjectW(None, PCWSTR::null())
            .map_err(|e| DaemonError::Windows(format!("CreateJobObjectW: {e}")))?;
        let job = JobGuard(raw);

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .map_err(|e| DaemonError::Windows(format!("SetInformationJobObject: {e}")))?;

        Ok(job)
    }
}

/// RAII-хендл Windows, закрываемый ровно один раз.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: OwnedHandle владеет хендлом и закрывает его ровно один раз.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Единственный поток приостановленного процесса.
///
/// ToolHelp не помечает главный поток, поэтому полагаемся на инвариант
/// `CREATE_SUSPENDED`: до resume у процесса ровно один начальный поток.
/// Ноль или несколько потоков — ошибка, а не повод гадать по TID.
fn sole_thread_id(pid: u32) -> Result<u32> {
    let snapshot = {
        let mut retries = 0;
        loop {
            // SAFETY: TH32CS_SNAPTHREAD не требует указателей; PID для этого
            // флага игнорируется, snapshot содержит потоки всей системы.
            match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) } {
                Ok(handle) => break OwnedHandle(handle),
                Err(e) if e.code() == HRESULT::from_win32(ERROR_BAD_LENGTH.0) && retries < 10 => {
                    retries += 1;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    return Err(DaemonError::Windows(format!(
                        "CreateToolhelp32Snapshot: {e}"
                    )));
                }
            }
        }
    };

    let mut entry = THREADENTRY32 {
        dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    // SAFETY: snapshot валиден, entry инициализирована и dwSize установлен.
    unsafe { Thread32First(snapshot.0, &mut entry) }
        .map_err(|e| DaemonError::Windows(format!("Thread32First: {e}")))?;

    let mut found = None;
    loop {
        if entry.th32OwnerProcessID == pid && found.replace(entry.th32ThreadID).is_some() {
            return Err(DaemonError::Windows(format!(
                "suspended process {pid} has multiple threads"
            )));
        }
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        // SAFETY: snapshot и entry остаются валидными на время вызова.
        match unsafe { Thread32Next(snapshot.0, &mut entry) } {
            Ok(()) => {}
            Err(e) if e.code() == HRESULT::from_win32(ERROR_NO_MORE_FILES.0) => break,
            Err(e) => return Err(DaemonError::Windows(format!("Thread32Next: {e}"))),
        }
    }

    found
        .ok_or_else(|| DaemonError::Windows(format!("no thread found for suspended process {pid}")))
}

/// Назначает приостановленный процесс в Job Object.
fn assign_suspended_to_job(child: &Child, job: &JobGuard) -> Result<()> {
    // SAFETY: хендл дочернего процесса валиден, пока не закрыт Child;
    // AssignProcessToJobObject не забирает владение хендлами.
    unsafe { AssignProcessToJobObject(job.0, HANDLE(child.as_raw_handle())) }
        .map_err(|e| DaemonError::Windows(format!("AssignProcessToJobObject: {e}")))
}

/// Возобновляет единственный поток процесса, созданного с `CREATE_SUSPENDED`.
fn resume_suspended_child(child: &Child) -> Result<()> {
    let tid = sole_thread_id(child.id())?;
    // SAFETY: tid получен из snapshot; запрашиваем только suspend/resume и
    // проверку владельца, хендл не наследуется.
    let thread = OwnedHandle(
        unsafe {
            OpenThread(
                THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                false,
                tid,
            )
        }
        .map_err(|e| DaemonError::Windows(format!("OpenThread({tid}): {e}")))?,
    );
    // SAFETY: thread — валидный хендл с THREAD_QUERY_LIMITED_INFORMATION.
    let owner = unsafe { GetProcessIdOfThread(thread.0) };
    if owner != child.id() {
        return Err(DaemonError::Windows(format!(
            "thread {tid} belongs to process {owner}, expected {}",
            child.id()
        )));
    }
    // SAFETY: thread — валидный хендл с THREAD_SUSPEND_RESUME.
    let previous = unsafe { ResumeThread(thread.0) };
    match previous {
        // ResumeThread возвращает предыдущий suspend count: 1 — снята
        // единственная приостановка CREATE_SUSPENDED и поток запущен;
        // 0 — поток к моменту вызова уже не был приостановлен.
        0 | 1 => Ok(()),
        u32::MAX => Err(DaemonError::Windows(format!(
            "ResumeThread({tid}): {}",
            windows::core::Error::from_thread()
        ))),
        // Чужие suspend не снимаем: процесс останется приостановленным, и
        // вызывающий честно убьёт его как неудавшийся старт.
        other => Err(DaemonError::Windows(format!(
            "thread {tid} has unexpected suspend count {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_object_created() {
        // Job Object создается без прав администратора — проверяем, что не паникует.
        let job = create_kill_on_close_job();
        assert!(job.is_ok(), "CreateJobObjectW failed");
    }

    #[test]
    fn placeholders_include_trailing_separator() {
        let args = vec![
            "--hostlist={LISTS}list-general.txt".to_string(),
            "--lua-init=@{LUA}zapret-lib.lua".to_string(),
            "--blob=quic_google:@{BIN}quic.bin".to_string(),
        ];
        let resolved = resolve_placeholders(
            &args,
            Path::new(r"C:\zapret\bin"),
            Path::new(r"C:\zapret\lists"),
            Path::new(r"C:\zapret\lua"),
        );
        assert_eq!(
            resolved,
            vec![
                r"--hostlist=C:\zapret\lists\list-general.txt".to_string(),
                r"--lua-init=@C:\zapret\lua\zapret-lib.lua".to_string(),
                r"--blob=quic_google:@C:\zapret\bin\quic.bin".to_string(),
            ]
        );

        let already_terminated = resolve_placeholders(
            &args,
            Path::new(r"C:\zapret\bin\"),
            Path::new(r"C:\zapret\lists\"),
            Path::new(r"C:\zapret\lua\"),
        );
        assert_eq!(already_terminated, resolved);
    }
}
