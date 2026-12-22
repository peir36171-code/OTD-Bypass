//! Пользовательские списки доменов для обхода.
//!
//! Сниффер находит только корневые домена из SNI, поэтому всё, что попадает
//! в `list-general-user.txt`, дополнительно валидируется. Изменение всегда
//! проходит двухфазно: `preview` показывает план, `apply` записывает файлы
//! и возвращает идентификатор резервной копии для `rollback`.
//!
//! Файлы в ProgramData пишутся от имени SYSTEM: используется уникальный tmp
//! и `rename`, без окна, когда целевого файла нет.

use std::collections::BTreeSet;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use shared::{DomainChangePlan, DomainSkip, MAX_DOMAIN_CHANGE_DOMAINS, UserListKind};

use crate::atomic_write;
use crate::error::{DaemonError, Result};
use crate::paths;

/// Имя пользовательского списка обхода.
pub const GENERAL_LIST: &str = "list-general-user.txt";
/// Имя пользовательского списка исключений.
pub const EXCLUDE_LIST: &str = "list-exclude-user.txt";
/// Предельный размер одного списка.
pub const MAX_LIST_BYTES: u64 = 1024 * 1024;
/// Предельное число строк в списке.
pub const MAX_LINES: usize = 10_000;
/// Предельная длина строки.
pub const MAX_LINE_BYTES: usize = 256;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Атрибут Windows `FILE_ATTRIBUTE_REPARSE_POINT`: каталог списков не должен быть junction/симлинком.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Резервная копия двух user-листов до изменения.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backup {
    /// Идентификатор, возвращаемый GUI.
    pub id: String,
    /// Исходные байты `list-general-user.txt`.
    pub general: Option<Vec<u8>>,
    /// Исходные байты `list-exclude-user.txt`.
    pub exclude: Option<Vec<u8>>,
}

/// Результат применения: что реально записано и как откатить.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// Домены, реально добавленные в general-user (могут отличаться от плана).
    pub added: Vec<String>,
    /// Резервная копия для отката.
    pub backup: Backup,
}

/// Путь к пользовательскому списку обхода.
pub fn general_path() -> Result<PathBuf> {
    Ok(paths::lists_dir()?.join(GENERAL_LIST))
}

/// Путь к пользовательскому списку исключений.
pub fn exclude_path() -> Result<PathBuf> {
    Ok(paths::lists_dir()?.join(EXCLUDE_LIST))
}

/// Путь к одному из редактируемых пользовательских списков.
pub fn list_path(kind: UserListKind) -> Result<PathBuf> {
    match kind {
        UserListKind::General => general_path(),
        UserListKind::Exclude => exclude_path(),
    }
}

/// Результат точечной правки: что записано и как это откатить.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawChange {
    /// Изменились ли файлы на диске.
    pub changed: bool,
    /// Сколько доменов/строк затронуто.
    pub count: usize,
    /// Идентификатор бэкапа для `rollback`.
    pub backup_id: Option<String>,
}

/// Отвергает junction/симлинк в любом компоненте пути: служба пишет от SYSTEM.
///
/// `symlink_metadata` не разыменовывает reparse point — в отличие от `metadata`.
pub(crate) fn ensure_safe_dir(path: &Path) -> Result<()> {
    // Сам целевой файл тоже проверяем: каталог может быть безопасным, а файл
    // внутри — подменён симлинком на системный. Отсутствующий файл — норма.
    for component in path.ancestors() {
        if component.as_os_str().is_empty() {
            continue;
        }
        match std::fs::symlink_metadata(component) {
            Ok(meta) if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                return Err(DaemonError::Domain(format!(
                    "path component is a reparse point: {}",
                    component.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && component == path => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Проверяет имя домена, пришедшее из сетевого трафика или от пользователя.
///
/// Ссылку вида `https://www.site.ru:443/path` приводим к хосту `www.site.ru`.
/// Дальше разрешены только обычные DNS-имена в нижнем регистре: никаких
/// wildcard, IP-адресов и управляющих символов.
pub fn validate_domain(raw: &str) -> std::result::Result<String, String> {
    let mut domain = raw.trim().to_ascii_lowercase();

    // Пользователь вставляет ссылку целиком: https://user:pass@WWW.Site.ru:443/path?q=1
    // В обход должен попасть хост, а не сама ссылка.
    if let Some((scheme, rest)) = domain.split_once("://") {
        if scheme.is_empty()
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err("некорректная ссылка".into());
        }
        domain = rest.to_string();
    }
    // Сначала отсекаем путь/query/fragment: `@` в пути (например,
    // /redirect@attacker.tld) не должен восприниматься как userinfo.
    let end = domain.find(['/', '?', '#', '\\']).unwrap_or(domain.len());
    domain.truncate(end);
    // userinfo отбрасываем только из authority; `rsplit_once` берёт последний '@'.
    if let Some((_, host)) = domain.rsplit_once('@') {
        domain = host.to_string();
    }
    // Порт после authority.
    let end = domain.find(':').unwrap_or(domain.len());
    domain.truncate(end);
    domain = domain.trim_matches('.').to_string();

    if domain.is_empty() {
        return Err("пустой домен".into());
    }
    if domain.len() > 253 {
        return Err("слишком длинное имя (более 253 символов)".into());
    }
    if domain.parse::<std::net::IpAddr>().is_ok() {
        return Err("IP-адрес, нужен домен".into());
    }
    if !domain
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err("допустимы только a-z, 0-9, дефис и точка".into());
    }

    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err("нужен домен второго уровня (с точкой)".into());
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err("некорректная метка домена".into());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("метка не может начинаться/заканчиваться дефисом".into());
        }
    }
    // TLD не может быть чисто числовым — это не DNS-имя, а IP-подобная строка.
    let tld = labels.last().unwrap_or(&"");
    if !tld.bytes().any(|b| b.is_ascii_lowercase()) {
        return Err("некорректная зона домена".into());
    }
    Ok(domain)
}

/// Читает список в нормализованный набор для поиска конфликтов.
fn read_entries(path: &Path) -> Result<BTreeSet<String>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(e.into()),
    };
    if bytes.len() as u64 > MAX_LIST_BYTES {
        return Err(DaemonError::Domain(format!(
            "{} exceeds size limit",
            path.display()
        )));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| DaemonError::Domain(format!("{} is not UTF-8", path.display())))?;
    let mut entries = BTreeSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if entries.len() >= MAX_LINES {
            return Err(DaemonError::Domain(format!(
                "{} exceeds line limit",
                path.display()
            )));
        }
        entries.insert(line.to_ascii_lowercase());
    }
    Ok(entries)
}

/// Учитывает zapret-синтаксис `^domain` при поиске уже добавленного домена.
fn contains_domain(entries: &BTreeSet<String>, domain: &str) -> bool {
    entries.contains(domain)
        || entries
            .iter()
            .any(|entry| entry.strip_prefix('^') == Some(domain))
}

fn unique_id(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{nanos}-{seq}", std::process::id())
}

/// Строит план записи, ничего не меняя на диске.
pub fn plan(domains: Vec<String>) -> Result<DomainChangePlan> {
    plan_in(domains, &general_path()?, &exclude_path()?)
}

fn plan_in(domains: Vec<String>, general: &Path, exclude: &Path) -> Result<DomainChangePlan> {
    ensure_safe_dir(general)?;
    ensure_safe_dir(exclude)?;
    let existing_general = read_entries(general)?;
    let existing_exclude = read_entries(exclude)?;

    let mut to_add = Vec::new();
    let mut to_remove_from_exclude = Vec::new();
    let mut skipped = Vec::new();
    let mut seen = BTreeSet::new();
    let mut too_many = 0usize;

    for raw in domains {
        let domain = match validate_domain(&raw) {
            Ok(domain) => domain,
            Err(detail) => {
                skipped.push(DomainSkip::Invalid {
                    domain: raw,
                    detail,
                });
                continue;
            }
        };
        if !seen.insert(domain.clone()) {
            continue;
        }
        if contains_domain(&existing_general, &domain) {
            skipped.push(DomainSkip::AlreadyAdded { domain });
            continue;
        }
        if to_add.len() >= MAX_DOMAIN_CHANGE_DOMAINS {
            too_many += 1;
            continue;
        }
        if contains_domain(&existing_exclude, &domain) {
            to_remove_from_exclude.push(domain.clone());
        }
        to_add.push(domain);
    }
    if too_many > 0 {
        skipped.push(DomainSkip::TooMany { count: too_many });
    }

    Ok(DomainChangePlan {
        token: unique_id("dc"),
        to_add,
        to_remove_from_exclude,
        skipped,
        warnings: Vec::new(),
    })
}

/// Читает состояние файла для отката. Отсутствие файла — нормальная ситуация.
fn snapshot(path: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Записывает пользовательский список, добавляя домены одной пачкой.
fn append_domains(path: &Path, domains: &[String]) -> Result<()> {
    let bytes = snapshot(path)?.unwrap_or_default();
    let mut text = String::from_utf8(bytes)
        .map_err(|_| DaemonError::Domain(format!("{} is not UTF-8", path.display())))?;
    let mut count = text.lines().count();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    for domain in domains {
        if domain.len() > MAX_LINE_BYTES {
            return Err(DaemonError::Domain(format!(
                "domain line too long: {domain}"
            )));
        }
        count += 1;
        if count > MAX_LINES {
            return Err(DaemonError::Domain(format!(
                "{} exceeds line limit",
                path.display()
            )));
        }
        text.push_str(domain);
        text.push('\n');
    }
    if text.len() as u64 > MAX_LIST_BYTES {
        return Err(DaemonError::Domain(format!(
            "{} exceeds size limit",
            path.display()
        )));
    }
    crate::atomic_write::write(path, text.as_bytes())
}

/// Удаляет домены из списка исключений, сохраняя остальные строки и комментарии.
fn remove_domains(path: &Path, domains: &[String]) -> Result<bool> {
    let Some(bytes) = snapshot(path)? else {
        return Ok(false);
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| DaemonError::Domain(format!("{} is not UTF-8", path.display())))?;
    let remove: BTreeSet<&str> = domains.iter().map(String::as_str).collect();
    let mut kept = String::new();
    let mut changed = false;
    for line in text.lines() {
        let trimmed = line.trim().to_ascii_lowercase();
        let matched = remove.contains(trimmed.as_str())
            || trimmed
                .strip_prefix('^')
                .is_some_and(|domain| remove.contains(domain));
        if matched {
            changed = true;
            continue;
        }
        kept.push_str(line);
        kept.push('\n');
    }
    if changed {
        crate::atomic_write::write(path, kept.as_bytes())?;
    }
    Ok(changed)
}

/// Проверяет, есть ли что удалять, не меняя файл: бэкап пишется до правки,
/// но холостые вызовы не должны создавать файлы на диске.
fn has_removals(path: &Path, domains: &[String]) -> Result<bool> {
    let Some(bytes) = snapshot(path)? else {
        return Ok(false);
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| DaemonError::Domain(format!("{} is not UTF-8", path.display())))?;
    let remove: BTreeSet<&str> = domains.iter().map(String::as_str).collect();
    Ok(text.lines().any(|line| {
        let trimmed = line.trim().to_ascii_lowercase();
        remove.contains(trimmed.as_str())
            || trimmed
                .strip_prefix('^')
                .is_some_and(|domain| remove.contains(domain))
    }))
}

/// Что сохраняем на диске, чтобы откат пережил перезапуск GUI/daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredBackup {
    backup: Backup,
    added: Vec<String>,
    /// Unix time в миллисекундах: сортировка бэкапов переживает рестарт.
    #[serde(default)]
    created_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

fn backup_dir() -> Result<PathBuf> {
    Ok(paths::data_dir()?.join("domain_backups"))
}

fn backup_file(id: &str) -> Result<PathBuf> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DaemonError::Domain("invalid backup id".into()));
    }
    Ok(backup_dir()?.join(format!("{id}.json")))
}

/// Сохраняет бэкап и список добавленных доменов для восстановления после рестарта.
pub fn save_backup(backup: &Backup, added: &[String]) -> Result<()> {
    let path = backup_file(&backup.id)?;
    std::fs::create_dir_all(path.parent().unwrap_or(path.as_path()))?;
    ensure_safe_dir(&path)?;
    let bytes = serde_json::to_vec_pretty(&StoredBackup {
        backup: backup.clone(),
        added: added.to_vec(),
        created_ms: now_ms(),
    })?;
    atomic_write::write(&path, &bytes)
}

/// Загружает сохранённые бэкапы (битые файлы пропускаем).
pub fn load_backups() -> Vec<(Backup, Vec<String>, u64)> {
    let Ok(dir) = backup_dir() else {
        return Vec::new();
    };
    // ensure_safe_dir проверяет parent переданного пути, поэтому подставляем
    // фиктивного ребёнка — так проверяется и сам каталог, и его предки.
    if ensure_safe_dir(&dir.join("probe")).is_err() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                return None;
            }
            let attrs = std::fs::symlink_metadata(&path).ok()?.file_attributes();
            if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return None;
            }
            let bytes = std::fs::read(path).ok()?;
            let stored: StoredBackup = serde_json::from_slice(&bytes).ok()?;
            if backup_file(&stored.backup.id).ok()? != entry.path() {
                return None;
            }
            Some((stored.backup, stored.added, stored.created_ms))
        })
        .collect()
}

/// Удаляет сохранённый бэкап после успешного отката.
pub fn delete_backup(id: &str) -> Result<()> {
    let path = backup_file(id)?;
    ensure_safe_dir(&path)?;
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Предельное число строк каждого списка, отдаваемого в GUI.
pub const MAX_PREVIEW_LINES: usize = 20_000;
/// Общий бюджет строк на один ответ: все файлы вместе.
pub const MAX_TOTAL_PREVIEW: usize = 50_000;

/// Читает все текстовые списки из `zapret\lists`.
///
/// Это именно те файлы, которые получает `winws.exe` через `--hostlist` и
/// `--ipset`, поэтому «Все домены в обходе» показывает реальную картину, а не
/// только пользовательский список. Только чтение: ничего не создаётся и не
/// меняется. Симлинки/junction в каталоге отвергаются.
pub fn zapret_lists() -> Result<Vec<shared::ZapretListFile>> {
    use std::io::Read;

    let dir = paths::lists_dir()?;
    ensure_safe_dir(&dir.join("probe"))?;
    let mut files = Vec::new();
    let mut budget = MAX_TOTAL_PREVIEW;
    // Сбойная запись (файл удалили между read_dir и open, гонка с atomic_write)
    // пропускается: диагностический вид не должен падать целиком.
    for entry in std::fs::read_dir(&dir)? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let is_txt = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"));
        if !is_txt {
            continue;
        }
        let Some(file) = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        // symlink_metadata не разыменовывает reparse point: файл-симлинк в
        // каталоге списков не должен отдавать содержимое чужого пути.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file()
            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || meta.len() > MAX_LIST_BYTES
        {
            continue;
        }
        let Ok(handle) = std::fs::File::open(&path) else {
            continue;
        };
        let mut raw = Vec::new();
        // Читаем с того же хендла и не больше лимита: meta.len() — лишь подсказка.
        let _ = handle.take(MAX_LIST_BYTES).read_to_end(&mut raw);
        let (entries, total) = parse_list(&raw, budget);
        budget = budget.saturating_sub(entries.len());
        files.push(shared::ZapretListFile {
            file,
            entries,
            total,
        });
    }
    files.sort_by_key(|list| list.file.to_ascii_lowercase());
    Ok(files)
}

/// Разбирает файл списка: непустые строки без пробелов по краям.
///
/// Возвращает (обрезанный по лимиту срез, полное число непустых строк).
/// Префикс `^` сохраняется: он означает точное совпадение, и GUI показывает
/// его как есть. `limit` — общий бюджет на весь ответ.
fn parse_list(raw: &[u8], limit: usize) -> (Vec<String>, usize) {
    let mut entries = Vec::new();
    let mut total = 0usize;
    for line in String::from_utf8_lossy(raw).lines() {
        let line = line.trim();
        // Комментарии в списках zapret не участвуют в фильтрации.
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        total += 1;
        if entries.len() < MAX_PREVIEW_LINES.min(limit) {
            entries.push(line.to_string());
        }
    }
    (entries, total)
}

/// Текущие домены пользовательского списка обхода (для отображения в GUI).
pub fn user_domains() -> Result<Vec<String>> {
    Ok(read_entries(&general_path()?)?.into_iter().collect())
}

/// Домены исключений для адаптивного микса.
///
/// Объединяет базовый `list-exclude.txt` и пользовательский
/// `list-exclude-user.txt`: именно пользовательский список отражает
/// отключение сервиса в GUI, поэтому отключённый Discord не должен
/// молча возвращаться в scoped-профили микса. Невалидные строки и
/// комментарии пропускаются, zapret-префиксы `^` и `*.` нормализуются.
pub fn excluded_domains_for_mix() -> Result<Vec<String>> {
    let exclude = exclude_path()?;
    let base = paths::lists_dir()?.join("list-exclude.txt");
    ensure_safe_dir(&exclude)?;
    ensure_safe_dir(&base)?;

    let mut domains = BTreeSet::new();
    for path in [&exclude, &base] {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => {
                if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                    || !metadata.is_file()
                {
                    return Err(DaemonError::Domain(format!(
                        "exclude list is not a regular file: {}",
                        path.display()
                    )));
                }
                if metadata.len() > MAX_LIST_BYTES {
                    return Err(DaemonError::Domain(format!(
                        "exclude list is too large: {}",
                        path.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        }
        let Some(bytes) = snapshot(path)? else {
            continue;
        };
        let text = String::from_utf8(bytes)
            .map_err(|_| DaemonError::Domain(format!("{} is not UTF-8", path.display())))?;
        for raw in text.lines() {
            if let Some(domain) = normalize_mix_domain(raw) {
                domains.insert(domain);
            }
        }
    }
    Ok(domains.into_iter().collect())
}

fn normalize_mix_domain(raw: &str) -> Option<String> {
    let mut domain = raw.trim().to_ascii_lowercase();
    if domain.is_empty() || domain.starts_with('#') {
        return None;
    }
    if let Some(stripped) = domain.strip_prefix('^') {
        domain = stripped.to_owned();
    }
    if let Some(stripped) = domain.strip_prefix("*.") {
        domain = stripped.to_owned();
    }
    if domain.len() > 253 || domain.starts_with('.') || domain.ends_with('.') {
        return None;
    }
    if domain.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    }) {
        return None;
    }
    Some(domain)
}

/// Итог включения/выключения сервиса.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceToggle {
    /// Домены, добавленные в `list-general-user.txt`.
    pub added: usize,
    /// Домены, отправленные в `list-exclude-user.txt`.
    pub excluded: usize,
    /// Исключения, снятые при включении.
    pub unexcluded: usize,
}

/// Включает или выключает сервис: набор его доменов.
///
/// Включение сначала добавляет домены, которых нет в базовых правилах, и
/// только потом снимает исключения — так не бывает окна, где домен и не в
/// обходе, и не исключён. Выключение сразу пишет исключения: они сильнее
/// базовых списков, поэтому действуют даже для доменов из `list-general.txt`.
pub fn set_service_enabled(domains: &[String], enabled: bool) -> Result<ServiceToggle> {
    set_service_enabled_in(
        domains,
        enabled,
        &general_path()?,
        &exclude_path()?,
        &paths::lists_dir()?.join("list-general.txt"),
    )
}

fn set_service_enabled_in(
    domains: &[String],
    enabled: bool,
    general: &Path,
    exclude: &Path,
    base_general: &Path,
) -> Result<ServiceToggle> {
    ensure_safe_dir(general)?;
    ensure_safe_dir(exclude)?;

    let mut wanted = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in domains {
        let domain = match validate_domain(raw) {
            Ok(domain) => domain,
            // Один битый домен не должен валить весь сервис: остальные рабочие.
            Err(_) => continue,
        };
        if seen.insert(domain.clone()) {
            wanted.push(domain);
        }
    }
    if wanted.is_empty() {
        return Err(DaemonError::Domain("no valid domains in service".into()));
    }

    let existing_general = read_entries(general)?;
    let existing_exclude = read_entries(exclude)?;
    let mut result = ServiceToggle::default();

    if enabled {
        let base = read_entries(base_general)?;
        let to_add: Vec<String> = wanted
            .iter()
            .filter(|domain| {
                !covered_by(&base, domain) && !contains_domain(&existing_general, domain)
            })
            .cloned()
            .collect();
        result.added = to_add.len();
        append_domains(general, &to_add)?;

        let to_unexclude: Vec<String> = wanted
            .iter()
            .filter(|domain| contains_domain(&existing_exclude, domain))
            .cloned()
            .collect();
        result.unexcluded = to_unexclude.len();
        remove_domains(exclude, &to_unexclude)?;
    } else {
        let to_exclude: Vec<String> = wanted
            .iter()
            .filter(|domain| !contains_domain(&existing_exclude, domain))
            .cloned()
            .collect();
        result.excluded = to_exclude.len();
        append_domains(exclude, &to_exclude)?;
    }

    Ok(result)
}

/// Покрыт ли домен списком: `^host` — точное совпадение, иначе хост и поддомены.
fn covered_by(entries: &BTreeSet<String>, domain: &str) -> bool {
    let domain = domain.to_lowercase();
    entries.iter().any(|entry| {
        let lower = entry.to_lowercase();
        match lower.strip_prefix('^') {
            Some(exact) => exact == domain,
            None => domain == lower || domain.ends_with(&format!(".{lower}")),
        }
    })
}

/// Применяет план: сначала снимает конфликтующие исключения, затем добавляет домены.
pub fn apply(plan: &DomainChangePlan) -> Result<Applied> {
    apply_in(plan, &general_path()?, &exclude_path()?)
}

fn apply_in(plan: &DomainChangePlan, general: &Path, exclude: &Path) -> Result<Applied> {
    ensure_safe_dir(general)?;
    ensure_safe_dir(exclude)?;
    let backup = Backup {
        id: unique_id("bk"),
        general: snapshot(general)?,
        exclude: snapshot(exclude)?,
    };

    // Повторная проверка на случай, пока пользователь смотрел на план.
    let existing_general = read_entries(general)?;
    let existing_exclude = read_entries(exclude)?;
    let mut added = Vec::new();
    let mut removed = Vec::new();
    for domain in &plan.to_add {
        if contains_domain(&existing_general, domain) {
            continue;
        }
        added.push(domain.clone());
        if contains_domain(&existing_exclude, domain) {
            removed.push(domain.clone());
        }
    }

    // Если вторая запись не удалась, возвращаем первый файл к исходному виду:
    // иначе GUI не получит backup_id и откат будет невозможен.
    remove_domains(exclude, &removed)?;
    if let Err(e) = append_domains(general, &added) {
        match restore(exclude, backup.exclude.as_deref()) {
            Ok(()) => {
                return Err(DaemonError::Domain(format!(
                    "domain list write failed, changes reverted: {e}"
                )));
            }
            Err(revert) => {
                return Err(DaemonError::Domain(format!(
                    "domain list write failed: {e}; exclude rollback failed: {revert}; backup id {}",
                    backup.id
                )));
            }
        }
    }
    Ok(Applied { added, backup })
}

/// Читает сырой текст одного пользовательского списка для редактора UI.
pub fn read_list(kind: UserListKind) -> Result<String> {
    let path = list_path(kind)?;
    ensure_safe_dir(&path)?;
    let bytes = match snapshot(&path)? {
        Some(bytes) => bytes,
        None => return Ok(String::new()),
    };
    String::from_utf8(bytes)
        .map_err(|_| DaemonError::Domain(format!("{} is not UTF-8", path.display())))
}

/// Собирает бэкап обоих user-листов перед точечной правкой.
fn fresh_backup() -> Result<Backup> {
    let general = general_path()?;
    let exclude = exclude_path()?;
    ensure_safe_dir(&general)?;
    ensure_safe_dir(&exclude)?;
    Ok(Backup {
        id: unique_id("bk"),
        general: snapshot(&general)?,
        exclude: snapshot(&exclude)?,
    })
}

/// Проверяет и нормализует текст списка: комментарии сохраняются, домены
/// валидируются и дедуплицируются, zapret-префикс `^` сохраняется.
fn normalized_list_text(content: &str) -> Result<(String, usize)> {
    let mut out = String::new();
    let mut seen = BTreeSet::new();
    let mut lines = 0usize;
    let mut count = 0usize;
    // Одинокий `\r` внутри строки `str::lines()` не разбивает: приводим все
    // переводы строк к единому виду до проверки содержимого.
    let normalized_newlines = content.replace('\r', "\n");
    for raw in normalized_newlines.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        lines += 1;
        if lines > MAX_LINES {
            return Err(DaemonError::Domain("слишком много строк в списке".into()));
        }
        if line.starts_with('#') {
            // Комментарий не попадает в argv, но лимиты и управляющие символы
            // обязаны соблюдаться и для него: файл читает служба от SYSTEM.
            if line.len() > MAX_LINE_BYTES || line.chars().any(char::is_control) {
                return Err(DaemonError::Domain(
                    "некорректная строка комментария".into(),
                ));
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let (prefix, value) = match line.strip_prefix('^') {
            Some(value) => ("^", value),
            None => ("", line),
        };
        if value.len() > MAX_LINE_BYTES {
            return Err(DaemonError::Domain(format!(
                "слишком длинная строка: {value}"
            )));
        }
        let domain = validate_domain(value).map_err(DaemonError::Domain)?;
        let normalized = format!("{prefix}{domain}");
        if !seen.insert(normalized.clone()) {
            continue;
        }
        out.push_str(&normalized);
        out.push('\n');
        count += 1;
    }
    if out.len() as u64 > MAX_LIST_BYTES {
        return Err(DaemonError::Domain("список слишком большой".into()));
    }
    Ok((out, count))
}

/// Полностью заменяет один пользовательский список проверенным текстом.
pub fn set_list(kind: UserListKind, content: &str) -> Result<RawChange> {
    let path = list_path(kind)?;
    ensure_safe_dir(&path)?;
    let (text, count) = normalized_list_text(content)?;
    let before = snapshot(&path)?;
    if before.as_deref() == Some(text.as_bytes()) {
        return Ok(RawChange {
            changed: false,
            count: 0,
            backup_id: None,
        });
    }
    let backup = fresh_backup()?;
    save_backup(&backup, &[])?;
    crate::atomic_write::write(&path, text.as_bytes())?;
    Ok(RawChange {
        changed: true,
        count,
        backup_id: Some(backup.id),
    })
}

/// Очищает один пользовательский список, сохраняя бэкап для отката.
pub fn clear_list(kind: UserListKind) -> Result<RawChange> {
    let path = list_path(kind)?;
    ensure_safe_dir(&path)?;
    let before = snapshot(&path)?;
    if before.as_deref().is_none_or(|bytes| bytes.is_empty()) {
        return Ok(RawChange {
            changed: false,
            count: 0,
            backup_id: None,
        });
    }
    let count = String::from_utf8_lossy(before.as_deref().unwrap_or_default())
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim().starts_with('#'))
        .count();
    let backup = fresh_backup()?;
    save_backup(&backup, &[])?;
    crate::atomic_write::write(&path, b"")?;
    Ok(RawChange {
        changed: true,
        count,
        backup_id: Some(backup.id),
    })
}

/// Удаляет конкретные домены из обоих пользовательских списков.
pub fn remove_user_domains(domains: &[String]) -> Result<RawChange> {
    if domains.is_empty() {
        return Ok(RawChange {
            changed: false,
            count: 0,
            backup_id: None,
        });
    }
    let mut valid = Vec::new();
    for raw in domains {
        if valid.len() >= MAX_DOMAIN_CHANGE_DOMAINS {
            break;
        }
        if let Ok(domain) = validate_domain(raw)
            && !valid.contains(&domain)
        {
            valid.push(domain);
        }
    }
    if valid.is_empty() {
        return Err(DaemonError::Domain(
            "не осталось ни одного корректного домена".into(),
        ));
    }
    let general = general_path()?;
    let exclude = exclude_path()?;
    ensure_safe_dir(&general)?;
    ensure_safe_dir(&exclude)?;
    let before_general = snapshot(&general)?;
    let before_exclude = snapshot(&exclude)?;
    if !has_removals(&general, &valid)? && !has_removals(&exclude, &valid)? {
        // Холостой вызов не должен оставлять файл бэкапа на диске.
        return Ok(RawChange {
            changed: false,
            count: 0,
            backup_id: None,
        });
    }
    // Снимки сделаны до изменений: бэкап отражает исходное состояние и нужен
    // для отката даже при сбое второй записи.
    let backup = Backup {
        id: unique_id("bk"),
        general: before_general.clone(),
        exclude: before_exclude.clone(),
    };
    save_backup(&backup, &[])?;
    remove_domains(&general, &valid)?;
    remove_domains(&exclude, &valid)?;
    let count = [before_general, before_exclude]
        .into_iter()
        .zip([snapshot(&general)?, snapshot(&exclude)?])
        .map(|(before, after)| {
            let lines = |bytes: Option<Vec<u8>>| {
                String::from_utf8_lossy(&bytes.unwrap_or_default())
                    .lines()
                    .count()
            };
            lines(before).saturating_sub(lines(after))
        })
        .sum();
    Ok(RawChange {
        changed: true,
        count,
        backup_id: Some(backup.id),
    })
}

/// Откатывает изменение по резервной копии.
pub fn rollback(backup: &Backup) -> Result<()> {
    rollback_in(backup, &general_path()?, &exclude_path()?)
}

fn rollback_in(backup: &Backup, general: &Path, exclude: &Path) -> Result<()> {
    ensure_safe_dir(general)?;
    ensure_safe_dir(exclude)?;
    let current_exclude = snapshot(exclude)?;
    restore(exclude, backup.exclude.as_deref())?;
    if let Err(e) = restore(general, backup.general.as_deref()) {
        match restore(exclude, current_exclude.as_deref()) {
            Ok(()) => {
                return Err(DaemonError::Domain(format!(
                    "rollback failed, changes reverted: {e}"
                )));
            }
            Err(revert) => {
                return Err(DaemonError::Domain(format!(
                    "rollback failed: {e}; exclude revert failed: {revert}"
                )));
            }
        }
    }
    Ok(())
}

fn restore(path: &Path, old: Option<&[u8]>) -> Result<()> {
    match old {
        Some(bytes) => crate::atomic_write::write(path, bytes),
        None => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_toggle_disables_and_enables_domains() {
        let (general, exclude) = temp_paths("toggle");
        let base = general.with_file_name("list-general.txt");
        std::fs::write(&base, "youtube.com\ndiscord.com\n").unwrap();
        std::fs::write(&general, "").unwrap();
        let domains = vec![
            "youtube.com".to_string(),
            "ytimg.com".to_string(),
            "discord.com".to_string(),
        ];

        // Выключение: все домены уходят в исключения, включая базовые.
        let off = set_service_enabled_in(&domains, false, &general, &exclude, &base).unwrap();
        assert_eq!(off.excluded, 3);
        assert_eq!(off.added, 0);
        let ex = read_entries(&exclude).unwrap();
        assert_eq!(ex.len(), 3);
        assert!(contains_domain(&ex, "youtube.com"));
        assert!(contains_domain(&ex, "ytimg.com"));

        // Включение: исключения снимаются, в user-лист добавляется только то,
        // чего нет в базовых правилах.
        let on = set_service_enabled_in(&domains, true, &general, &exclude, &base).unwrap();
        assert_eq!(on.unexcluded, 3);
        assert_eq!(on.added, 1);
        assert!(read_entries(&exclude).unwrap().is_empty());
        let user = read_entries(&general).unwrap();
        assert!(contains_domain(&user, "ytimg.com"));
        assert!(!contains_domain(&user, "youtube.com"));
    }

    #[test]
    fn covered_by_respects_exact_marker_and_subdomains() {
        let mut entries = BTreeSet::new();
        entries.insert("youtube.com".to_string());
        entries.insert("^dns.google".to_string());
        assert!(covered_by(&entries, "youtube.com"));
        assert!(covered_by(&entries, "www.youtube.com"));
        assert!(covered_by(&entries, "dns.google"));
        assert!(!covered_by(&entries, "www.dns.google"));
        assert!(!covered_by(&entries, "notyoutube.com"));
    }

    #[test]
    fn parses_list_lines_and_keeps_exact_markers() {
        let raw = b"discord.com\r\n\r\n  ^dns.google  \n# comment\nyoutube.com";
        let (entries, total) = parse_list(raw, MAX_TOTAL_PREVIEW);
        assert_eq!(total, 3);
        assert_eq!(
            entries,
            vec![
                "discord.com".to_string(),
                "^dns.google".to_string(),
                "youtube.com".to_string(),
            ]
        );
    }

    #[test]
    fn parse_list_counts_empty_file() {
        assert_eq!(parse_list(b"", MAX_TOTAL_PREVIEW), (Vec::new(), 0));
        assert_eq!(parse_list(b"\n \r\n", MAX_TOTAL_PREVIEW), (Vec::new(), 0));
    }

    fn temp_paths(name: &str) -> (PathBuf, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("otd-user-lists-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        (dir.join(GENERAL_LIST), dir.join(EXCLUDE_LIST))
    }

    #[test]
    fn validates_dns_names_only() {
        assert_eq!(
            validate_domain(" VIDEO.Example.COM ").unwrap(),
            "video.example.com"
        );
        assert_eq!(
            validate_domain("https://user:pass@WWW.Example.COM:443/path?q=1#f").unwrap(),
            "www.example.com"
        );
        assert_eq!(validate_domain("example.com:443").unwrap(), "example.com");
        // '@' в пути не должен подменять хост.
        assert_eq!(
            validate_domain("https://example.com/redirect@attacker.tld").unwrap(),
            "example.com"
        );
        assert!(validate_domain("127.0.0.1").is_err());
        assert!(validate_domain("https://127.0.0.1/").is_err());
        assert!(validate_domain("*.example.com").is_err());
        assert!(validate_domain("exa_mple.com").is_err());
        assert!(validate_domain("localhost").is_err());
        assert!(validate_domain("-bad.example.com").is_err());
        assert!(validate_domain("1.2").is_err());
    }

    #[test]
    fn plan_skips_duplicates_and_existing() {
        let (general, exclude) = temp_paths("plan");
        std::fs::write(&general, "^old.example.com\n# comment\n").unwrap();
        std::fs::write(&exclude, "blocked.example.com\n").unwrap();

        let plan = plan_in(
            vec![
                "OLD.EXAMPLE.COM".into(),
                "new.example.com".into(),
                "new.example.com".into(),
                "blocked.example.com".into(),
                "bad name".into(),
            ],
            &general,
            &exclude,
        )
        .unwrap();

        assert_eq!(plan.to_add, vec!["new.example.com", "blocked.example.com"]);
        assert_eq!(plan.to_remove_from_exclude, vec!["blocked.example.com"]);
        assert_eq!(plan.skipped.len(), 2);
        std::fs::remove_dir_all(general.parent().unwrap()).ok();
    }

    #[test]
    fn apply_and_rollback_restore_both_files() {
        let (general, exclude) = temp_paths("apply");
        std::fs::write(&general, "old.example.com\n").unwrap();
        std::fs::write(&exclude, "new.example.com\n").unwrap();
        let plan = plan_in(vec!["new.example.com".into()], &general, &exclude).unwrap();

        let applied = apply_in(&plan, &general, &exclude).unwrap();
        assert_eq!(applied.added, vec!["new.example.com"]);
        assert_eq!(
            std::fs::read_to_string(&general).unwrap(),
            "old.example.com\nnew.example.com\n"
        );
        assert_eq!(std::fs::read_to_string(&exclude).unwrap(), "");

        rollback_in(&applied.backup, &general, &exclude).unwrap();
        assert_eq!(
            std::fs::read_to_string(&general).unwrap(),
            "old.example.com\n"
        );
        assert_eq!(
            std::fs::read_to_string(&exclude).unwrap(),
            "new.example.com\n"
        );
        std::fs::remove_dir_all(general.parent().unwrap()).ok();
    }

    #[test]
    fn rollback_removes_new_files() {
        let (general, exclude) = temp_paths("rollback-new");
        let plan = plan_in(vec!["fresh.example.com".into()], &general, &exclude).unwrap();
        let applied = apply_in(&plan, &general, &exclude).unwrap();
        assert!(general.exists());

        rollback_in(&applied.backup, &general, &exclude).unwrap();
        assert!(!general.exists());
        assert!(!exclude.exists());
        std::fs::remove_dir_all(general.parent().unwrap()).ok();
    }
}
