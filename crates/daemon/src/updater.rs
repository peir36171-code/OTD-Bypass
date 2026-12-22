//! Безопасное автообновление: загрузка релизов и подписанных бандлов правил,
//! проверка подписи Ed25519, распаковка с whitelist имен и защитой от Path Traversal.
//!
//! Правила приходят только из GitHub Releases в виде подписанного бандла.
//! Доверенный ключ Ed25519 вкомпилирован в приложение, а не берется из
//! обновляемого манифеста — иначе подпись не дает гарантий.

use std::io::Read;
use std::os::windows::fs::MetadataExt;

use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

use shared::Manifest;
use shared::RulesBundleSummary;
use shared::rules_bundle::{
    RULES_BUNDLE_SIGNATURE_URL, RULES_BUNDLE_URL, RulesBundle, rules_version_is_newer,
};
use shared::update::{self, ReleaseManifest};

use crate::error::{DaemonError, Result};
use crate::paths;

/// Атрибут Windows `FILE_ATTRIBUTE_REPARSE_POINT`: подменяющий каталог/файл
/// не должен принимать запись от SYSTEM.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Белый список разрешенных файлов в архиве zapret.
pub const ZAPRET_WHITELIST: &[&str] = &[
    "winws2.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
    "cygwin1.dll",
];

/// Расширения файлов-паттернов (фейки для dpi-desync).
pub const ZAPRET_BIN_EXT: &str = "bin";

/// Максимальный суммарный размер распакованных файлов (защита от zip-бомбы).
pub const MAX_UNPACKED_BYTES: u64 = 64 * 1024 * 1024;
/// Максимальный размер одного файла.
pub const MAX_SINGLE_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Берёт override только если это HTTPS-ссылка на доверенный хост GitHub.
fn validated_override(name: &str, default: String) -> String {
    match std::env::var(name) {
        Ok(url) if update::validate_rules_asset_url(&url).is_ok() => url,
        Ok(url) => {
            tracing::warn!("{name}: ссылка отвергнута: {url}");
            default
        }
        Err(_) => default,
    }
}

/// Проверяет, разрешено ли имя файла из архива (whitelist + *.bin).
pub fn is_allowed_zip_name(name: &str) -> bool {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    if base.is_empty() {
        return false;
    }
    ZAPRET_WHITELIST.contains(&base) || base.to_ascii_lowercase().ends_with(".bin")
}

/// Скачивает байты по URL с таймаутом и ограничением размера.
async fn download(client: &reqwest::Client, url: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let resp = client
        .get(url)
        .timeout(std::time::Duration::from_secs(120))
        .send()
        .await
        .map_err(|e| DaemonError::Updater(format!("download {url}: {e}")))?;
    if !resp.status().is_success() {
        return Err(DaemonError::Updater(format!(
            "download {url}: HTTP {}",
            resp.status()
        )));
    }
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(DaemonError::Updater(format!(
            "download {url}: body too large ({len} bytes)"
        )));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| DaemonError::Updater(format!("read body {url}: {e}")))?;
    if bytes.len() > max_bytes {
        return Err(DaemonError::Updater(format!(
            "download {url}: body too large ({} bytes)",
            bytes.len()
        )));
    }
    Ok(bytes.to_vec())
}

/// Читает файл, если он есть; любая ошибка кроме «нет файла» — провал.
fn read_if_exists(path: &std::path::Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Восстанавливает прежнее состояние одного файла.
fn restore(
    path: &std::path::Path,
    old: Option<&[u8]>,
    write: &mut dyn FnMut(&Path, &[u8]) -> Result<()>,
) -> std::result::Result<(), String> {
    match old {
        Some(bytes) => write(path, bytes).map_err(|e| e.to_string()),
        None => std::fs::remove_file(path)
            .or_else(|e| match e.kind() {
                std::io::ErrorKind::NotFound => Ok(()),
                _ => Err(e),
            })
            .map_err(|e| e.to_string()),
    }
}

/// Откатывает все файлы установки в порядке записи и возвращает список проблем.
fn rollback_all(
    files: &[(std::path::PathBuf, Option<Vec<u8>>)],
    write: &mut dyn FnMut(&Path, &[u8]) -> Result<()>,
) -> Vec<String> {
    let mut problems = Vec::new();
    for (path, old) in files {
        if let Err(error) = restore(path, old.as_deref(), write) {
            problems.push(format!("{}: {error}", path.display()));
        }
    }
    problems
}

/// URL подписанного бандла правил (можно переопределить для тестов).
pub fn rules_bundle_url() -> String {
    validated_override("OTD_RULES_BUNDLE_URL", RULES_BUNDLE_URL.to_string())
}

/// URL подписи бандла правил.
pub fn rules_bundle_signature_url() -> String {
    validated_override(
        "OTD_RULES_BUNDLE_SIG_URL",
        RULES_BUNDLE_SIGNATURE_URL.to_string(),
    )
}

/// Скачивает файл; `None` только если его ещё нет (HTTP 404).
async fn download_if_published(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>> {
    update::validate_rules_asset_url(url).map_err(DaemonError::Updater)?;
    let mut response = client
        .get(url)
        .timeout(std::time::Duration::from_secs(120))
        .send()
        .await
        .map_err(|e| DaemonError::Updater(format!("download {url}: {e}")))?;
    // Редирект не должен вывести загрузку за пределы GitHub Releases — проверяем
    // финальный адрес до любой обработки статуса, включая 404.
    update::validate_rules_asset_url(response.url().as_str()).map_err(DaemonError::Updater)?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Err(DaemonError::Updater(format!(
            "download {url}: HTTP {}",
            response.status()
        )));
    }
    if let Some(len) = response.content_length()
        && len > max_bytes as u64
    {
        return Err(DaemonError::Updater(format!(
            "download {url}: body too large ({len} bytes)"
        )));
    }
    let mut body = Vec::new();
    loop {
        let chunk = response
            .chunk()
            .await
            .map_err(|e| DaemonError::Updater(format!("read body {url}: {e}")))?;
        let Some(chunk) = chunk else { break };
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(DaemonError::Updater(format!(
                "download {url}: body exceeds {max_bytes} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// Загружает и проверяет бандл правил; `None` — бандл ещё не опубликован.
/// Подпись проверяется до разбора JSON и до любой записи на диск.
pub async fn fetch_rules_bundle(client: &reqwest::Client) -> Result<Option<RulesBundle>> {
    let url = rules_bundle_url();
    let sig_url = rules_bundle_signature_url();
    let Some(raw) = download_if_published(client, &url, 8 * 1024 * 1024).await? else {
        return Ok(None);
    };
    let Some(sig) = download_if_published(client, &sig_url, 1024).await? else {
        return Err(DaemonError::Updater(
            "у бандла правил нет подписи".to_string(),
        ));
    };
    let bundle =
        shared::rules_bundle::verify_rules_bundle(&raw, &sig).map_err(DaemonError::Updater)?;
    Ok(Some(bundle))
}

/// Проверяет, доступна ли более новая версия правил.
pub async fn check_rules_bundle(
    client: &reqwest::Client,
    current_rules_version: &str,
) -> Result<Option<RulesBundleSummary>> {
    let Some(bundle) = fetch_rules_bundle(client).await? else {
        return Ok(None);
    };
    if !rules_version_is_newer(current_rules_version, &bundle.rules_version) {
        return Ok(None);
    }
    Ok(Some(RulesBundleSummary {
        rules_version: bundle.rules_version,
        upstream_ref: bundle.upstream_ref,
        published_at: bundle.published_at,
        notes: bundle.notes,
        file_count: bundle.files.len(),
    }))
}

/// `true`, если метаданные описывают symlink или другой reparse point.
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// `true`, если путь существует и является обычным файлом, а не ссылкой.
fn is_plain_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.file_type().is_file() && !is_reparse_point(&meta))
}

/// `true`, если путь существует и является обычным каталогом, а не ссылкой.
fn is_plain_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.file_type().is_dir() && !is_reparse_point(&meta))
}

/// Локальный путь базового списка из бандла.
///
/// Разрешены только пути, прошедшие проверку схемы бандла; пользовательские
/// списки (`*-user.txt`) обновлением не трогаются ни при каких условиях.
fn bundle_list_path(lists_dir: &Path, relative: &str) -> Result<PathBuf> {
    let name = relative
        .strip_prefix("zapret/lists/")
        .filter(|name| {
            shared::rules_bundle::is_allowed_rules_path(relative) && !name.ends_with("-user.txt")
        })
        .ok_or_else(|| DaemonError::Updater(format!("запрещённый путь {relative}")))?;
    Ok(lists_dir.join(name))
}

/// Пути файлов одной установки бандла правил.
struct BundleInstallPaths {
    manifest: PathBuf,
    signature: PathBuf,
    commit: PathBuf,
    lists_dir: PathBuf,
}

/// Каталог списков для установки: создаёт отсутствующий, отвергая junction.
///
/// Ремонт равного бандла должен работать и когда удалён не один список,
/// а весь каталог `lists`.
fn lists_dir_for_install() -> Result<PathBuf> {
    let zapret = paths::data_dir()?.join("zapret");
    crate::user_lists::ensure_safe_dir(&zapret)?;
    std::fs::create_dir_all(&zapret)?;
    // `ensure_safe_dir` проверяет родителя; добавляем фиктивного ребёнка,
    // чтобы проверить и сам каталог (junction под ним недопустим).
    crate::user_lists::ensure_safe_dir(&zapret.join("probe"))?;
    let lists = zapret.join("lists");
    crate::user_lists::ensure_safe_dir(&lists)?;
    std::fs::create_dir_all(&lists)?;
    crate::user_lists::ensure_safe_dir(&lists.join("probe"))?;
    Ok(lists)
}

/// Устанавливает уже проверенный бандл: базовые списки + манифест.
///
/// Порядок записи важен при обрыве службы или питания: сначала базовые
/// списки, затем подпись и манифест, а `manifest.commit` — последним, как
/// маркер завершённой установки. При любой ошибке восстанавливается прежнее
/// состояние сразу и манифеста, и списков; пользовательские списки
/// (`*-user.txt`) не трогаются.
fn install_bundle(raw: Vec<u8>, sig: Vec<u8>, files: Vec<(String, Vec<u8>)>) -> Result<Manifest> {
    let manifest: Manifest =
        serde_json::from_slice(&raw).map_err(|e| DaemonError::Updater(format!("manifest: {e}")))?;

    let manifest_path = paths::manifest_path()?;
    let install_paths = BundleInstallPaths {
        signature: paths::manifest_signature_path()?,
        commit: crate::manifest_store::commit_path(&manifest_path)?,
        manifest: manifest_path,
        lists_dir: lists_dir_for_install()?,
    };

    install_bundle_to(&install_paths, &raw, &sig, &files, &mut |path, bytes| {
        crate::atomic_write::write(path, bytes)
    })?;
    Ok(manifest)
}

/// Пишет файлы бандла по заданным путям; `write` вынесен параметром, чтобы
/// порядок записи и откат проверялись тестами во временном каталоге.
fn install_bundle_to(
    install_paths: &BundleInstallPaths,
    raw: &[u8],
    sig: &[u8],
    files: &[(String, Vec<u8>)],
    write: &mut dyn FnMut(&Path, &[u8]) -> Result<()>,
) -> Result<()> {
    // `previous` собирается в порядке записи: списки, подпись, манифест,
    // commit последним. Откат идёт в том же порядке, поэтому и при
    // восстановлении прежнего состояния commit появляется последним.
    let mut previous = Vec::with_capacity(files.len() + 3);
    for (relative, _) in files {
        let path = bundle_list_path(&install_paths.lists_dir, relative)?;
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if is_reparse_point(&meta) => {
                return Err(DaemonError::Updater(format!(
                    "файл {} является ссылкой или reparse point",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let old = read_if_exists(&path)?;
        previous.push((path, old));
    }
    previous.push((
        install_paths.signature.clone(),
        read_if_exists(&install_paths.signature)?,
    ));
    previous.push((
        install_paths.manifest.clone(),
        read_if_exists(&install_paths.manifest)?,
    ));
    previous.push((
        install_paths.commit.clone(),
        read_if_exists(&install_paths.commit)?,
    ));

    let commit = crate::manifest_store::pair_digest(raw, sig).to_vec();
    let mut writes: Vec<(&Path, &[u8])> = Vec::with_capacity(files.len() + 3);
    for (index, (_, bytes)) in files.iter().enumerate() {
        writes.push((previous[index].0.as_path(), bytes.as_slice()));
    }
    writes.push((previous[files.len()].0.as_path(), sig));
    writes.push((previous[files.len() + 1].0.as_path(), raw));
    // Commit — последним: его появление означает, что списки и манифест
    // уже записаны целиком.
    writes.push((previous[files.len() + 2].0.as_path(), commit.as_slice()));

    for (path, bytes) in writes {
        if let Err(error) = write(path, bytes) {
            let mut problems = vec![error.to_string()];
            problems.extend(rollback_all(&previous, write));
            return Err(DaemonError::Updater(problems.join("; ")));
        }
    }
    Ok(())
}

/// Итог обновления правил: установленный бандл или честное «уже актуально».
///
/// Равная версия не является ошибкой. Если локальный манифест или базовые
/// списки при этом отсутствуют, повреждены или отличаются от подписанного
/// бандла, равный бандл переустанавливается как ремонт; более старый бандл
/// никогда не ставится поверх установленного.
pub enum RulesUpdateOutcome {
    Updated(Manifest),
    AlreadyCurrent {
        installed: String,
        available: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RulesUpdateAction {
    Install,
    AlreadyCurrent,
}

fn rules_update_action(
    current_rules_version: &str,
    available_rules_version: &str,
    local_install_valid: bool,
) -> RulesUpdateAction {
    if rules_version_is_newer(current_rules_version, available_rules_version)
        || (available_rules_version == current_rules_version && !local_install_valid)
    {
        RulesUpdateAction::Install
    } else {
        RulesUpdateAction::AlreadyCurrent
    }
}

/// Проверяет локальную тройку `manifest.json` + `manifest.sig` + `manifest.commit`
/// тем же вкомпилированным ключом, что и daemon при загрузке.
fn local_manifest_pair_valid_at(manifest_path: &Path, sig_path: &Path) -> bool {
    if !is_plain_file(manifest_path) || !is_plain_file(sig_path) {
        return false;
    }
    let Ok(bytes) = std::fs::read(manifest_path) else {
        return false;
    };
    let Ok(sig) = std::fs::read(sig_path) else {
        return false;
    };
    if shared::update::verify_manifest(&bytes, &sig).is_err() {
        return false;
    }
    let Ok(commit_path) = crate::manifest_store::commit_path(manifest_path) else {
        return false;
    };
    is_plain_file(&commit_path)
        && std::fs::read(commit_path).is_ok_and(|commit| {
            commit.as_slice() == crate::manifest_store::pair_digest(&bytes, &sig).as_slice()
        })
}

/// `true`, если каждый ожидаемый базовый список на месте, не является
/// symlink/reparse point и байт-в-байт равен содержимому подписанного бандла.
fn local_bundle_lists_valid(lists_dir: &Path, files: &[(String, Vec<u8>)]) -> bool {
    if !is_plain_dir(lists_dir) {
        return false;
    }
    files.iter().all(|(relative, expected)| {
        let Ok(path) = bundle_list_path(lists_dir, relative) else {
            return false;
        };
        is_plain_file(&path)
            && std::fs::read(&path).is_ok_and(|actual| actual.as_slice() == expected.as_slice())
    })
}

/// Полная проверка локальной установки равного бандла: манифест с подписью
/// и commit-маркером плюс все базовые списки из подписанного бандла.
///
/// Блокирующая функция — вызывать из `spawn_blocking`.
fn local_install_valid(files: &[(String, Vec<u8>)]) -> bool {
    let Ok(manifest_path) = paths::manifest_path() else {
        return false;
    };
    let Ok(sig_path) = paths::manifest_signature_path() else {
        return false;
    };
    let Ok(lists_dir) = paths::lists_dir() else {
        return false;
    };
    // Родительские каталоги тоже не должны быть junction: иначе проверка
    // смотрела бы в чужой каталог, а не в настоящий ProgramData.
    crate::user_lists::ensure_safe_dir(&manifest_path).is_ok()
        && crate::user_lists::ensure_safe_dir(&lists_dir.join("probe")).is_ok()
        && local_manifest_pair_valid_at(&manifest_path, &sig_path)
        && local_bundle_lists_valid(&lists_dir, files)
}

/// Обновляет правила только из подписанного бандла GitHub Releases.
///
/// Запасного потока из постороннего репозитория нет: бандл — единственный
/// разрешённый источник, а подпись и проверка версии защищают от подмены и отката.
pub async fn update_rules(
    client: &reqwest::Client,
    current_rules_version: &str,
) -> Result<RulesUpdateOutcome> {
    let Some(bundle) = fetch_rules_bundle(client).await? else {
        return Err(DaemonError::Updater(format!(
            "бандл правил ещё не опубликован: {}",
            rules_bundle_url()
        )));
    };
    // Для равной версии локальная установка проверяется целиком, включая
    // списки: валидный манифест при отсутствующем или подменённом списке —
    // это ремонт переустановкой, а не AlreadyCurrent. Проверка читает файлы,
    // поэтому идёт в spawn_blocking, а не на Tokio worker.
    let mut equal_bundle_files = None;
    let local_install_valid = if bundle.rules_version == current_rules_version {
        let files = bundle.decoded_files().map_err(DaemonError::Updater)?;
        let (valid, files) = tokio::task::spawn_blocking(move || {
            let valid = local_install_valid(&files);
            (valid, files)
        })
        .await
        .map_err(|e| DaemonError::Sync(format!("rules bundle local check task: {e}")))?;
        equal_bundle_files = Some(files);
        valid
    } else {
        true
    };
    if rules_update_action(
        current_rules_version,
        &bundle.rules_version,
        local_install_valid,
    ) == RulesUpdateAction::AlreadyCurrent
    {
        return Ok(RulesUpdateOutcome::AlreadyCurrent {
            installed: current_rules_version.to_string(),
            available: bundle.rules_version,
        });
    }
    let (raw, sig) = bundle.manifest_parts().map_err(DaemonError::Updater)?;
    let files = match equal_bundle_files {
        Some(files) => files,
        None => bundle.decoded_files().map_err(DaemonError::Updater)?,
    };
    let manifest = tokio::task::spawn_blocking(move || install_bundle(raw, sig, files))
        .await
        .map_err(|e| DaemonError::Sync(format!("rules bundle install task: {e}")))??;
    Ok(RulesUpdateOutcome::Updated(manifest))
}

#[cfg(test)]
mod rules_update_action_tests {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;

    use super::{
        BundleInstallPaths, RulesUpdateAction, install_bundle_to, local_bundle_lists_valid,
        rules_update_action,
    };

    fn temp_base(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("otd-updater-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("lists")).unwrap();
        base
    }

    fn install_paths(base: &Path) -> BundleInstallPaths {
        BundleInstallPaths {
            manifest: base.join("manifest.json"),
            signature: base.join("manifest.sig"),
            commit: base.join("manifest.commit"),
            lists_dir: base.join("lists"),
        }
    }

    #[test]
    fn newer_bundle_is_installed() {
        assert_eq!(
            rules_update_action("2026.12-flowseal-2.0.0", "2026.12-flowseal-2.0.1", true),
            RulesUpdateAction::Install
        );
    }

    #[test]
    fn equal_valid_bundle_is_already_current() {
        assert_eq!(
            rules_update_action("2026.12-flowseal-2.0.0", "2026.12-flowseal-2.0.0", true),
            RulesUpdateAction::AlreadyCurrent
        );
    }

    #[test]
    fn equal_bundle_repairs_invalid_local_install() {
        assert_eq!(
            rules_update_action("2026.12-flowseal-2.0.0", "2026.12-flowseal-2.0.0", false),
            RulesUpdateAction::Install
        );
    }

    #[test]
    fn older_bundle_is_never_installed() {
        assert_eq!(
            rules_update_action("2026.12-flowseal-2.0.0", "2026.11-flowseal-2.0.0", false),
            RulesUpdateAction::AlreadyCurrent
        );
        assert_eq!(
            rules_update_action("2026.12-flowseal-2.0.0", "2026.11-flowseal-2.0.0", true),
            RulesUpdateAction::AlreadyCurrent
        );
    }

    #[test]
    fn equal_bundle_lists_must_match_signed_content() {
        let base = temp_base("equal-lists");
        let lists_dir = base.join("lists");
        let version = "2026.12-flowseal-2.0.0";
        let files = vec![
            (
                "zapret/lists/list-general.txt".to_string(),
                b"general".to_vec(),
            ),
            ("zapret/lists/ipset-all.txt".to_string(), b"ipset".to_vec()),
        ];
        std::fs::write(lists_dir.join("list-general.txt"), b"general").unwrap();

        // Отсутствующий список: равный бандл ставится как ремонт.
        let missing_valid = local_bundle_lists_valid(&lists_dir, &files);
        assert!(!missing_valid);
        assert_eq!(
            rules_update_action(version, version, missing_valid),
            RulesUpdateAction::Install
        );

        // Повреждённый список: тоже ремонт, а не AlreadyCurrent.
        std::fs::write(lists_dir.join("ipset-all.txt"), b"tampered").unwrap();
        let damaged_valid = local_bundle_lists_valid(&lists_dir, &files);
        assert!(!damaged_valid);
        assert_eq!(
            rules_update_action(version, version, damaged_valid),
            RulesUpdateAction::Install
        );

        // Полный валидный набор: AlreadyCurrent.
        std::fs::write(lists_dir.join("ipset-all.txt"), b"ipset").unwrap();
        let valid = local_bundle_lists_valid(&lists_dir, &files);
        assert!(valid);
        assert_eq!(
            rules_update_action(version, version, valid),
            RulesUpdateAction::AlreadyCurrent
        );

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn commit_is_written_last_and_rollback_restores_previous() {
        let base = temp_base("commit-order");
        let paths = install_paths(&base);
        let list_path = paths.lists_dir.join("list-general.txt");
        let user_path = paths.lists_dir.join("list-general-user.txt");
        std::fs::write(&list_path, b"old-list").unwrap();
        std::fs::write(&user_path, b"keep-me").unwrap();
        std::fs::write(&paths.manifest, b"old-manifest").unwrap();
        std::fs::write(&paths.signature, b"old-sig").unwrap();
        std::fs::write(&paths.commit, b"old-commit").unwrap();

        let files = vec![(
            "zapret/lists/list-general.txt".to_string(),
            b"new-list".to_vec(),
        )];
        let recorded = Rc::new(RefCell::new(Vec::new()));
        let recorded_write = Rc::clone(&recorded);
        let mut write = move |path: &Path, bytes: &[u8]| {
            recorded_write.borrow_mut().push(path.to_path_buf());
            crate::atomic_write::write(path, bytes)
        };
        install_bundle_to(&paths, b"new-manifest", b"new-sig", &files, &mut write).unwrap();

        // Списки первыми, commit — последним маркером завершённой установки.
        assert_eq!(
            *recorded.borrow(),
            vec![
                list_path.clone(),
                paths.signature.clone(),
                paths.manifest.clone(),
                paths.commit.clone(),
            ]
        );
        assert_eq!(std::fs::read(&list_path).unwrap(), b"new-list");
        assert_eq!(std::fs::read(&paths.manifest).unwrap(), b"new-manifest");
        assert_eq!(std::fs::read(&paths.signature).unwrap(), b"new-sig");
        assert_eq!(
            std::fs::read(&paths.commit).unwrap(),
            crate::manifest_store::pair_digest(b"new-manifest", b"new-sig")
        );
        assert_eq!(std::fs::read(&user_path).unwrap(), b"keep-me");

        // Ошибка на записи манифеста: откат возвращает прежние список,
        // подпись, манифест и commit, пользовательский список не тронут.
        recorded.borrow_mut().clear();
        let recorded_write = Rc::clone(&recorded);
        let mut failing_write = move |path: &Path, bytes: &[u8]| {
            recorded_write.borrow_mut().push(path.to_path_buf());
            if bytes == b"manifest-2" {
                return Err(crate::error::DaemonError::Updater(
                    "injected failure".into(),
                ));
            }
            crate::atomic_write::write(path, bytes)
        };
        let files = vec![(
            "zapret/lists/list-general.txt".to_string(),
            b"list-2".to_vec(),
        )];
        assert!(
            install_bundle_to(&paths, b"manifest-2", b"sig-2", &files, &mut failing_write).is_err()
        );
        // После упавшей записи манифеста откат восстанавливает прежнее
        // состояние в том же порядке: commit снова последним.
        assert_eq!(
            *recorded.borrow(),
            vec![
                list_path.clone(),
                paths.signature.clone(),
                paths.manifest.clone(),
                list_path.clone(),
                paths.signature.clone(),
                paths.manifest.clone(),
                paths.commit.clone(),
            ]
        );
        assert_eq!(std::fs::read(&list_path).unwrap(), b"new-list");
        assert_eq!(std::fs::read(&paths.manifest).unwrap(), b"new-manifest");
        assert_eq!(std::fs::read(&paths.signature).unwrap(), b"new-sig");
        assert_eq!(
            std::fs::read(&paths.commit).unwrap(),
            crate::manifest_store::pair_digest(b"new-manifest", b"new-sig")
        );
        assert_eq!(std::fs::read(&user_path).unwrap(), b"keep-me");

        std::fs::remove_dir_all(&base).ok();
    }
}

/// Безопасная распаковка архива zapret: whitelist имен + защита от Path Traversal
/// и zip-бомб. Блокирующая функция — вызывать из `spawn_blocking`.
pub fn extract_zapret_archive(archive_bytes: &[u8], dest: &Path) -> Result<Vec<PathBuf>> {
    let reader = std::io::Cursor::new(archive_bytes);
    let mut zip =
        zip::ZipArchive::new(reader).map_err(|e| DaemonError::Updater(format!("zip open: {e}")))?;

    let mut extracted = Vec::new();
    let mut total: u64 = 0;

    for i in 0..zip.len() {
        let mut file = zip
            .by_index(i)
            .map_err(|e| DaemonError::Updater(format!("zip entry {i}: {e}")))?;

        let name = file
            .name()
            .map_err(|e| DaemonError::Updater(format!("zip entry name: {e}")))?
            .to_string();
        if !is_allowed_zip_name(&name) {
            tracing::debug!(name, "skipping non-whitelisted file");
            continue;
        }
        if file.is_dir() {
            continue;
        }
        if file.size() > MAX_SINGLE_FILE_BYTES {
            return Err(DaemonError::Updater(format!(
                "zip entry {name} too large: {} bytes",
                file.size()
            )));
        }
        total = total.saturating_add(file.size());
        if total > MAX_UNPACKED_BYTES {
            return Err(DaemonError::Updater(
                "archive exceeds uncompressed size limit".into(),
            ));
        }

        // Защита от Path Traversal: enclosed_name гарантирует путь внутри dest.
        let Some(rel) = file.enclosed_name() else {
            tracing::warn!(name, "path traversal blocked");
            continue;
        };

        let target = dest.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut buf = Vec::with_capacity(file.size().min(MAX_SINGLE_FILE_BYTES) as usize);
        file.by_ref()
            .take(MAX_SINGLE_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| DaemonError::Updater(format!("read {name}: {e}")))?;
        if buf.len() as u64 > MAX_SINGLE_FILE_BYTES {
            return Err(DaemonError::Updater(format!(
                "zip entry {name} exceeds size limit"
            )));
        }
        std::fs::write(&target, &buf)?;
        extracted.push(target);
    }

    Ok(extracted)
}

/// Обновляет бинарники zapret из GitHub-релиза bol-van/zapret-win-bundle.
pub async fn update_zapret_binaries(client: &reqwest::Client, zip_url: &str) -> Result<()> {
    let bytes = download(client, zip_url, MAX_UNPACKED_BYTES as usize + 1024 * 1024).await?;

    tokio::task::spawn_blocking(move || {
        let bin_dir = paths::data_dir()?.join("zapret").join("bin");
        std::fs::create_dir_all(&bin_dir)?;
        extract_zapret_archive(&bytes, &bin_dir)
    })
    .await
    .map_err(|e| DaemonError::Updater(format!("extract task: {e}")))??;
    Ok(())
}

/// Скачанный и проверенный релиз, готовый к запуску лаунчером.
#[derive(Debug, Clone)]
pub struct StagedRelease {
    /// Описание релиза из подписанного `release.json`.
    pub release: ReleaseManifest,
    /// Путь к проверенному `OTD-Bypass.exe`.
    pub path: PathBuf,
    /// `true`, если это явный откат или переустановка выбранной версии.
    pub downgrade: bool,
}

/// Состояние обновлений: максимальная когда-либо установленная версия.
///
/// Нужно против отката: подписанный, но старый релиз не должен «обновлять»
/// более новую установку. Пишется при старте daemon и после успешной установки
/// (новый daemon стартует с новой версией).
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
struct UpdateState {
    #[serde(default)]
    highest_version: Option<String>,
    /// Явно выбранная пользователем версия, которой разрешена установка
    /// вопреки границе отката. Действует только вместе с хэшем и сроком.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorized_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorized_sha256: Option<String>,
    /// Unix-время, после которого разрешение выбранной версии недействительно.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorized_until: Option<u64>,
    /// Граница отката до временного понижения: возвращается, если выбранная
    /// версия так и не установилась.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restore_highest_version: Option<String>,
}

/// Сколько живёт разрешение на установку явно выбранной версии.
const SELECTED_INSTALL_WINDOW_SECS: u64 = 30 * 60;

fn update_state_path() -> Result<PathBuf> {
    Ok(paths::data_dir()?.join("update_state.json"))
}

/// Путь исходного exe из sidecar лаунчера, если он записан.
///
/// Используется только для запуска деинсталлятора из GUI: сам лаунчер
/// повторно проверяет путь, отпечаток файла и права администратора.
/// Исходный exe из sidecar лаунчера вместе с его отпечатком.
///
/// Отпечаток нужен GUI и деинсталлятору: запускать и удалять можно только
/// тот файл, который лаунчер сам записал при установке.
pub struct LauncherSource {
    pub path: String,
    pub size: Option<u64>,
    pub sha256: Option<String>,
}

pub fn launcher_source() -> Option<LauncherSource> {
    let raw = std::fs::read(paths::data_dir().ok()?.join("launcher_source.json")).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    Some(LauncherSource {
        path: value.get("path")?.as_str()?.to_string(),
        size: value.get("size").and_then(|v| v.as_u64()),
        sha256: value
            .get("sha256")
            .and_then(|v| v.as_str())
            .map(str::to_string),
    })
}

/// Проверяет, что разрешение выбранной версии записано целиком.
///
/// Частичное разрешение нельзя молча перезаписывать: в нём может лежать
/// настоящая граница отката, потеря которой навсегда понизила бы защиту.
fn validate_update_state(state: &UpdateState) -> Result<()> {
    if state
        .highest_version
        .as_deref()
        .is_some_and(|version| update::parse_version(version).is_none())
    {
        return Err(DaemonError::Updater(
            "update_state.json повреждён: highest_version не является версией; файл не перезаписан"
                .into(),
        ));
    }
    let any_authorization = state.authorized_version.is_some()
        || state.authorized_sha256.is_some()
        || state.authorized_until.is_some()
        || state.restore_highest_version.is_some();
    if !any_authorization {
        return Ok(());
    }
    let complete = match (
        &state.highest_version,
        &state.authorized_version,
        &state.authorized_sha256,
        state.authorized_until,
        &state.restore_highest_version,
    ) {
        (Some(highest), Some(version), Some(sha256), Some(until), Some(restore)) => {
            until > 0
                && update::parse_version(version).is_some()
                && update::parse_version(restore).is_some()
                && sha256.len() == 64
                && sha256.bytes().all(|b| b.is_ascii_hexdigit())
                && update::predecessor_version(version).as_deref() == Some(highest.as_str())
                && !update::version_is_newer(version, restore)
        }
        _ => false,
    };
    if complete {
        Ok(())
    } else {
        Err(DaemonError::Updater(
            "update_state.json повреждён: неполное разрешение на выбранную версию; файл не перезаписан"
                .into(),
        ))
    }
}

/// Читает состояние обновлений, различая отсутствующий и битый файл.
fn load_update_state() -> Result<Option<UpdateState>> {
    let path = update_state_path()?;
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(DaemonError::Updater(format!(
                "чтение {}: {error}",
                path.display()
            )));
        }
    };
    let state: UpdateState = serde_json::from_slice(&raw).map_err(|error| {
        DaemonError::Updater(format!(
            "update_state.json повреждён: {error}; файл не перезаписан"
        ))
    })?;
    validate_update_state(&state)?;
    Ok(Some(state))
}

/// Настоящая граница защиты от отката.
///
/// Во время окна выбранной версии `highest_version` временно понижена до
/// предшественника, поэтому настоящая граница хранится в
/// `restore_highest_version` и обязана переживать повторную авторизацию.
fn real_highest_version(state: Option<&UpdateState>, current: &str) -> String {
    let mut highest = current.to_string();
    if let Some(state) = state {
        highest = newer_of(state.highest_version.clone(), &highest);
        highest = newer_of(state.restore_highest_version.clone(), &highest);
    }
    highest
}

fn write_update_state(state: &UpdateState) -> Result<()> {
    let raw = serde_json::to_vec(state)?;
    crate::atomic_write::write(&update_state_path()?, &raw)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn newer_of(stored: Option<String>, current: &str) -> String {
    match stored {
        Some(version) if update::version_is_newer(&version, current) => version,
        _ => current.to_string(),
    }
}

fn clear_authorization(state: &mut UpdateState) {
    state.authorized_version = None;
    state.authorized_sha256 = None;
    state.authorized_until = None;
    state.restore_highest_version = None;
}

/// Возвращает границу отката, когда окно выбранной версии истекло, а
/// установка не состоялась. Проверка по точной версии и предшественнику
/// защищает от гонки с новой авторизацией.
fn schedule_authorization_restore(
    version: String,
    predecessor: String,
    restore_to: String,
    authorized_until: u64,
    delay_secs: u64,
) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
        match load_update_state() {
            Ok(Some(mut state))
                if state.authorized_version.as_deref() == Some(version.as_str())
                    && state.highest_version.as_deref() == Some(predecessor.as_str())
                    && state.authorized_until == Some(authorized_until) =>
            {
                let restore = state.restore_highest_version.take();
                state.highest_version = Some(newer_of(restore, &restore_to));
                clear_authorization(&mut state);
                if let Err(error) = write_update_state(&state) {
                    tracing::warn!(%error, "не удалось вернуть границу отката после окна выбранной версии");
                }
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(%error, "не удалось прочитать update_state.json; граница отката не изменена");
            }
        }
    });
}

/// Отменяет разрешение выбранной версии после ошибки подготовки установки.
fn revoke_selected_install(version: &str) {
    match load_update_state() {
        Ok(Some(mut state)) if state.authorized_version.as_deref() == Some(version) => {
            let restore = state.restore_highest_version.take();
            state.highest_version = Some(newer_of(restore, update::APP_VERSION));
            clear_authorization(&mut state);
            if let Err(error) = write_update_state(&state) {
                tracing::warn!(%error, "не удалось отозвать разрешение выбранной версии");
            }
        }
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(%error, "не удалось прочитать update_state.json; разрешение не отозвано");
        }
    }
}

/// Максимальная известная версия: установленная или сохранённая ранее.
pub fn highest_installed_version() -> String {
    let current = update::APP_VERSION;
    match load_update_state() {
        Ok(state) => real_highest_version(state.as_ref(), current),
        Err(error) => {
            tracing::warn!(%error, "не удалось прочитать update_state.json");
            current.to_string()
        }
    }
}

/// Запоминает текущую версию, чтобы старый релиз не считался обновлением.
///
/// Вызывается при старте daemon: если установка прошла, версия уже новая.
pub fn record_installed_version() -> Result<()> {
    let current = update::APP_VERSION.to_string();
    let mut state = load_update_state()?.unwrap_or_default();
    if let Some(authorized) = state.authorized_version.clone() {
        if matches!(
            update::compare_versions(&current, &authorized),
            Some(std::cmp::Ordering::Equal)
        ) {
            // Выбранная версия установилась: она и становится границей.
            state.highest_version = Some(current);
            clear_authorization(&mut state);
            return write_update_state(&state);
        }
        let now = unix_now();
        if let Some(until) = state.authorized_until
            && until > now
        {
            // Окно ещё открыто: установка может ещё примениться. Восстановление
            // границы перепланируем на оставшийся срок, состояние не трогаем.
            if let Some(predecessor) = state.highest_version.clone() {
                let restore_to = newer_of(state.restore_highest_version.clone(), &current);
                schedule_authorization_restore(
                    authorized,
                    predecessor,
                    restore_to,
                    until,
                    until - now,
                );
            }
            return Ok(());
        }
        // Срок истёк, а работает не выбранная версия: установка не состоялась.
        let restore = state.restore_highest_version.take();
        state.highest_version = Some(newer_of(restore, &current));
        clear_authorization(&mut state);
        return write_update_state(&state);
    }
    let highest = newer_of(state.highest_version.clone(), &current);
    if state.highest_version.as_deref() == Some(highest.as_str()) {
        return Ok(());
    }
    state.highest_version = Some(highest);
    write_update_state(&state)
}

/// Скачивает `release.json` + подпись и проверяет их вкомпилированным ключом.
async fn fetch_signed_release(
    client: &reqwest::Client,
) -> Result<(ReleaseManifest, Vec<u8>, Vec<u8>)> {
    fetch_signed_release_from(
        client,
        update::RELEASE_MANIFEST_URL,
        update::RELEASE_SIGNATURE_URL,
        None,
    )
    .await
}

/// Скачивает подписанный манифест конкретного тега `v<version>`.
async fn fetch_signed_release_version(
    client: &reqwest::Client,
    version: &str,
) -> Result<(ReleaseManifest, Vec<u8>, Vec<u8>)> {
    let manifest_url = update::release_manifest_url(version)
        .ok_or_else(|| DaemonError::Updater(format!("недопустимая версия релиза: {version}")))?;
    let signature_url = update::release_signature_url(version)
        .ok_or_else(|| DaemonError::Updater(format!("недопустимая версия релиза: {version}")))?;
    fetch_signed_release_from(client, &manifest_url, &signature_url, Some(version)).await
}

async fn fetch_signed_release_from(
    client: &reqwest::Client,
    manifest_url: &str,
    signature_url: &str,
    expected_version: Option<&str>,
) -> Result<(ReleaseManifest, Vec<u8>, Vec<u8>)> {
    let raw = download_bounded(client, manifest_url, update::MAX_RELEASE_MANIFEST_BYTES).await?;
    let sig = download_bounded(client, signature_url, update::MAX_SIGNATURE_BYTES).await?;
    let release = update::verify_release(&raw, &sig).map_err(DaemonError::Updater)?;
    if let Some(expected) = expected_version
        && !matches!(
            update::compare_versions(&release.version, expected),
            Some(std::cmp::Ordering::Equal)
        )
    {
        return Err(DaemonError::Updater(format!(
            "подписанный релиз {} не совпадает с выбранной версией {expected}",
            release.version
        )));
    }
    if !release.is_compatible(shared::PROTOCOL_VERSION) {
        return Err(DaemonError::Updater(format!(
            "релиз {} требует протокол {}, а текущий клиент поддерживает {}",
            release.version,
            release.min_protocol,
            shared::PROTOCOL_VERSION
        )));
    }
    Ok((release, raw, sig))
}

/// Проверяет, есть ли более новый подписанный релиз.
pub async fn check_release(client: &reqwest::Client) -> Result<Option<ReleaseManifest>> {
    let (release, _, _) = fetch_signed_release(client).await?;
    // Во время явного отката `highest_version` временно понижена: та же
    // установленная версия не должна показываться как обновление.
    if !update::version_is_newer(&release.version, &highest_installed_version())
        || !update::version_is_newer(&release.version, update::APP_VERSION)
    {
        return Ok(None);
    }
    Ok(Some(release))
}

/// Список версий для выбора: GitHub API даёт только кандидатов, в результат
/// попадают лишь релизы с проверенной подписью `release.json`.
pub async fn list_releases(client: &reqwest::Client) -> Result<Vec<ReleaseManifest>> {
    let raw = download_bounded(client, update::RELEASES_API_URL, 512 * 1024).await?;
    let value: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| DaemonError::Updater(format!("github releases: {e}")))?;
    let Some(items) = value.as_array() else {
        return Err(DaemonError::Updater(
            "github releases: неожиданный ответ".into(),
        ));
    };
    let mut versions = Vec::new();
    for item in items.iter().take(20) {
        if item.get("draft").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        let Some(version) = item
            .get("tag_name")
            .and_then(|v| v.as_str())
            .and_then(|tag| tag.strip_prefix('v'))
        else {
            continue;
        };
        if update::parse_version(version).is_none() {
            continue;
        }
        let assets = item.get("assets").and_then(|v| v.as_array());
        let has_asset = |name: &str| {
            assets.is_some_and(|assets| {
                assets
                    .iter()
                    .any(|asset| asset.get("name").and_then(|v| v.as_str()) == Some(name))
            })
        };
        if !has_asset("release.json")
            || !has_asset("release.json.sig")
            || !has_asset("OTD-Bypass.exe")
        {
            continue;
        }
        versions.push(version.to_string());
    }
    let candidates = versions.len();
    let mut set = tokio::task::JoinSet::new();
    for version in versions {
        let client = client.clone();
        set.spawn(async move {
            fetch_signed_release_version(&client, &version)
                .await
                .map(|(release, _, _)| release)
        });
    }
    let mut releases = Vec::new();
    let mut first_error: Option<String> = None;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(release)) => releases.push(release),
            Ok(Err(error)) => {
                first_error.get_or_insert_with(|| error.to_string());
            }
            Err(error) => {
                first_error.get_or_insert_with(|| error.to_string());
            }
        }
    }
    if releases.is_empty() && candidates > 0 {
        // Пустой список при упавших проверках выглядел бы как «версий нет».
        return Err(DaemonError::Updater(format!(
            "не удалось проверить ни одного релиза: {}",
            first_error.unwrap_or_else(|| "неизвестная ошибка".into())
        )));
    }
    if let Some(error) = first_error {
        tracing::warn!(%error, "часть релизов не прошла проверку подписи и скрыта из списка");
    }
    releases.sort_by(|a, b| {
        update::compare_versions(&b.version, &a.version).unwrap_or(std::cmp::Ordering::Equal)
    });
    releases.dedup_by(|a, b| a.version == b.version);
    Ok(releases)
}

/// Разрешает установку явно выбранной версии, если она не новее границы
/// защиты от отката.
///
/// Старый установщик проверяет `release > highest_version` и не знает о
/// выборе пользователя, поэтому граница временно понижается только до
/// предшественника выбранной версии. Настоящая граница сохраняется в
/// `restore_highest_version`, в том числе при повторной авторизации внутри
/// уже открытого окна; новый установщик съедает разрешение до установки и
/// сразу возвращает настоящую границу.
fn authorize_selected_install(release: &ReleaseManifest) -> Result<bool> {
    let state = load_update_state()?;
    let previous_highest = real_highest_version(state.as_ref(), update::APP_VERSION);
    if update::version_is_newer(&release.version, &previous_highest) {
        return Ok(false);
    }
    let predecessor = update::predecessor_version(&release.version).ok_or_else(|| {
        DaemonError::Updater(format!(
            "нельзя подготовить установку версии {}",
            release.version
        ))
    })?;
    // Граница понижается только до предшественника (старый установщик иначе
    // не примет откат), но разрешение привязано к точной версии и SHA-256:
    // новый установщик пропустит только этот релиз и только до срока.
    let authorized_until = unix_now() + SELECTED_INSTALL_WINDOW_SECS;
    let mut state = state.unwrap_or_default();
    state.highest_version = Some(predecessor.clone());
    state.authorized_version = Some(release.version.clone());
    state.authorized_sha256 = Some(release.sha256.clone());
    state.authorized_until = Some(authorized_until);
    state.restore_highest_version = Some(previous_highest.clone());
    write_update_state(&state)?;
    schedule_authorization_restore(
        release.version.clone(),
        predecessor,
        previous_highest,
        authorized_until,
        SELECTED_INSTALL_WINDOW_SECS,
    );
    Ok(true)
}

/// Скачивает и проверяет релиз, сохраняет его в `updates\<version>`.
///
/// Порядок: подпись `release.json` → размер → SHA-256 → атомарное переименование.
/// Только после этого путь можно передавать лаунчеру.
pub async fn stage_release(
    client: &reqwest::Client,
    selected_version: Option<&str>,
) -> Result<StagedRelease> {
    let (release, raw, sig) = match selected_version {
        Some(version) => fetch_signed_release_version(client, version).await?,
        None => fetch_signed_release(client).await?,
    };
    if selected_version.is_none()
        && (!update::version_is_newer(&release.version, &highest_installed_version())
            || !update::version_is_newer(&release.version, update::APP_VERSION))
    {
        return Err(DaemonError::Updater(format!(
            "версия {} не новее установленной {}",
            release.version,
            update::APP_VERSION
        )));
    }

    let dir = updates_dir_for(&release.version)?;
    let part = dir.join("OTD-Bypass.exe.part");
    let target = dir.join("OTD-Bypass.exe");
    // Остаток от прошлой попытки не должен попасть в цель.
    let _ = std::fs::remove_file(&part);
    let _ = std::fs::remove_file(&target);

    download_to_file(client, &release.url, &part, release.size).await?;

    let part_for_hash = part.clone();
    let (size, hash) = tokio::task::spawn_blocking(move || update::file_sha256(&part_for_hash))
        .await
        .map_err(|e| DaemonError::Updater(format!("hash task: {e}")))?
        .map_err(|e| DaemonError::Updater(format!("hash: {e}")))?;
    if size != release.size {
        let _ = std::fs::remove_file(&part);
        return Err(DaemonError::Updater(format!(
            "размер релиза {size} не совпадает с подписанным {}",
            release.size
        )));
    }
    if !hash.eq_ignore_ascii_case(&release.sha256) {
        let _ = std::fs::remove_file(&part);
        return Err(DaemonError::Updater(format!(
            "SHA-256 релиза не совпадает с подписанным: {hash}"
        )));
    }

    // sidecar-файлы нужны лаунчеру для повторной проверки перед установкой.
    // Разрешение на откат выдаём только после того, как все staged-файлы
    // уже на месте: ошибка записи или rename не должна открывать окно.
    let staged_dir = dir.clone();
    let staged_part = part.clone();
    let staged_target = target.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        crate::atomic_write::write(&staged_dir.join("release.json"), &raw)?;
        crate::atomic_write::write(&staged_dir.join("release.json.sig"), &sig)?;
        std::fs::rename(&staged_part, &staged_target)?;
        Ok(())
    })
    .await
    .map_err(|e| DaemonError::Updater(format!("stage task: {e}")))??;

    let downgrade = if selected_version.is_some() {
        authorize_selected_install(&release)?
    } else {
        false
    };
    tracing::info!(
        version = %release.version,
        size,
        sha256 = %hash,
        path = %target.display(),
        "release staged"
    );

    let cleanup_dir = dir.clone();
    let cleanup = tokio::task::spawn_blocking(move || cleanup_updates(&cleanup_dir)).await;
    let cleanup_error = match cleanup {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(error),
        Err(error) => Some(DaemonError::Updater(format!("cleanup task: {error}"))),
    };
    if let Some(error) = cleanup_error {
        if downgrade {
            revoke_selected_install(&release.version);
        }
        return Err(error);
    }

    Ok(StagedRelease {
        release,
        path: target,
        downgrade,
    })
}

/// Создаёт `updates\<version>` и отвергает junction/symlink в пути.
fn updates_dir_for(version: &str) -> Result<PathBuf> {
    if update::parse_version(version).is_none()
        || version.len() > 32
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(DaemonError::Updater(format!(
            "недопустимая версия релиза: {version}"
        )));
    }
    let root = paths::updates_dir()?;
    crate::user_lists::ensure_safe_dir(&root.join("probe"))?;
    let dir = root.join(version);
    std::fs::create_dir_all(&dir)?;
    crate::user_lists::ensure_safe_dir(&dir.join("probe"))?;
    Ok(dir)
}

/// Удаляет старые скачанные релизы, оставляя текущий и один предыдущий.
fn cleanup_updates(keep: &Path) -> Result<()> {
    let root = paths::updates_dir()?;
    let keep_name = keep.file_name().and_then(|name| name.to_str());
    let mut versions = Vec::new();
    for entry in std::fs::read_dir(&root)? {
        let entry = entry?;
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        // Junction/symlink может указывать на чужой каталог: не удаляем.
        if !file_type.is_dir() || file_type.is_symlink() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if Some(name.as_str()) == keep_name || update::parse_version(&name).is_none() {
            continue;
        }
        versions.push((name, entry.path()));
    }
    versions
        .sort_by(|a, b| update::compare_versions(&a.0, &b.0).unwrap_or(std::cmp::Ordering::Equal));
    // Оставляем самый новый из старых, остальные удаляем.
    let remove_count = versions.len().saturating_sub(1);
    for (name, path) in versions.into_iter().take(remove_count) {
        if let Err(error) = std::fs::remove_dir_all(&path) {
            tracing::warn!(version = %name, %error, "failed to clean old release");
        }
    }
    Ok(())
}

/// Потоковое скачивание с жёстким лимитом байтов.
async fn download_to_file(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    expected_size: u64,
) -> Result<()> {
    update::validate_download_url(url).map_err(DaemonError::Updater)?;
    // create_new: не пишем в предсуществующий файл (в т.ч. symlink/junction).
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .await
        .map_err(|e| DaemonError::Updater(format!("create {}: {e}", dest.display())))?;
    let mut response = client
        .get(url)
        .timeout(std::time::Duration::from_secs(300))
        .send()
        .await
        .map_err(|e| DaemonError::Updater(format!("download {url}: {e}")))?;
    if !response.status().is_success() {
        return Err(DaemonError::Updater(format!(
            "download {url}: HTTP {}",
            response.status()
        )));
    }
    // GitHub отвечает редиректом на release-assets; проверяем и финальный хост.
    update::validate_download_url(response.url().as_str()).map_err(DaemonError::Updater)?;
    if let Some(length) = response.content_length()
        && length > expected_size
    {
        return Err(DaemonError::Updater(format!(
            "download {url}: body too large ({length} bytes)"
        )));
    }

    let mut total = 0u64;
    loop {
        let chunk = response
            .chunk()
            .await
            .map_err(|e| DaemonError::Updater(format!("read {url}: {e}")))?;
        let Some(chunk) = chunk else { break };
        total = total.saturating_add(chunk.len() as u64);
        if total > expected_size {
            let _ = std::fs::remove_file(dest);
            return Err(DaemonError::Updater(format!(
                "download {url}: exceeds signed size {}",
                expected_size
            )));
        }
        file.write_all(&chunk)
            .await
            .map_err(|e| DaemonError::Updater(format!("write {}: {e}", dest.display())))?;
    }
    file.sync_all()
        .await
        .map_err(|e| DaemonError::Updater(format!("sync {}: {e}", dest.display())))?;
    Ok(())
}

/// URL небольшого файла обновления: ассеты релизов или GitHub API.
fn validate_fetch_url(url: &str) -> Result<()> {
    update::validate_download_url(url)
        .or_else(|_| update::validate_github_api_url(url))
        .map_err(DaemonError::Updater)
}

/// Потоковое скачивание небольшого файла (манифест/подпись) с жёстким лимитом.
///
/// В отличие от `download`, проверяет финальный URL после редиректа и не
/// буферизует ответ целиком: лимит применяется к каждому чанку.
async fn download_bounded(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    validate_fetch_url(url)?;
    let mut response = client
        .get(url)
        .timeout(std::time::Duration::from_secs(60))
        .send()
        .await
        .map_err(|e| DaemonError::Updater(format!("download {url}: {e}")))?;
    if !response.status().is_success() {
        return Err(DaemonError::Updater(format!(
            "download {url}: HTTP {}",
            response.status()
        )));
    }
    validate_fetch_url(response.url().as_str())?;
    if let Some(length) = response.content_length()
        && length > max_bytes as u64
    {
        return Err(DaemonError::Updater(format!(
            "download {url}: body too large ({length} bytes)"
        )));
    }
    let mut body = Vec::new();
    loop {
        let chunk = response
            .chunk()
            .await
            .map_err(|e| DaemonError::Updater(format!("read {url}: {e}")))?;
        let Some(chunk) = chunk else { break };
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(DaemonError::Updater(format!(
                "download {url}: body exceeds {max_bytes} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
#[cfg(test)]
mod update_state_tests {
    use super::*;

    #[test]
    fn invalid_highest_version_is_rejected() {
        let state = UpdateState {
            highest_version: Some("garbage".into()),
            ..Default::default()
        };
        assert!(validate_update_state(&state).is_err());
    }

    #[test]
    fn real_boundary_survives_repeated_authorization() {
        let state = UpdateState {
            highest_version: Some("2.0.0".into()),
            authorized_version: Some("2.0.1".into()),
            authorized_sha256: Some("a".repeat(64)),
            authorized_until: Some(200),
            restore_highest_version: Some("2.0.2".into()),
        };
        assert_eq!(real_highest_version(Some(&state), "2.0.1"), "2.0.2");
        assert!(validate_update_state(&state).is_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitelist_allows_core_files() {
        assert!(is_allowed_zip_name("winws2.exe"));
        assert!(is_allowed_zip_name("bin/WinDivert.dll"));
        assert!(is_allowed_zip_name("cygwin1.dll"));
        assert!(is_allowed_zip_name("tls_clienthello_www_google_com.bin"));
    }

    #[test]
    fn whitelist_blocks_traversal_and_unknown() {
        assert!(!is_allowed_zip_name("../evil.exe"));
        assert!(!is_allowed_zip_name("malware.exe"));
        assert!(!is_allowed_zip_name("scripts/run.bat"));
    }

    #[test]
    fn extracts_whitelisted_files_only() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("otd-zip-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file::<_, ()>("winws2.exe", zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"fake-exe").unwrap();
        zip.start_file::<_, ()>("evil.exe", zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"evil").unwrap();
        let cursor = zip.finish().unwrap();

        let extracted = extract_zapret_archive(&cursor.into_inner(), &dir).unwrap();
        assert_eq!(extracted.len(), 1);
        assert!(extracted[0].ends_with("winws2.exe"));
        assert!(!dir.join("evil.exe").exists());

        std::fs::remove_dir_all(&dir).ok();
    }
}
