//! Подписанные релизы OTD-Bypass: Ed25519, версии, SHA-256 и HTTPS-адреса.
//!
//! Доверенные публичные ключи вкомпилированы в приложение. Приватные ключи
//! хранятся только на машине сборки и никогда не попадают в exe.
//!
//! Формат релиза:
//! `release.json` — JSON ниже, `release.json.sig` — raw Ed25519 (64 байта).
//! Подпись проверяется до чтения полей и до скачивания exe.

use std::cmp::Ordering;
use std::io::Read;
use std::path::Path;

use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Репозиторий GitHub, из которого берутся релизы.
pub const GITHUB_REPO: &str = "peir36171-code/OTD-Bypass";

/// Подписанный манифест последнего релиза (`releases/latest/download`).
pub const RELEASE_MANIFEST_URL: &str =
    "https://github.com/peir36171-code/OTD-Bypass/releases/latest/download/release.json";

/// Отдельная подпись манифеста релиза.
pub const RELEASE_SIGNATURE_URL: &str =
    "https://github.com/peir36171-code/OTD-Bypass/releases/latest/download/release.json.sig";

/// Список релизов для выбора версии. Сам список не доверенный: каждая версия
/// показывается только после проверки подписи её `release.json`.
pub const RELEASES_API_URL: &str =
    "https://api.github.com/repos/peir36171-code/OTD-Bypass/releases?per_page=20";

/// URL подписанного манифеста конкретного тега `v<version>`.
pub fn release_manifest_url(version: &str) -> Option<String> {
    parse_version(version)?;
    Some(format!(
        "https://github.com/{GITHUB_REPO}/releases/download/v{version}/release.json"
    ))
}

/// URL подписи манифеста конкретного тега `v<version>`.
pub fn release_signature_url(version: &str) -> Option<String> {
    parse_version(version)?;
    Some(format!(
        "https://github.com/{GITHUB_REPO}/releases/download/v{version}/release.json.sig"
    ))
}

/// Проверяет URL GitHub API списка релизов.
pub fn validate_github_api_url(value: &str) -> Result<(), String> {
    validate_https_url(value, &["api.github.com"], "github api url")
}

/// Публичный ключ релизов (Ed25519, base64). Приватная часть — офлайн.
///
/// Ключи заменены 2026-12-21: старые приватные ключи потеряны, поэтому
/// сборки со старым публичным ключом не примут подписанные ими обновления
/// и первую сборку с новыми ключами нужно установить вручную.
pub const RELEASE_PUBLIC_KEY_B64: &str = "hZj2Ykv6wJKzewLGp2tWhqtxD0fyS3OWBI0jZ1Qsr0k=";

/// Публичный ключ манифеста правил (Ed25519, base64).
pub const MANIFEST_PUBLIC_KEY_B64: &str = "SfxV7i3JJekrhRPYm95Woq+pw/eTsy6t5wBcvkwAq6E=";

/// Версия приложения из workspace.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Самый старый протокол, с которого безопасно обновляться на текущий релиз.
///
/// Это не протокол нового exe: поле `min_protocol` в `release.json` отвечает
/// именно на вопрос «может ли установленная версия скачать и запустить этот
/// установщик». Для 1.0.2 таким клиентом остаётся 1.0.0 с протоколом 8.
pub const MIN_UPGRADABLE_PROTOCOL: u32 = 8;

/// Максимальный размер exe в релизе (защита от раздутого ответа).
pub const MAX_RELEASE_BYTES: u64 = 160 * 1024 * 1024;

/// Максимальный размер `release.json`.
pub const MAX_RELEASE_MANIFEST_BYTES: usize = 64 * 1024;

/// Максимальный размер файла подписи.
pub const MAX_SIGNATURE_BYTES: usize = 1024;

/// Хосты, с которых разрешено скачивать exe.
///
/// GitHub отдаёт ассеты через редирект на `release-assets.githubusercontent.com`,
/// поэтому в списке есть и он. Проверяются и исходный URL, и финальный.
pub const DOWNLOAD_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

/// Подписанное описание релиза.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    /// Версия приложения, например `1.0.1`.
    pub version: String,
    /// Прямая HTTPS-ссылка на `OTD-Bypass.exe`.
    pub url: String,
    /// Размер exe в байтах.
    pub size: u64,
    /// SHA-256 exe в нижнем регистре (hex).
    pub sha256: String,
    /// Минимальная версия протокола, с которой совместим клиент.
    #[serde(default)]
    pub min_protocol: u32,
    /// Что изменилось (обычный текст, без HTML).
    #[serde(default)]
    pub notes: String,
    /// Дата публикации в ISO 8601 (справочно).
    #[serde(default)]
    pub published_at: Option<String>,
    /// Идентификатор ключа (для ротации).
    #[serde(default)]
    pub key_id: Option<String>,
}

impl ReleaseManifest {
    /// Проверяет поля, которые нельзя доверять даже после подписи.
    pub fn validate(&self) -> Result<(), String> {
        if parse_version(&self.version).is_none() {
            return Err(format!("bad release version: {}", self.version));
        }
        if self.size == 0 || self.size > MAX_RELEASE_BYTES {
            return Err(format!("bad release size: {} bytes", self.size));
        }
        if self.sha256.len() != 64 || !self.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("release sha256 must be 64 hex characters".into());
        }
        if self.notes.len() > 32 * 1024 {
            return Err("release notes are too long".into());
        }
        if self.min_protocol > 10_000 {
            return Err("release min_protocol is out of range".into());
        }
        if let Some(key_id) = &self.key_id
            && (key_id.len() > 64
                || !key_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
        {
            return Err("release key_id is invalid".into());
        }
        validate_download_url(&self.url)
    }

    /// `true`, если клиент с протоколом `client_protocol` понимает команды релиза.
    ///
    /// Проверяется и при показе обновления, и перед установкой: подписанный
    /// релиз будущего протокола не должен ломать текущую связку GUI ↔ daemon.
    pub fn is_compatible(&self, client_protocol: u32) -> bool {
        client_protocol >= self.min_protocol
    }
}

/// Парсит публичный ключ Ed25519 из base64.
pub fn parse_public_key(b64: &str) -> Result<VerifyingKey, String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| format!("bad public key: {e}"))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| "public key must be 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| format!("bad public key: {e}"))
}

/// Проверяет detached-подпись произвольным ключом (для тестов и ротации).
pub fn verify_detached(raw: &[u8], sig: &[u8], key_b64: &str) -> Result<(), String> {
    let key = parse_public_key(key_b64)?;
    let signature = Signature::from_slice(sig).map_err(|e| format!("bad signature bytes: {e}"))?;
    key.verify(raw, &signature)
        .map_err(|_| "signature mismatch".to_string())
}

/// Проверяет подпись `release.json` вкомпилированным ключом и разбирает его.
pub fn verify_release(raw: &[u8], sig: &[u8]) -> Result<ReleaseManifest, String> {
    verify_detached(raw, sig, RELEASE_PUBLIC_KEY_B64)?;
    let release: ReleaseManifest =
        serde_json::from_slice(raw).map_err(|e| format!("bad release manifest: {e}"))?;
    release.validate()?;
    Ok(release)
}

/// Проверяет Ed25519-подпись манифеста правил.
pub fn verify_manifest(raw: &[u8], sig: &[u8]) -> Result<(), String> {
    verify_detached(raw, sig, MANIFEST_PUBLIC_KEY_B64)
}

/// Разбирает версию с необязательным `v`, prerelease-суффиксом и build-метаданными.
pub fn parse_version(value: &str) -> Option<Version> {
    let value = value.trim();
    let value = value
        .strip_prefix('v')
        .or_else(|| value.strip_prefix('V'))
        .unwrap_or(value);
    if value.is_empty() || value.len() > 64 {
        return None;
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
    {
        return None;
    }
    let without_build = value.split('+').next()?;
    let (core, pre) = match without_build.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (without_build, None),
    };

    let mut numbers = [0u64; 3];
    let mut count = 0usize;
    for (index, part) in core.split('.').enumerate() {
        if index == 3 || part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        numbers[index] = part.parse().ok()?;
        count = index + 1;
    }
    if count == 0 {
        return None;
    }

    let pre = match pre {
        None => Vec::new(),
        Some(part) if !part.is_empty() => {
            let items: Vec<String> = part.split('.').map(str::to_string).collect();
            if items
                .iter()
                .any(|item| item.is_empty() || !item.bytes().all(|b| b.is_ascii_alphanumeric()))
            {
                return None;
            }
            items
        }
        Some(_) => return None,
    };

    Some(Version { core: numbers, pre })
}

/// Сравнение версий по semver: `1.0.1` > `1.0.0`, `1.0.0` > `1.0.0-rc.1`.
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    let a = parse_version(a)?;
    let b = parse_version(b)?;
    Some(
        a.core
            .cmp(&b.core)
            .then_with(|| compare_prerelease(&a.pre, &b.pre)),
    )
}

/// `true`, если `remote` строго новее `local`.
pub fn version_is_newer(remote: &str, local: &str) -> bool {
    matches!(compare_versions(remote, local), Some(Ordering::Greater))
}

/// Версия строго ниже заданной: временная граница `highest_version` при
/// явном откате, чтобы старый установщик пропустил именно выбранный релиз,
/// а не любой подписанный релиз из прошлого.
pub fn predecessor_version(version: &str) -> Option<String> {
    let parsed = parse_version(version)?;
    let [major, minor, patch] = parsed.core;
    if patch > 0 {
        Some(format!("{major}.{minor}.{}", patch - 1))
    } else if minor > 0 {
        Some(format!("{major}.{}.999999", minor - 1))
    } else if major > 0 {
        Some(format!("{}.999999.999999", major - 1))
    } else {
        None
    }
}

fn compare_prerelease(a: &[String], b: &[String]) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => {
            for (x, y) in a.iter().zip(b) {
                let numeric_x = x.bytes().all(|c| c.is_ascii_digit());
                let numeric_y = y.bytes().all(|c| c.is_ascii_digit());
                let order = match (numeric_x, numeric_y) {
                    (true, true) => compare_numeric(x, y),
                    (true, false) => Ordering::Less,
                    (false, true) => Ordering::Greater,
                    (false, false) => x.cmp(y),
                };
                if order != Ordering::Equal {
                    return order;
                }
            }
            a.len().cmp(&b.len())
        }
    }
}

fn compare_numeric(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Разобранная версия (для тестов и сравнения).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    core: [u64; 3],
    pre: Vec<String>,
}

/// Хосты, с которых разрешено скачивать подписанные правила.
///
/// Только GitHub Releases и их CDN: raw-содержимое репозиториев не является
/// релизом и не может быть источником обновления.
pub const RULES_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

/// Общая проверка HTTPS-ссылки: только доверенные хосты и порт 443.
fn validate_https_url(value: &str, hosts: &[&str], label: &str) -> Result<(), String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 2048 {
        return Err(format!("{label} is empty or too long"));
    }
    if value.bytes().any(|b| b <= b' ' || b == b'\\') {
        return Err(format!("{label} contains control or backslash"));
    }
    let rest = value
        .strip_prefix("https://")
        .ok_or_else(|| format!("{label} must use https"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => return Err(format!("{label} has no path")),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("{label} authority is invalid"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !port.is_empty() => (host, Some(port)),
        _ => (authority, None),
    };
    if host.starts_with('[') || host.starts_with('.') || host.ends_with('.') {
        return Err(format!("{label} host is invalid"));
    }
    let host = host.to_ascii_lowercase();
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(format!("{label} host is invalid"));
    }
    if !hosts.contains(&host.as_str()) {
        return Err(format!("{label} host is not allowed: {host}"));
    }
    if let Some(port) = port
        && port != "443"
    {
        return Err(format!("{label} must use port 443"));
    }
    if !path.starts_with('/') {
        return Err(format!("{label} path is invalid"));
    }
    Ok(())
}

/// Проверяет, что ссылка на exe безопасна: HTTPS, разрешённый хост, порт 443.
pub fn validate_download_url(value: &str) -> Result<(), String> {
    validate_https_url(value, DOWNLOAD_HOSTS, "release url")
}

/// Проверяет URL подписанного манифеста/бандла правил (включая тестовые override).
pub fn validate_rules_asset_url(value: &str) -> Result<(), String> {
    validate_https_url(value, RULES_HOSTS, "rules url")
}

/// Разрешён ли хост для скачивания exe.
pub fn is_allowed_download_host(host: &str) -> bool {
    DOWNLOAD_HOSTS.contains(&host)
}

/// SHA-256 байтов в нижнем hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_lower(&digest)
}

/// SHA-256 файла потоком и его размер.
pub fn file_sha256(path: &Path) -> std::io::Result<(u64, String)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total = total.saturating_add(read as u64);
    }
    Ok((total, hex_lower(&hasher.finalize())))
}

/// Хэш пары (manifest, подпись) — commit-маркер для daemon.
pub fn pair_digest(bytes: &[u8], sig: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.update(sig);
    let digest = hasher.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&digest);
    result
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn test_key() -> (SigningKey, String) {
        let mut seed = [0u8; 32];
        seed[0] = 42;
        let key = SigningKey::from_bytes(&seed);
        let public =
            base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes());
        (key, public)
    }

    #[test]
    fn predecessor_is_strictly_below_version() {
        assert_eq!(predecessor_version("2.0.2").as_deref(), Some("2.0.1"));
        assert_eq!(predecessor_version("2.1.0").as_deref(), Some("2.0.999999"));
        assert!(version_is_newer("2.1.0", "2.0.999999"));
        assert_eq!(predecessor_version("0.0.0"), None);
    }

    #[test]
    fn version_ordering() {
        assert!(version_is_newer("1.0.1", "1.0.0"));
        assert!(version_is_newer("1.1.0", "1.0.99"));
        assert!(version_is_newer("v2.0.0", "1.99.99"));
        assert!(!version_is_newer("1.0.0", "1.0.0"));
        assert!(!version_is_newer("1.0.0", "1.0.1"));
        assert!(version_is_newer("1.0.0", "1.0.0-rc.1"));
        assert!(version_is_newer("1.0.0-rc.2", "1.0.0-rc.1"));
        assert!(version_is_newer("1.0.0-beta", "1.0.0-alpha"));
        assert!(version_is_newer("1.0.0-alpha", "1.0.0-1"));
        assert!(version_is_newer("1.0.0-rc.10", "1.0.0-rc.9"));
    }

    #[test]
    fn bad_versions_rejected() {
        for value in ["", "v", "1..0", "1.0.0.0", "1.0-", "1.0.0-rc..1", "1.0.0-!"] {
            assert!(parse_version(value).is_none(), "{value}");
        }
        assert!(parse_version("1").is_some());
        assert!(parse_version("1.2.3+build.5").is_some());
    }

    #[test]
    fn release_signature_roundtrip() {
        let (key, public) = test_key();
        let raw = br#"{"version":"1.0.1","url":"https://github.com/peir36171-code/OTD-Bypass/releases/download/v1.0.1/OTD-Bypass.exe","size":1234,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","min_protocol":8,"notes":"test"}"#;
        let sig = key.sign(raw).to_bytes();
        verify_detached(raw, &sig, &public).unwrap();

        let mut tampered = raw.to_vec();
        tampered[2] = b'X';
        assert!(verify_detached(&tampered, &sig, &public).is_err());
    }

    #[test]
    fn release_manifest_validates() {
        let raw = br#"{"version":"1.0.1","url":"https://github.com/peir36171-code/OTD-Bypass/releases/download/v1.0.1/OTD-Bypass.exe","size":1234,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","min_protocol":8,"notes":"test"}"#;
        let release: ReleaseManifest = serde_json::from_slice(raw).unwrap();
        release.validate().unwrap();

        let mut bad = release.clone();
        bad.url = "http://github.com/x".into();
        assert!(bad.validate().is_err());

        let mut bad = release.clone();
        bad.sha256 = "xyz".into();
        assert!(bad.validate().is_err());

        let mut bad = release.clone();
        bad.size = 0;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn min_protocol_compatibility() {
        let release = ReleaseManifest {
            version: "1.0.2".into(),
            url: "https://github.com/peir36171-code/OTD-Bypass/releases/download/v1.0.2/OTD-Bypass.exe".into(),
            size: 1024,
            sha256: "00".repeat(32),
            min_protocol: 11,
            notes: String::new(),
            published_at: None,
            key_id: None,
        };
        assert!(release.validate().is_ok());
        assert!(!release.is_compatible(10));
        assert!(release.is_compatible(11));
    }

    #[test]
    fn download_urls_are_strict() {
        assert!(validate_download_url(
            "https://github.com/peir36171-code/OTD-Bypass/releases/download/v1.0.0/OTD-Bypass.exe"
        ).is_ok());
        assert!(
            validate_download_url(
                "https://release-assets.githubusercontent.com/github-production-release-asset/x"
            )
            .is_ok()
        );
        for url in [
            "http://github.com/x",
            "https://evil.example/x",
            "https://github.com.evil.example/x",
            "https://user:pass@github.com/x",
            "https://github.com:8443/x",
            "https://localhost/x",
            "https://[::1]/x",
            "https://github.com\\x",
            "https://github.com",
        ] {
            assert!(validate_download_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn rules_asset_urls_are_strict() {
        assert!(validate_rules_asset_url(
            "https://github.com/peir36171-code/OTD-Bypass/releases/latest/download/rules-bundle.json"
        )
        .is_ok());
        assert!(validate_rules_asset_url(
            "https://raw.githubusercontent.com/OTD-Production/zapret-frame-rules/main/manifest.json"
        )
        .is_err());
        for url in [
            "http://github.com/x",
            "https://evil.example/x",
            "https://github.com:8080/x",
            "https://user@github.com/x",
            "https://github.com",
        ] {
            assert!(validate_rules_asset_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn embedded_keys_parse() {
        assert!(parse_public_key(RELEASE_PUBLIC_KEY_B64).is_ok());
        assert!(parse_public_key(MANIFEST_PUBLIC_KEY_B64).is_ok());
    }
}
