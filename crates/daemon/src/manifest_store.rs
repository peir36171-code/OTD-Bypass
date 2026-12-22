//! Загрузка manifest.json (локальный или встроенный), проверка подписи Ed25519.

use std::path::Path;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use shared::Manifest;

use crate::error::{DaemonError, Result};
use crate::paths;

/// Подпись манифеста: base64(payload-подпись) в отдельном файле `.sig`.
pub const SIGNATURE_EXT: &str = "sig";
/// Маркер согласованности пары `manifest.json` + `.sig`.
pub const COMMIT_EXT: &str = "commit";

/// Путь к маркеру согласованности рядом с манифестом.
pub fn commit_path(path: &Path) -> Result<std::path::PathBuf> {
    Ok(path.with_extension(COMMIT_EXT))
}

/// Хэш пары (манифест, подпись) — используется как commit-маркер.
pub fn pair_digest(bytes: &[u8], sig: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.update(sig);
    let digest = hasher.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&digest);
    result
}

/// Загружает манифест с диска и проверяет подпись.
///
/// Формат: `manifest.json` + `manifest.json.sig` (Ed25519-подпись байтов манифеста).
/// Если рядом есть commit-маркер, проверяется и согласованность пары: это
/// защищает от половинчатой замены файлов при неожиданном завершении службы.
pub fn load_verified(path: &Path, key: &VerifyingKey) -> Result<Manifest> {
    let bytes = std::fs::read(path)?;
    let sig_path = path.with_extension(SIGNATURE_EXT);
    let sig_bytes = std::fs::read(sig_path)?;
    let commit = commit_path(path)?;
    if commit.exists() {
        let expected = std::fs::read(commit)?;
        if expected.as_slice() != pair_digest(&bytes, &sig_bytes) {
            return Err(DaemonError::Manifest("manifest pair not committed".into()));
        }
    }
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| DaemonError::Manifest(format!("bad signature: {e}")))?;

    key.verify(&bytes, &sig)
        .map_err(|_| DaemonError::Manifest("signature mismatch".into()))?;

    let mut manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|e| DaemonError::Manifest(e.to_string()))?;
    manifest.deduplicate_strategies();
    Ok(manifest)
}

/// Загружает манифест без проверки подписи (локальный fallback, встроенные правила).
pub fn load_unverified(path: &Path) -> Result<Manifest> {
    let bytes = std::fs::read(path)?;
    let mut manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|e| DaemonError::Manifest(e.to_string()))?;
    manifest.deduplicate_strategies();
    Ok(manifest)
}

/// Путь манифеста в ProgramData.
pub fn local_manifest_path() -> Result<std::path::PathBuf> {
    paths::manifest_path()
}

/// Парсит публичный ключ манифеста из base64.
pub fn parse_public_key(b64: &str) -> Result<VerifyingKey> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| DaemonError::Manifest(format!("bad public key: {e}")))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| DaemonError::Manifest("public key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| DaemonError::Manifest(format!("bad public key: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_manifest(dir: &Path) -> (std::path::PathBuf, VerifyingKey) {
        use ed25519_dalek::{Signer, SigningKey};

        let mut seed = [0u8; 32];
        seed[0] = 1;
        let keypair = SigningKey::from_bytes(&seed);
        let manifest = Manifest {
            version: 1,
            rules_version: "test".into(),
            services: vec![],
            strategies: vec![],
            providers: vec![],
            anticheat_processes: vec![],
            ui_controls: vec![],
            public_key: String::new(),
        };
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let path = dir.join("manifest.json");
        std::fs::write(&path, &bytes).unwrap();
        std::fs::write(
            path.with_extension(SIGNATURE_EXT),
            keypair.sign(&bytes).to_bytes(),
        )
        .unwrap();
        (path, keypair.verifying_key())
    }

    #[test]
    fn verified_manifest_loads() {
        let dir = std::env::temp_dir().join(format!("otd-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (path, vk) = write_manifest(&dir);
        let manifest = load_verified(&path, &vk).unwrap();
        assert_eq!(manifest.version, 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn bundled_manifest_is_valid_and_complete() {
        let manifest: Manifest =
            serde_json::from_str(include_str!("../../../assets/manifest.json")).unwrap();
        assert!(
            manifest.strategies.len() >= 20,
            "all Flowseal presets expected"
        );
        assert!(!manifest.services.is_empty());

        let assets = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("assets");
        assert!(assets.exists(), "assets dir missing: {}", assets.display());

        for preset in &manifest.strategies {
            assert!(!preset.args.is_empty(), "{} has no args", preset.id);
            for arg in &preset.args {
                if let Some((_, rest)) = arg.split_once("{BIN}") {
                    let path = assets.join("zapret").join("bin").join(rest);
                    assert!(path.exists(), "{}: missing {}", preset.id, path.display());
                }
                if let Some((_, rest)) = arg.split_once("{LISTS}") {
                    let path = assets.join("zapret").join("lists").join(rest);
                    assert!(path.exists(), "{}: missing {}", preset.id, path.display());
                }
            }
        }
    }

    #[test]
    fn tampered_manifest_rejected() {
        let dir = std::env::temp_dir().join(format!("otd-tamper-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (path, vk) = write_manifest(&dir);
        // Портим манифест после подписания
        std::fs::write(&path, b"{\"version\": 2}").unwrap();
        assert!(load_verified(&path, &vk).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn uncommitted_pair_rejected() {
        let dir = std::env::temp_dir().join(format!("otd-uncommitted-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (path, vk) = write_manifest(&dir);
        let bytes = std::fs::read(&path).unwrap();
        let sig = std::fs::read(path.with_extension(SIGNATURE_EXT)).unwrap();
        std::fs::write(commit_path(&path).unwrap(), pair_digest(&bytes, &sig)).unwrap();
        assert!(load_verified(&path, &vk).is_ok());

        // Имитация половинчатой замены: новая подпись + старый манифест.
        std::fs::write(path.with_extension(SIGNATURE_EXT), [7u8; 64]).unwrap();
        assert!(load_verified(&path, &vk).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
