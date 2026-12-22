//! Подписанный бандл правил: `manifest.json` + базовые списки `zapret\lists`.
//!
//! Источник списков — `Flowseal/zapret-discord-youtube`. Клиент никогда не доверяет
//! raw GitHub напрямую: бандл собирается и подписывается на машине разработчика
//! тем же ключом манифеста, который вкомпилирован в exe. Это позволяет получать
//! обновления списков автоматически, не давая посторонним возможности подменить
//! правила: подмена не пройдёт проверку Ed25519 до записи на диск.

use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::manifest::Manifest;
use crate::update;

/// Идентификатор ключа бандла правил (совпадает с ключом манифеста).
pub const RULES_BUNDLE_KEY_ID: &str = "otd-rules-2026";
/// Ожидаемый вышестоящий репозиторий; защищает от подмены источника внутри подписанного файла.
pub const RULES_UPSTREAM_REPO: &str = "Flowseal/zapret-discord-youtube";
/// Адрес подписанного бандла в наших GitHub Releases.
pub const RULES_BUNDLE_URL: &str =
    "https://github.com/peir36171-code/OTD-Bypass/releases/latest/download/rules-bundle.json";
/// Адрес подписи бандла.
pub const RULES_BUNDLE_SIGNATURE_URL: &str =
    "https://github.com/peir36171-code/OTD-Bypass/releases/latest/download/rules-bundle.json.sig";

/// Лимит всего бандла (base64 увеличивает текст примерно в 1.33 раза).
pub const MAX_RULES_BUNDLE_BYTES: usize = 8 * 1024 * 1024;
/// Сколько файлов списков может быть в одном бандле.
pub const MAX_RULES_FILES: usize = 32;
/// Максимальный размер одного распакованного файла.
pub const MAX_RULES_FILE_BYTES: usize = 2 * 1024 * 1024;
/// Схема бандла; несовместимые изменения требуют нового значения.
pub const RULES_BUNDLE_SCHEMA: u32 = 1;

/// Подписанное описание бандла правил.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesBundle {
    /// Версия схемы.
    pub schema: u32,
    /// Идентификатор ключа; должен совпадать с вкомпилированным.
    pub key_id: String,
    /// Версия правил (формат `2026.11-flowseal-21`).
    pub rules_version: String,
    /// Источник списков.
    pub upstream_repo: String,
    /// Тег или commit вышестоящего репозитория.
    pub upstream_ref: String,
    /// Когда собран бандл (ISO-8601 или произвольная подпись даты).
    #[serde(default)]
    pub published_at: Option<String>,
    /// Краткое описание изменений.
    #[serde(default)]
    pub notes: String,
    /// Те самые байты `manifest.json` в Base64 (по ним считается подпись).
    pub manifest_b64: String,
    /// Подпись манифеста в Base64 (проверяется вкомпилированным ключом).
    pub manifest_sig_b64: String,
    /// Файлы списков, которые разрешено обновлять.
    #[serde(default)]
    pub files: Vec<RulesBundleFile>,
}

/// Один файл списка внутри бандла.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesBundleFile {
    /// Относительный путь: только `zapret/lists/<name>.txt`.
    pub path: String,
    /// SHA-256 распакованного содержимого (hex, нижний регистр).
    pub sha256: String,
    /// Содержимое файла в Base64.
    pub content_b64: String,
}

impl RulesBundle {
    /// Проверяет структуру и политику путей до любой записи на диск.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != RULES_BUNDLE_SCHEMA {
            return Err(format!("неизвестная схема бандла правил: {}", self.schema));
        }
        if self.key_id != RULES_BUNDLE_KEY_ID {
            return Err(format!("чужой key_id бандла: {}", self.key_id));
        }
        if self.rules_version.is_empty() || self.rules_version.len() > 64 {
            return Err("некорректная rules_version".into());
        }
        if self.upstream_repo != RULES_UPSTREAM_REPO {
            return Err(format!("чужой источник правил: {}", self.upstream_repo));
        }
        if self.upstream_ref.is_empty()
            || self.upstream_ref.len() > 128
            || !self
                .upstream_ref
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return Err("некорректная ссылка на версию Flowseal".into());
        }
        if self.notes.len() > 2000 {
            return Err("слишком длинные заметки бандла".into());
        }
        if self.manifest_b64.is_empty() || self.manifest_sig_b64.is_empty() {
            return Err("в бандле нет манифеста или подписи".into());
        }
        if self.files.len() > MAX_RULES_FILES {
            return Err(format!("слишком много файлов: {}", self.files.len()));
        }
        for file in &self.files {
            if !is_allowed_rules_path(&file.path) {
                return Err(format!("запрещённый путь в бандле: {}", file.path));
            }
            if file.sha256.len() != 64 || !file.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("некорректный SHA-256 для {}", file.path));
            }
        }
        Ok(())
    }

    /// Возвращает подписанные байты манифеста и его подпись.
    ///
    /// Подпись манифеста проверяется отдельно: бандл мог быть подписан ключом
    /// разработчика, но сам манифест обязан проходить ту же проверку, что и
    /// при обычном обновлении правил.
    pub fn manifest_parts(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        let raw = decode_base64(&self.manifest_b64, "manifest")?;
        let sig = decode_base64(&self.manifest_sig_b64, "manifest signature")?;
        if raw.len() > 4 * 1024 * 1024 {
            return Err("manifest в бандле слишком большой".into());
        }
        update::verify_detached(&raw, &sig, update::MANIFEST_PUBLIC_KEY_B64)?;
        let manifest: Manifest =
            serde_json::from_slice(&raw).map_err(|e| format!("manifest in bundle: {e}"))?;
        if manifest.strategies.is_empty() {
            return Err("manifest в бандле без стратегий".into());
        }
        // Иначе подписанный бандл с версией+N мог бы установить манифест с
        // версией-N и вызвать бесконечные «обновления» при каждом опросе.
        if manifest.rules_version != self.rules_version {
            return Err("версия правил в манифесте не совпадает с версией бандла".into());
        }
        Ok((raw, sig))
    }

    /// Распаковывает и проверяет SHA-256 каждого файла списка.
    pub fn decoded_files(&self) -> Result<Vec<(String, Vec<u8>)>, String> {
        let mut total = 0usize;
        self.files
            .iter()
            .map(|file| {
                let bytes = decode_base64(&file.content_b64, &file.path)?;
                if bytes.is_empty() || bytes.len() > MAX_RULES_FILE_BYTES {
                    return Err(format!("некорректный размер {}", file.path));
                }
                total = total.saturating_add(bytes.len());
                if total > 8 * 1024 * 1024 {
                    return Err("бандл списков слишком большой".into());
                }
                let digest = hex_sha256(&bytes);
                if !digest.eq_ignore_ascii_case(&file.sha256) {
                    return Err(format!("SHA-256 не совпал для {}", file.path));
                }
                Ok((file.path.clone(), bytes))
            })
            .collect()
    }
}

/// Проверяет подпись бандла и разбирает его. До проверки ничего не пишется на диск.
pub fn verify_rules_bundle(raw: &[u8], sig: &[u8]) -> Result<RulesBundle, String> {
    if raw.len() > MAX_RULES_BUNDLE_BYTES {
        return Err("бандл правил слишком большой".into());
    }
    update::verify_detached(raw, sig, update::MANIFEST_PUBLIC_KEY_B64)?;
    let bundle: RulesBundle =
        serde_json::from_slice(raw).map_err(|e| format!("rules bundle JSON: {e}"))?;
    bundle.validate()?;
    Ok(bundle)
}

/// Разрешены только базовые списки; пользовательские файлы обновлением не трогаются.
pub fn is_allowed_rules_path(path: &str) -> bool {
    let Some(name) = path.strip_prefix("zapret/lists/") else {
        return false;
    };
    if name.is_empty()
        || name.contains(['/', '\\'])
        || !name.ends_with(".txt")
        || name.starts_with('.')
    {
        return false;
    }
    !matches!(
        name,
        "list-general-user.txt" | "list-exclude-user.txt" | "ipset-exclude-user.txt"
    )
}

/// Числовой «вес» версии правил: все группы цифр по порядку.
///
/// Ожидаемый формат — `YYYY.MM-flowseal-N` (например `2026.11-flowseal-22`).
/// группы сравниваются как числа, поэтому `...-9` < `...-10`. Сравнение
/// Сравнение разных форматов (например `2026.11.5`) носит справочный характер:
/// монотонность гарантируется только для одного формата версий.
pub fn rules_version_rank(version: &str) -> Vec<u64> {
    let mut rank = Vec::new();
    let mut current = String::new();
    for ch in version.chars() {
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

/// `true`, если версия `candidate` действительно новее установленной.
pub fn rules_version_is_newer(current: &str, candidate: &str) -> bool {
    rules_version_rank(candidate) > rules_version_rank(current)
}

fn decode_base64(value: &str, label: &str) -> Result<Vec<u8>, String> {
    if value.len() > MAX_RULES_BUNDLE_BYTES {
        return Err(format!("{label}: слишком длинный Base64"));
    }
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|e| format!("{label}: некорректный Base64: {e}"))
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut text = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut text, "{byte:02x}");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_paths_exclude_user_lists() {
        assert!(is_allowed_rules_path("zapret/lists/list-general.txt"));
        assert!(is_allowed_rules_path("zapret/lists/ipset-all.txt"));
        assert!(!is_allowed_rules_path("zapret/lists/list-general-user.txt"));
        assert!(!is_allowed_rules_path("zapret/lists/list-exclude-user.txt"));
        assert!(!is_allowed_rules_path("zapret/lists/../../evil.txt"));
        assert!(!is_allowed_rules_path("manifest.json"));
    }

    #[test]
    fn rules_version_comparison() {
        assert!(rules_version_is_newer(
            "2026.11-flowseal-21",
            "2026.11-flowseal-22"
        ));
        assert!(rules_version_is_newer(
            "2026.10-flowseal-9",
            "2026.11-flowseal-1"
        ));
        assert!(!rules_version_is_newer(
            "2026.11-flowseal-21",
            "2026.11-flowseal-21"
        ));
        assert!(!rules_version_is_newer(
            "2026.11-flowseal-21",
            "2026.11-old"
        ));
    }
}
