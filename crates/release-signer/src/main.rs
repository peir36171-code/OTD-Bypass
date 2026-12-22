//! Инструмент выпуска OTD-Bypass: ключи Ed25519, подпись `release.json`
//! и подпись `assets/manifest.sig`.
//!
//! Запускается только на машине сборки. Приватные ключи нельзя класть в
//! репозиторий и нельзя передавать в CI без отдельного решения.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use shared::rules_bundle::{
    RULES_BUNDLE_KEY_ID, RulesBundle, RulesBundleFile, is_allowed_rules_path,
};
use shared::update::{ReleaseManifest, sha256_hex};

fn main() {
    if let Err(error) = run() {
        eprintln!("release-signer: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => keygen(&args[1..]),
        Some("sign") => sign_release(&args[1..]),
        Some("sign-manifest") => sign_manifest(&args[1..]),
        Some("sign-rules") => sign_rules(&args[1..]),
        Some("verify-rules") => verify_rules_file(&args[1..]),
        Some("verify-manifest") => verify_manifest_file(&args[1..]),
        Some("verify-release") => verify_release_file(&args[1..]),
        _ => Err(
            "usage: release-signer <keygen|sign|sign-manifest|sign-rules|verify-rules|verify-manifest|verify-release> [options]"
                .into(),
        ),
    }
}

fn keygen(args: &[String]) -> Result<(), String> {
    let out = required(args, "--out")?;
    let private_path = PathBuf::from(format!("{out}-private.key"));
    let public_path = PathBuf::from(format!("{out}-public.b64"));

    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("getrandom: {e}"))?;
    let key = SigningKey::from_bytes(&seed);
    let private = base64::engine::general_purpose::STANDARD.encode(seed);
    let public = base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes());

    write_new(&private_path, private.as_bytes())?;
    write_new(&public_path, public.as_bytes())?;
    println!("private key: {}", private_path.display());
    println!("public key:  {}", public_path.display());
    println!("public b64:  {public}");
    println!("Переместите private.key в офлайн-хранилище и удалите из репозитория.");
    Ok(())
}

fn sign_release(args: &[String]) -> Result<(), String> {
    let key_path = required(args, "--key")?;
    let exe = required(args, "--exe")?;
    let version = required(args, "--version")?;
    let url = required(args, "--url")?;
    let out_dir = required(args, "--out")?;
    let notes = match optional(args, "--notes-file") {
        Some(path) => {
            // UTF-8 с BOM приходит из PowerShell Set-Content: BOM в notes не нужен.
            fs::read_to_string(path)
                .map_err(|e| format!("notes: {e}"))?
                .trim_start_matches('\u{feff}')
                .to_string()
        }
        None => String::new(),
    };
    let min_protocol = match optional(args, "--min-protocol") {
        Some(value) => value
            .parse::<u32>()
            .map_err(|e| format!("min-protocol: {e}"))?,
        None => shared::update::MIN_UPGRADABLE_PROTOCOL,
    };
    let key_id = optional(args, "--key-id").unwrap_or("otd-release-2026");

    let key = load_key(key_path)?;
    let (size, sha256) =
        shared::update::file_sha256(Path::new(exe)).map_err(|e| format!("hash {exe}: {e}"))?;
    let release = ReleaseManifest {
        version: version.to_string(),
        url: url.to_string(),
        size,
        sha256,
        min_protocol,
        notes,
        published_at: None,
        key_id: Some(key_id.to_string()),
    };
    release.validate()?;

    let raw = serde_json::to_vec_pretty(&release).map_err(|e| format!("json: {e}"))?;
    let sig = key.sign(&raw).to_bytes();
    let out = Path::new(out_dir);
    fs::create_dir_all(out).map_err(|e| format!("create {}: {e}", out.display()))?;
    fs::write(out.join("release.json"), &raw).map_err(|e| format!("release.json: {e}"))?;
    fs::write(out.join("release.json.sig"), sig).map_err(|e| format!("release.json.sig: {e}"))?;

    println!("version: {version}");
    println!("size:    {size}");
    println!("sha256:  {}", release.sha256);
    println!("signed:  {}", out.display());
    Ok(())
}

fn sign_manifest(args: &[String]) -> Result<(), String> {
    let key_path = required(args, "--key")?;
    let input = required(args, "--in")?;
    let output = required(args, "--out")?;
    let key = load_key(key_path)?;

    let raw = fs::read(input).map_err(|e| format!("read {input}: {e}"))?;
    // Проверяем, что подписываем именно манифест правил.
    let manifest: shared::Manifest =
        serde_json::from_slice(&raw).map_err(|e| format!("manifest: {e}"))?;
    if manifest.strategies.is_empty() {
        return Err("manifest has no strategies".into());
    }
    let sig = key.sign(&raw).to_bytes();
    fs::write(output, sig).map_err(|e| format!("write {output}: {e}"))?;
    println!("signed manifest: {output}");
    println!("sha256: {}", sha256_hex(&raw));
    Ok(())
}

/// Собирает и подписывает бандл правил: манифест + базовые списки `zapret\lists`.
///
/// Пользовательские списки `*-user.txt` в бандл не попадают — схема их прямо
/// запрещает. Перед публикацией подпись проверяется командой `verify-rules`.
fn sign_rules(args: &[String]) -> Result<(), String> {
    let key_path = required(args, "--key")?;
    let manifest_path = required(args, "--manifest")?;
    let manifest_sig_path = required(args, "--manifest-sig")?;
    let lists_dir = required(args, "--lists-dir")?;
    let rules_version = required(args, "--rules-version")?;
    let upstream_ref = required(args, "--upstream-ref")?;
    let output = required(args, "--out")?;
    let notes = match optional(args, "--notes-file") {
        Some(path) => fs::read_to_string(path)
            .map_err(|e| format!("notes: {e}"))?
            .trim_start_matches('\u{feff}')
            .to_string(),
        None => String::new(),
    };
    let key = load_key(key_path)?;

    let manifest_raw = fs::read(manifest_path).map_err(|e| format!("read manifest: {e}"))?;
    let manifest_sig =
        fs::read(manifest_sig_path).map_err(|e| format!("read manifest signature: {e}"))?;
    shared::update::verify_detached(
        &manifest_raw,
        &manifest_sig,
        shared::update::MANIFEST_PUBLIC_KEY_B64,
    )
    .map_err(|e| format!("manifest signature: {e}"))?;
    let manifest: shared::Manifest =
        serde_json::from_slice(&manifest_raw).map_err(|e| format!("manifest json: {e}"))?;
    // Версия бандла обязательно равна версии манифеста: иначе после установки
    // manifest.rules_version останется старой и плашка обновления не снимется.
    if manifest.rules_version != rules_version {
        return Err(format!(
            "manifest.rules_version ({}) не совпадает с --rules-version ({})",
            manifest.rules_version, rules_version
        ));
    }

    let mut files = Vec::new();
    let entries = fs::read_dir(lists_dir).map_err(|e| format!("read lists dir: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read dir entry: {e}"))?;
        if !entry
            .file_type()
            .map_err(|e| format!("file type: {e}"))?
            .is_file()
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".txt") || !is_allowed_rules_path(&format!("zapret/lists/{name}")) {
            continue;
        }
        let bytes = fs::read(entry.path()).map_err(|e| format!("read {name}: {e}"))?;
        files.push(RulesBundleFile {
            path: format!("zapret/lists/{name}"),
            sha256: sha256_hex(&bytes),
            content_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    if files.is_empty() {
        return Err("no base lists found; --lists-dir is empty".into());
    }

    let bundle = RulesBundle {
        schema: shared::rules_bundle::RULES_BUNDLE_SCHEMA,
        key_id: RULES_BUNDLE_KEY_ID.to_string(),
        rules_version: rules_version.to_string(),
        upstream_repo: shared::rules_bundle::RULES_UPSTREAM_REPO.to_string(),
        upstream_ref: upstream_ref.to_string(),
        published_at: None,
        notes,
        manifest_b64: base64::engine::general_purpose::STANDARD.encode(manifest_raw),
        manifest_sig_b64: base64::engine::general_purpose::STANDARD.encode(manifest_sig),
        files,
    };
    bundle.validate()?;
    // manifest_parts ещё раз проверяет вложенную подпись — защита от того,
    // что в бандл положили другой манифест, не тот что подписан снаружи.
    bundle.manifest_parts()?;

    let raw = serde_json::to_vec_pretty(&bundle).map_err(|e| format!("json: {e}"))?;
    let sig = key.sign(&raw).to_bytes();
    fs::write(output, &raw).map_err(|e| format!("write {output}: {e}"))?;
    let sig_path = format!("{output}.sig");
    fs::write(&sig_path, sig).map_err(|e| format!("write {sig_path}: {e}"))?;

    println!("rules bundle: {output}");
    println!("signature:    {sig_path}");
    println!("rules:        {rules_version} ({})", bundle.files.len());
    Ok(())
}

/// Проверяет подписанный бандл вкомпилированным ключом манифеста.
fn verify_rules_file(args: &[String]) -> Result<(), String> {
    let input = required(args, "--in")?;
    let sig_path = optional(args, "--sig")
        .map(str::to_string)
        .unwrap_or_else(|| format!("{input}.sig"));
    let raw = fs::read(input).map_err(|e| format!("read {input}: {e}"))?;
    let sig = fs::read(&sig_path).map_err(|e| format!("read {sig_path}: {e}"))?;
    let bundle = shared::rules_bundle::verify_rules_bundle(&raw, &sig)
        .map_err(|e| format!("rules bundle signature: {e}"))?;
    let files = bundle
        .decoded_files()
        .map_err(|e| format!("rules bundle contents: {e}"))?;
    println!(
        "rules bundle ok: version={} upstream={} files={}",
        bundle.rules_version,
        bundle.upstream_ref,
        files.len()
    );
    Ok(())
}

/// Проверяет `manifest.json` + `manifest.sig` вкомпилированным ключом манифеста.
fn verify_manifest_file(args: &[String]) -> Result<(), String> {
    let input = required(args, "--in")?;
    let sig_path = optional(args, "--sig")
        .map(str::to_string)
        .unwrap_or_else(|| format!("{input}.sig"));
    let raw = fs::read(input).map_err(|e| format!("read {input}: {e}"))?;
    let sig = fs::read(&sig_path).map_err(|e| format!("read {sig_path}: {e}"))?;
    shared::update::verify_manifest(&raw, &sig).map_err(|e| format!("manifest signature: {e}"))?;
    println!("manifest signature ok: {input}");
    Ok(())
}

/// Проверяет `release.json` вкомпилированным ключом релизов.
fn verify_release_file(args: &[String]) -> Result<(), String> {
    let input = required(args, "--in")?;
    let sig_path = optional(args, "--sig")
        .map(str::to_string)
        .unwrap_or_else(|| format!("{input}.sig"));
    let raw = fs::read(input).map_err(|e| format!("read {input}: {e}"))?;
    let sig = fs::read(&sig_path).map_err(|e| format!("read {sig_path}: {e}"))?;
    let release = shared::update::verify_release(&raw, &sig)
        .map_err(|e| format!("release signature: {e}"))?;
    println!(
        "release signature ok: version={} size={} proto={}",
        release.version, release.size, release.min_protocol
    );
    Ok(())
}

fn load_key(path: &str) -> Result<SigningKey, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read key {path}: {e}"))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|e| format!("decode key: {e}"))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "private key must be 32 bytes".to_string())?;
    Ok(SigningKey::from_bytes(&seed))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))
}

fn required<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    optional(args, name).ok_or_else(|| format!("missing {name}"))
}

fn optional<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].as_str())
}
