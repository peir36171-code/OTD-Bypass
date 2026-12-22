//! Определение провайдера (ASN) и региона по внешнему IP.
//!
//! Легкий HTTPS-запрос к открытому GeoIP/ASN-эндпоинту; полученный номер
//! автономной системы сопоставляется с тегами манифеста для сортировки стратегий.
//!
//! Форматы ответов различаются:
//! - `ifconfig.co/json`: `{"asn":"AS12389","asn_org":"Rostelecom","region_name":"Moscow"}`
//! - `ipinfo.io/json`: `{"org":"AS12389 Rostelecom","region":"Moscow"}`

use std::time::Duration;

use shared::ProviderInfo;

use crate::error::{DaemonError, Result};

/// Эндпоинты ASN-детекции (пробуем по очереди до первого успеха).
const ASN_ENDPOINTS: &[&str] = &["https://ifconfig.co/json", "https://ipinfo.io/json"];

/// Ответ ifconfig.co / ipinfo.io (объединенная схема).
#[derive(serde::Deserialize)]
struct GenericIpResponse {
    #[serde(default)]
    asn: Option<String>,
    #[serde(default)]
    asn_org: Option<String>,
    #[serde(default)]
    org: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    region_name: Option<String>,
}

/// Результат ASN-детекции.
#[derive(Debug, Clone)]
pub struct AsnInfo {
    /// Информация о провайдере для UI.
    pub provider: ProviderInfo,
    /// Регион (например, `Moscow`).
    pub region: Option<String>,
}

/// Определяет провайдера и регион через внешний ASN-сервис.
pub async fn detect(client: &reqwest::Client) -> Result<AsnInfo> {
    let mut last_err: Option<String> = None;

    for url in ASN_ENDPOINTS {
        match client
            .get(*url)
            .timeout(Duration::from_secs(8))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let body = resp
                    .text()
                    .await
                    .map_err(|e| DaemonError::Asn(e.to_string()))?;
                match parse_response(&body) {
                    Some(info) => return Ok(info),
                    None => last_err = Some(format!("unparseable response from {url}")),
                }
            }
            Ok(resp) => last_err = Some(format!("{url} returned {}", resp.status())),
            Err(e) => last_err = Some(format!("{url}: {e}")),
        }
    }

    Err(DaemonError::Asn(
        last_err.unwrap_or_else(|| "all ASN endpoints failed".into()),
    ))
}

/// Парсит ответ любого из эндпоинтов.
fn parse_response(body: &str) -> Option<AsnInfo> {
    let generic: GenericIpResponse = serde_json::from_str(body).ok()?;

    // ipinfo кладет ASN в начало поля org: "AS12389 Rostelecom".
    let (asn, org_from_prefix) = match generic.asn.as_deref() {
        Some(asn) if is_asn(asn) => (normalize_asn(asn), None),
        _ => match generic.org.as_deref() {
            Some(org) => match split_asn_org(org) {
                Some((asn, name)) => (asn, Some(name.to_string())),
                None => return None,
            },
            None => return None,
        },
    };

    let name = generic
        .asn_org
        .or(org_from_prefix)
        .or(generic.org)
        .map(|n| clean_org_name(&n))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "Unknown".to_string());

    Some(AsnInfo {
        provider: ProviderInfo { asn, name },
        region: generic.region_name.or(generic.region),
    })
}

fn is_asn(value: &str) -> bool {
    split_asn_org(value).is_some()
}

/// Делит "AS12389 Rostelecom" на номер и имя.
fn split_asn_org(value: &str) -> Option<(String, &str)> {
    let value = value.trim();
    let rest = value
        .strip_prefix("AS")
        .or_else(|| value.strip_prefix("as"))?;
    let digits_end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if digits_end == 0 {
        return None;
    }
    let digits = &rest[..digits_end];
    let name = rest[digits_end..].trim();
    Some((format!("AS{digits}"), name))
}

fn normalize_asn(value: &str) -> String {
    split_asn_org(value)
        .map(|(asn, _)| asn)
        .unwrap_or_else(|| value.trim().to_ascii_uppercase())
}

fn clean_org_name(value: &str) -> String {
    let value = value.trim();
    if let Some((_, name)) = split_asn_org(value) {
        return name.to_string();
    }
    value.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ifconfig_response() {
        let body =
            r#"{"ip":"1.2.3.4","asn":"AS12389","asn_org":"Rostelecom","region_name":"Moscow"}"#;
        let info = parse_response(body).unwrap();
        assert_eq!(info.provider.asn, "AS12389");
        assert_eq!(info.provider.name, "Rostelecom");
        assert_eq!(info.region.as_deref(), Some("Moscow"));
    }

    #[test]
    fn parses_ipinfo_org_prefix() {
        let body = r#"{"ip":"1.2.3.4","org":"AS8359 MTS PJSC","region":"Moscow"}"#;
        let info = parse_response(body).unwrap();
        assert_eq!(info.provider.asn, "AS8359");
        assert_eq!(info.provider.name, "MTS PJSC");
        assert_eq!(info.region.as_deref(), Some("Moscow"));
    }

    #[test]
    fn rejects_bad_asn() {
        let body = r#"{"ip":"1.2.3.4","asn":"12389","org":"ROSTELECOM"}"#;
        assert!(parse_response(body).is_none());
    }
}
