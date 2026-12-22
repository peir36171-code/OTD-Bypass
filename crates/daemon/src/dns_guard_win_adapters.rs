//! WinAPI для Smart DNS Guard (windows 0.62.2).
//!
//! Модуль является единственной FFI-границей DNS Guard: наружу выходят
//! только owned-снимки адаптеров и owned-результаты. Указатели системы,
//! ссылки на буфер `GetAdaptersAddresses` и непроверенные длины за пределы
//! маленьких обёрток не выпускаются.

use std::net::IpAddr;

use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
    DNS_SETTING_NAMESERVER, GET_ADAPTERS_ADDRESSES_FLAGS, GetAdaptersAddresses,
    IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DNS_SERVER_ADDRESS_XP, IP_ADAPTER_GATEWAY_ADDRESS_LH,
    SetInterfaceDnsSettings,
};
use windows::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows::Win32::Networking::WinSock::{AF_UNSPEC, SOCKADDR};
use windows::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
    RegGetValueW, RegSetKeyValueW,
};
use windows::core::{GUID, PCWSTR, PWSTR};

use super::{
    AdapterIdentity, AdapterSnapshot, DnsFamily, DnsFamilyTarget, DnsTarget, dns_target_matches,
    find_adapter_index, netsh_dns_commands, normalize_guid, parse_sockaddr_ip,
    registry_name_server_is_automatic,
};
use crate::error::{DaemonError, Result};

const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_NO_DATA: u32 = 232;
const ERROR_MORE_DATA: u32 = 234;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
/// `GAA_FLAG_INCLUDE_GATEWAYS`: без него `FirstGatewayAddress` не заполняется.
const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x0080;
const MAX_ADAPTERS: usize = 1024;
const MAX_CHAIN_ENTRIES: usize = 256;
/// Разумный верхний предел friendly name: строка без NUL внутри этого
/// предела и системного буфера считается повреждённой, а не читается дальше.
const MAX_FRIENDLY_NAME_UNITS: usize = 1024;
const READBACK_ATTEMPTS: usize = 5;

/// Диапазон байтов буфера, который система заполнила для
/// `GetAdaptersAddresses`. Все указатели внутри проверяются по нему до чтения.
#[derive(Clone, Copy)]
struct BufferRange {
    start: usize,
    end: usize,
}

impl BufferRange {
    fn contains<T>(self, ptr: *const T, len: usize, align: usize) -> bool {
        if ptr.is_null() || align == 0 {
            return false;
        }
        let addr = ptr as usize;
        addr.is_multiple_of(align)
            && addr >= self.start
            && addr.checked_add(len).is_some_and(|end| end <= self.end)
    }
}

fn malformed_adapter_buffer(reason: &str) -> DaemonError {
    DaemonError::Windows(format!("malformed GetAdaptersAddresses buffer: {reason}"))
}

/// `Length` структуры обязан покрывать все поля, которые мы читаем, и не
/// выходить за оставшуюся часть системного буфера.
fn validate_structure_length(
    length: u32,
    minimum: usize,
    remaining: usize,
    what: &str,
) -> Result<()> {
    let length = length as usize;
    if length < minimum {
        return Err(malformed_adapter_buffer(&format!(
            "{what} Length {length} is smaller than required {minimum}"
        )));
    }
    if length > remaining {
        return Err(malformed_adapter_buffer(&format!(
            "{what} Length {length} exceeds remaining buffer {remaining}"
        )));
    }
    Ok(())
}

/// Чистый ограниченный разбор UTF-16: NUL обязан встретиться не позже
/// `MAX_FRIENDLY_NAME_UNITS`, битые surrogate-пары — ошибка, а не пустое имя.
fn parse_bounded_utf16(units: &[u16]) -> Result<String> {
    let end = units
        .iter()
        .take(MAX_FRIENDLY_NAME_UNITS + 1)
        .position(|unit| *unit == 0)
        .ok_or_else(|| {
            malformed_adapter_buffer("friendly name is not NUL-terminated within bounds")
        })?;
    String::from_utf16(&units[..end])
        .map_err(|_| malformed_adapter_buffer("friendly name is not valid UTF-16"))
}

fn wstr_to_string(value: PWSTR, range: BufferRange) -> Result<String> {
    if value.is_null() {
        return Err(malformed_adapter_buffer("friendly name pointer is null"));
    }
    let ptr = value.as_ptr();
    if !range.contains(ptr, 2, 2) {
        return Err(malformed_adapter_buffer(
            "friendly name pointer is outside the system buffer",
        ));
    }
    let available_units = (range.end - ptr as usize) / 2;
    // SAFETY: ptr выровнен на 2 и весь диапазон available_units*2 байт лежит
    // внутри буфера GetAdaptersAddresses; срез живёт только на время
    // ограниченного сканирования до NUL и наружу не выходит, результат —
    // owned String.
    let units = unsafe { std::slice::from_raw_parts(ptr, available_units) };
    parse_bounded_utf16(units)
}

/// Собрать owned-снимки адаптеров. Реестр читается уже после освобождения
/// системного буфера, поэтому ссылки на него в снимках не остаются.
///
/// Ошибка перечисления возвращается как `Err`, а не как пустой список:
/// пустой список означает только успешно подтверждённое отсутствие
/// адаптеров и не должен превращать неизвестное состояние DNS Guard в
/// достоверное `applied=false`.
pub fn adapter_snapshots() -> Result<Vec<AdapterSnapshot>> {
    let mut snapshots = enumerate_adapters()?;
    for snapshot in &mut snapshots {
        let Some(guid) = snapshot.guid.as_deref() else {
            continue;
        };
        snapshot.dhcp_v4 = match read_registry_name_server(guid, DnsFamily::V4) {
            Ok(value) => Some(registry_name_server_is_automatic(value.as_deref())),
            Err(_) => None,
        };
        snapshot.dhcp_v6 = match read_registry_name_server(guid, DnsFamily::V6) {
            Ok(value) => Some(registry_name_server_is_automatic(value.as_deref())),
            Err(_) => None,
        };
    }
    Ok(snapshots)
}

fn enumerate_adapters() -> Result<Vec<AdapterSnapshot>> {
    let family = AF_UNSPEC.0 as u32;
    let flags = GET_ADAPTERS_ADDRESSES_FLAGS(GAA_FLAG_INCLUDE_GATEWAYS);
    let mut size = 0u32;
    // SAFETY: первый вызов только запрашивает размер: буфер не передан,
    // size — валидный out-параметр на время вызова.
    let first_result = unsafe { GetAdaptersAddresses(family, flags, None, None, &mut size) };
    if size == 0 {
        return if first_result == ERROR_SUCCESS || first_result == ERROR_NO_DATA {
            Ok(Vec::new())
        } else {
            Err(DaemonError::Windows(format!(
                "GetAdaptersAddresses size query failed with Windows error {first_result}"
            )))
        };
    }

    for _ in 0..3 {
        // Vec<u64> даёт выравнивание 8 байт, требуемое IP_ADAPTER_ADDRESSES_LH
        // на 64-битной Windows; Vec<u8> такого выравнивания не гарантирует.
        let words = (size as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buffer = vec![0u64; words];
        let head = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let mut capacity = size;
        // SAFETY: head указывает на выровненный записываемый буфер размером
        // не меньше capacity байт; capacity — валидный in/out размер.
        let result =
            unsafe { GetAdaptersAddresses(family, flags, None, Some(head), &mut capacity) };
        if result == ERROR_SUCCESS {
            if capacity > size {
                return Err(malformed_adapter_buffer(
                    "reported size exceeds the allocated buffer",
                ));
            }
            if capacity == 0 {
                return Ok(Vec::new());
            }
            let start = buffer.as_ptr() as usize;
            let range = BufferRange {
                start,
                end: start.saturating_add(capacity as usize),
            };
            // Повреждённый буфер — ошибка перечисления (unknown), а не
            // частичный список адаптеров.
            return parse_adapter_buffer(head, range);
        }
        if result == ERROR_BUFFER_OVERFLOW && capacity > size {
            size = capacity;
            continue;
        }
        return Err(DaemonError::Windows(format!(
            "GetAdaptersAddresses failed with Windows error {result}"
        )));
    }
    Err(DaemonError::Windows(
        "GetAdaptersAddresses buffer kept growing during adapter enumeration".into(),
    ))
}

/// Строгий разбор буфера `GetAdaptersAddresses`.
///
/// Любой повреждённый узел — адаптер, gateway, DNS, sockaddr или friendly
/// name, обрезанная/зацикленная цепочка, недостаточный `Length`, указатель
/// вне буфера — возвращает `Err` перечисления. Частичный `Ok` запрещён:
/// он мог бы скрыть loopback-адаптер и превратить unknown в `applied=false`.
fn parse_adapter_buffer(
    head: *mut IP_ADAPTER_ADDRESSES_LH,
    range: BufferRange,
) -> Result<Vec<AdapterSnapshot>> {
    let mut snapshots = Vec::new();
    let mut current = head;
    for _ in 0..MAX_ADAPTERS {
        if current.is_null() {
            return Ok(snapshots);
        }
        if !range.contains(
            current.cast::<u8>(),
            std::mem::size_of::<u32>(),
            std::mem::align_of::<IP_ADAPTER_ADDRESSES_LH>(),
        ) {
            return Err(malformed_adapter_buffer(
                "adapter node is outside the system buffer or misaligned",
            ));
        }
        // SAFETY: проверены выравнивание структуры и первые 4 байта внутри
        // буфера; читаем только Length, до проверки которого никакие
        // length-dependent поля не трогаем.
        let length = unsafe { std::ptr::addr_of!((*current).Anonymous1.Anonymous.Length).read() };
        validate_structure_length(
            length,
            std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>(),
            range.end - current as usize,
            "adapter",
        )?;
        if !range.contains(
            current.cast::<u8>(),
            std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>(),
            std::mem::align_of::<IP_ADAPTER_ADDRESSES_LH>(),
        ) {
            return Err(malformed_adapter_buffer("adapter structure is truncated"));
        }
        // SAFETY: Length подтверждён не меньше размера структуры и внутри
        // буфера; копируем только scalar-поля и указатели цепочек, которые
        // затем проверяются отдельно перед каждым чтением.
        let fields = unsafe {
            let adapter = &*current;
            (
                adapter.IfType,
                adapter.OperStatus,
                adapter.Ipv6IfIndex,
                adapter.Luid,
                adapter.FriendlyName,
                adapter.FirstGatewayAddress,
                adapter.FirstDnsServerAddress,
                adapter.Next,
            )
        };
        let (
            if_type,
            oper_status,
            ipv6_if_index,
            luid,
            friendly_name,
            gateway_chain,
            dns_chain,
            next,
        ) = fields;
        // Цепочки и имя проверяются для каждого адаптера, включая loopback:
        // повреждённый узел нельзя молча пропускать.
        let name = wstr_to_string(friendly_name, range)?;
        let gateway = first_gateway(gateway_chain, range)?;
        let dns_servers = collect_dns(dns_chain, range)?;
        if if_type != IF_TYPE_SOFTWARE_LOOPBACK {
            let dns_v4: Vec<IpAddr> = dns_servers
                .iter()
                .copied()
                .filter(IpAddr::is_ipv4)
                .collect();
            let dns_v6: Vec<IpAddr> = dns_servers
                .iter()
                .copied()
                .filter(IpAddr::is_ipv6)
                .collect();
            let ipv6_enabled =
                ipv6_if_index != 0 || !dns_v6.is_empty() || gateway.is_some_and(|ip| ip.is_ipv6());
            // SAFETY: NET_LUID_LH.Value — u64-представление LUID; все битовые
            // паттерны u64 допустимы, ссылка на luid валидна в этой области.
            let luid_value = unsafe { luid.Value };
            snapshots.push(AdapterSnapshot {
                name,
                guid: luid_to_guid(&luid).map(|guid| format_guid(&guid)),
                luid: Some(format!("{luid_value:x}")),
                gateway,
                dns_v4,
                dns_v6,
                dhcp_v4: None,
                dhcp_v6: None,
                ipv6_enabled,
                up: oper_status == IfOperStatusUp,
            });
        }
        current = next;
    }
    Err(malformed_adapter_buffer(
        "adapter chain is too long, cyclic, or truncated",
    ))
}

fn luid_to_guid(luid: &NET_LUID_LH) -> Option<GUID> {
    let mut guid = GUID::zeroed();
    // SAFETY: luid — валидная ссылка на время вызова, guid — записываемый
    // out-параметр; функция не сохраняет указатели после возврата.
    let result = unsafe { ConvertInterfaceLuidToGuid(luid, &mut guid) };
    (result == WIN32_ERROR(ERROR_SUCCESS) && guid != GUID::zeroed()).then_some(guid)
}

fn first_gateway(
    mut current: *mut IP_ADAPTER_GATEWAY_ADDRESS_LH,
    range: BufferRange,
) -> Result<Option<IpAddr>> {
    let mut chosen = None;
    let mut fallback = None;
    for _ in 0..MAX_CHAIN_ENTRIES {
        if current.is_null() {
            return Ok(chosen.or(fallback));
        }
        if !range.contains(
            current.cast::<u8>(),
            std::mem::size_of::<u32>(),
            std::mem::align_of::<IP_ADAPTER_GATEWAY_ADDRESS_LH>(),
        ) {
            return Err(malformed_adapter_buffer(
                "gateway node is outside the system buffer or misaligned",
            ));
        }
        // SAFETY: проверены выравнивание узла и первые 4 байта внутри буфера;
        // читаем только Length до проверки остальных полей.
        let length = unsafe { std::ptr::addr_of!((*current).Anonymous.Anonymous.Length).read() };
        validate_structure_length(
            length,
            std::mem::size_of::<IP_ADAPTER_GATEWAY_ADDRESS_LH>(),
            range.end - current as usize,
            "gateway",
        )?;
        // SAFETY: Length подтверждён не меньше размера узла и внутри буфера;
        // копируем адрес и следующий указатель, не сохраняя ссылку на буфер.
        let (sockaddr, sockaddr_len, next) = unsafe {
            let entry = &*current;
            (
                entry.Address.lpSockaddr,
                entry.Address.iSockaddrLength,
                entry.Next,
            )
        };
        // Вся цепочка валидируется, даже после первого IPv4 gateway.
        let ip = sockaddr_to_ip(sockaddr, sockaddr_len, range)?;
        if ip.is_ipv4() {
            chosen.get_or_insert(ip);
        } else {
            fallback.get_or_insert(ip);
        }
        current = next;
    }
    Err(malformed_adapter_buffer(
        "gateway chain is too long, cyclic, or truncated",
    ))
}

fn collect_dns(
    mut current: *mut IP_ADAPTER_DNS_SERVER_ADDRESS_XP,
    range: BufferRange,
) -> Result<Vec<IpAddr>> {
    let mut servers = Vec::new();
    for _ in 0..MAX_CHAIN_ENTRIES {
        if current.is_null() {
            return Ok(servers);
        }
        if !range.contains(
            current.cast::<u8>(),
            std::mem::size_of::<u32>(),
            std::mem::align_of::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>(),
        ) {
            return Err(malformed_adapter_buffer(
                "DNS node is outside the system buffer or misaligned",
            ));
        }
        // SAFETY: проверены выравнивание узла и первые 4 байта внутри буфера;
        // читаем только Length до проверки остальных полей.
        let length = unsafe { std::ptr::addr_of!((*current).Anonymous.Anonymous.Length).read() };
        validate_structure_length(
            length,
            std::mem::size_of::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>(),
            range.end - current as usize,
            "DNS server",
        )?;
        // SAFETY: Length подтверждён не меньше размера узла и внутри буфера;
        // копируем адрес и следующий указатель, не сохраняя ссылку на буфер.
        let (sockaddr, sockaddr_len, next) = unsafe {
            let entry = &*current;
            (
                entry.Address.lpSockaddr,
                entry.Address.iSockaddrLength,
                entry.Next,
            )
        };
        let ip = sockaddr_to_ip(sockaddr, sockaddr_len, range)?;
        if !servers.contains(&ip) {
            servers.push(ip);
        }
        current = next;
    }
    Err(malformed_adapter_buffer(
        "DNS chain is too long, cyclic, or truncated",
    ))
}

fn sockaddr_to_ip(sockaddr: *mut SOCKADDR, len: i32, range: BufferRange) -> Result<IpAddr> {
    if sockaddr.is_null() || !(2..=128).contains(&len) {
        return Err(malformed_adapter_buffer(
            "sockaddr pointer or length is invalid",
        ));
    }
    let len = len as usize;
    if !range.contains(sockaddr.cast::<u8>(), len, 1) {
        return Err(malformed_adapter_buffer(
            "sockaddr is outside the system buffer",
        ));
    }
    // SAFETY: диапазон sockaddr полностью проверен внутри буфера системы;
    // срез живёт только на время чистого разбора и наружу не выходит.
    let bytes = unsafe { std::slice::from_raw_parts(sockaddr.cast::<u8>(), len) };
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    parse_sockaddr_ip(family, bytes).ok_or_else(|| {
        malformed_adapter_buffer("sockaddr family is unsupported or structure is truncated")
    })
}

fn format_guid(guid: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7]
    )
}

fn parse_guid(value: &str) -> Option<GUID> {
    let normalized = normalize_guid(value)?;
    let inner = normalized.strip_prefix('{')?.strip_suffix('}')?;
    let mut parts = inner.split('-');
    let data1 = u32::from_str_radix(parts.next()?, 16).ok()?;
    let data2 = u16::from_str_radix(parts.next()?, 16).ok()?;
    let data3 = u16::from_str_radix(parts.next()?, 16).ok()?;
    let tail = format!("{}{}", parts.next()?, parts.next()?);
    if parts.next().is_some() || tail.len() != 16 {
        return None;
    }
    let mut data4 = [0u8; 8];
    for (index, byte) in data4.iter_mut().enumerate() {
        *byte = u8::from_str_radix(tail.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(GUID {
        data1,
        data2,
        data3,
        data4,
    })
}

fn registry_subkey(guid: &str, family: DnsFamily) -> String {
    let stack = match family {
        DnsFamily::V4 => "Tcpip",
        DnsFamily::V6 => "Tcpip6",
    };
    format!("SYSTEM\\CurrentControlSet\\Services\\{stack}\\Parameters\\Interfaces\\{guid}")
}

fn utf16_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Прочитать статический `NameServer` интерфейса. Отсутствие значения или
/// пустая строка означают автоматический DNS; список из
/// `GetAdaptersAddresses` для этого вывода не используется, потому что он
/// содержит и серверы, полученные от DHCP/RA.
fn read_registry_name_server(guid: &str, family: DnsFamily) -> Result<Option<String>> {
    let subkey = utf16_null(&registry_subkey(guid, family));
    let value_name = utf16_null("NameServer");
    let mut buffer = vec![0u16; 1024];
    for _ in 0..2 {
        let mut byte_len = (buffer.len() * std::mem::size_of::<u16>()) as u32;
        let mut value_type = REG_VALUE_TYPE::default();
        // SAFETY: subkey/value_name — null-terminated UTF-16 на время вызова;
        // buffer записываем ровно на byte_len байт, out-параметры валидны.
        let result = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                PCWSTR(value_name.as_ptr()),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                Some(&mut value_type),
                Some(buffer.as_mut_ptr().cast::<std::ffi::c_void>()),
                Some(&mut byte_len),
            )
        };
        if result.0 == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if result.0 == ERROR_MORE_DATA {
            let needed_units = (byte_len as usize).div_ceil(2);
            if needed_units <= buffer.len() || needed_units > 65_536 {
                return Err(DaemonError::Windows(format!(
                    "RegGetValueW NameServer: invalid size {byte_len}"
                )));
            }
            buffer.resize(needed_units, 0);
            continue;
        }
        if result.0 != ERROR_SUCCESS {
            return Err(DaemonError::Windows(format!(
                "RegGetValueW NameServer: error {}",
                result.0
            )));
        }
        if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
            return Err(DaemonError::Windows(format!(
                "RegGetValueW NameServer: unexpected type {}",
                value_type.0
            )));
        }
        let byte_len = byte_len as usize;
        if !byte_len.is_multiple_of(2) || byte_len > buffer.len() * 2 {
            return Err(DaemonError::Windows(format!(
                "RegGetValueW NameServer: invalid byte length {byte_len}"
            )));
        }
        let units = &buffer[..byte_len / 2];
        let end = units
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(units.len());
        return String::from_utf16(&units[..end])
            .map(Some)
            .map_err(|error| DaemonError::Windows(format!("NameServer UTF-16: {error}")));
    }
    Err(DaemonError::Windows(
        "RegGetValueW NameServer: value kept growing".into(),
    ))
}

fn write_registry_name_server(
    guid: &str,
    family: DnsFamily,
    servers: &[IpAddr],
    automatic: bool,
) -> Result<()> {
    let subkey = utf16_null(&registry_subkey(guid, family));
    let value_name = utf16_null("NameServer");
    let value = if automatic {
        String::new()
    } else {
        servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let bytes: Vec<u8> = utf16_null(&value)
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect();
    // SAFETY: subkey/value_name — null-terminated UTF-16, bytes содержит
    // ровно cbdata байт REG_SZ; все буферы живут до возврата вызова.
    let result = unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            PCWSTR(value_name.as_ptr()),
            REG_SZ.0,
            Some(bytes.as_ptr().cast::<std::ffi::c_void>()),
            bytes.len() as u32,
        )
    };
    if result.0 == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(DaemonError::Windows(format!(
            "RegSetKeyValueW NameServer: error {}",
            result.0
        )))
    }
}

fn validate_target(target: &DnsTarget) -> Result<()> {
    for (family, family_target) in [(DnsFamily::V4, &target.v4), (DnsFamily::V6, &target.v6)] {
        if let DnsFamilyTarget::Static(servers) = family_target {
            if servers.is_empty() {
                return Err(DaemonError::Windows(
                    "static DNS target must not be empty".into(),
                ));
            }
            let valid = servers.iter().all(|server| match family {
                DnsFamily::V4 => server.is_ipv4(),
                DnsFamily::V6 => server.is_ipv6(),
            });
            if !valid {
                return Err(DaemonError::Windows(format!(
                    "DNS target contains an address from the wrong family: {servers:?}"
                )));
            }
        }
    }
    Ok(())
}

/// `SetInterfaceDnsSettings` одним списком не умеет честно выразить
/// «IPv4 статический, IPv6 автоматический» и не должен трогать семейство
/// `Unchanged`; такие планы сразу идут в registry/netsh по семействам.
fn set_interface_dns_settings(guid: &str, target: &DnsTarget) -> Result<bool> {
    let servers: Option<Vec<IpAddr>> = match (&target.v4, &target.v6) {
        (DnsFamilyTarget::Static(v4), DnsFamilyTarget::Static(v6)) => {
            Some(v4.iter().chain(v6.iter()).copied().collect())
        }
        (DnsFamilyTarget::Automatic, DnsFamilyTarget::Automatic) => None,
        _ => return Ok(false),
    };
    let guid = parse_guid(guid)
        .ok_or_else(|| DaemonError::Windows(format!("invalid adapter GUID: {guid}")))?;
    let mut name_server_utf16: Vec<u16> = servers
        .as_ref()
        .map(|servers| {
            utf16_null(
                &servers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            )
        })
        .unwrap_or_default();
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: DNS_SETTING_NAMESERVER as u64,
        NameServer: if servers.is_none() {
            PWSTR::null()
        } else {
            PWSTR::from_raw(name_server_utf16.as_mut_ptr())
        },
        ..Default::default()
    };
    // SAFETY: guid передан по значению; settings и null-terminated
    // name_server_utf16 живут до возврата, API не сохраняет указатель.
    let result = unsafe { SetInterfaceDnsSettings(guid, &settings) };
    if result == WIN32_ERROR(ERROR_SUCCESS) {
        Ok(true)
    } else {
        Err(DaemonError::Windows(format!(
            "SetInterfaceDnsSettings: error {}",
            result.0
        )))
    }
}

fn set_registry_dns(guid: &str, target: &DnsTarget) -> Result<()> {
    let mut errors = Vec::new();
    for (family, family_target) in [(DnsFamily::V4, &target.v4), (DnsFamily::V6, &target.v6)] {
        let result = match family_target {
            DnsFamilyTarget::Automatic => write_registry_name_server(guid, family, &[], true),
            DnsFamilyTarget::Static(servers) => {
                write_registry_name_server(guid, family, servers, false)
            }
            DnsFamilyTarget::Unchanged => continue,
        };
        if let Err(error) = result {
            errors.push(error.to_string());
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(DaemonError::Windows(errors.join("; ")))
    }
}

fn run_netsh_dns(adapter: &str, target: &DnsTarget) -> Result<()> {
    let mut errors = Vec::new();
    for args in netsh_dns_commands(adapter, target) {
        match std::process::Command::new("netsh").args(&args).output() {
            Ok(output) if output.status.success() => {}
            Ok(output) => errors.push(format!(
                "netsh {}: exit {} {}{}",
                args.join(" "),
                output.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            )),
            Err(error) => errors.push(format!("netsh spawn: {error}")),
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(DaemonError::Windows(errors.join("; ")))
    }
}

/// Текущий снимок строго того же адаптера: GUID, затем LUID, затем имя.
/// Чужой активный адаптер здесь никогда не подставляется.
pub fn read_adapter_snapshot(identity: &AdapterIdentity) -> Result<AdapterSnapshot> {
    let snapshots = adapter_snapshots()?;
    let index = find_adapter_index(&snapshots, identity, false).ok_or_else(|| {
        DaemonError::Windows(format!(
            "сетевой адаптер не найден по стабильному идентификатору: name={:?} guid={:?} luid={:?}",
            identity.name, identity.guid, identity.luid
        ))
    })?;
    snapshots
        .into_iter()
        .nth(index)
        .ok_or_else(|| DaemonError::Windows("adapter snapshot disappeared during selection".into()))
}

fn wait_for_target(
    identity: &AdapterIdentity,
    target: &DnsTarget,
) -> std::result::Result<AdapterSnapshot, String> {
    let mut last_error = String::new();
    for attempt in 0..READBACK_ATTEMPTS {
        match read_adapter_snapshot(identity) {
            Ok(snapshot) if dns_target_matches(&snapshot, target) => return Ok(snapshot),
            Ok(snapshot) => {
                last_error = format!(
                    "actual IPv4={:?} dhcp_v4={:?}, IPv6={:?} dhcp_v6={:?}",
                    snapshot.dns_v4, snapshot.dhcp_v4, snapshot.dns_v6, snapshot.dhcp_v6
                );
            }
            Err(error) => last_error = error.to_string(),
        }
        if attempt + 1 < READBACK_ATTEMPTS {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    Err(last_error)
}

/// Применить план и подтвердить его фактическим состоянием адаптера.
/// Порядок: `SetInterfaceDnsSettings` (если план представим одним списком),
/// registry по семействам, netsh по семействам. Успех возвращается только
/// после readback; ошибки методов не скрываются, если readback не сошёлся.
pub fn set_adapter_dns_target(
    identity: &AdapterIdentity,
    target: &DnsTarget,
) -> Result<AdapterSnapshot> {
    validate_target(target)?;
    let initial = read_adapter_snapshot(identity)?;
    let guid = initial.guid.clone().or_else(|| identity.guid.clone());
    let mut attempts = Vec::new();

    if let Some(guid) = guid.as_deref() {
        match set_interface_dns_settings(guid, target) {
            Ok(true) => {
                super::flush_cache();
                match wait_for_target(identity, target) {
                    Ok(snapshot) => return Ok(snapshot),
                    Err(error) => attempts.push(format!(
                        "SetInterfaceDnsSettings returned success but readback failed: {error}"
                    )),
                }
            }
            Ok(false) => {}
            Err(error) => attempts.push(error.to_string()),
        }

        match set_registry_dns(guid, target) {
            Ok(()) => {
                super::flush_cache();
                match wait_for_target(identity, target) {
                    Ok(snapshot) => return Ok(snapshot),
                    Err(error) => attempts.push(format!(
                        "registry write succeeded but readback failed: {error}"
                    )),
                }
            }
            Err(error) => attempts.push(format!("registry fallback failed: {error}")),
        }
    } else {
        attempts.push("adapter GUID is unavailable for API/registry DNS settings".into());
    }

    // Имя для netsh берём из свежего снимка того же GUID/LUID: адаптер мог
    // быть переименован после сохранения backup.
    let adapter_name = read_adapter_snapshot(identity)
        .map(|snapshot| snapshot.name)
        .unwrap_or(initial.name);
    if adapter_name.trim().is_empty() {
        attempts.push("adapter friendly name is empty for netsh fallback".into());
    } else {
        match run_netsh_dns(&adapter_name, target) {
            Ok(()) => {
                super::flush_cache();
                match wait_for_target(identity, target) {
                    Ok(snapshot) => return Ok(snapshot),
                    Err(error) => {
                        attempts.push(format!("netsh succeeded but readback failed: {error}"))
                    }
                }
            }
            Err(error) => attempts.push(format!("netsh fallback failed: {error}")),
        }
    }

    let final_readback = wait_for_target(identity, target)
        .map(|_| "confirmed".to_string())
        .unwrap_or_else(|error| error);
    if final_readback == "confirmed" {
        return read_adapter_snapshot(identity);
    }
    Err(DaemonError::Windows(format!(
        "DNS settings were not confirmed by adapter readback; attempts: {}; final readback: {}",
        attempts.join("; "),
        final_readback
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_roundtrip() {
        let guid = GUID {
            data1: 0x1234_5678,
            data2: 0x9abc,
            data3: 0xdef0,
            data4: [1, 2, 3, 4, 5, 6, 7, 8],
        };
        assert_eq!(parse_guid(&format_guid(&guid)), Some(guid));
    }

    #[test]
    fn bounded_utf16_requires_nul_within_limit() {
        let units: Vec<u16> = "Ethernet".encode_utf16().chain([0, b'x' as u16]).collect();
        assert_eq!(parse_bounded_utf16(&units).unwrap(), "Ethernet");

        let mut longest = vec![b'a' as u16; MAX_FRIENDLY_NAME_UNITS];
        longest.push(0);
        assert_eq!(
            parse_bounded_utf16(&longest).unwrap().len(),
            MAX_FRIENDLY_NAME_UNITS
        );

        assert!(parse_bounded_utf16(&[b'a' as u16, b'b' as u16]).is_err());
        assert!(parse_bounded_utf16(&vec![b'a' as u16; MAX_FRIENDLY_NAME_UNITS + 1]).is_err());
        assert!(parse_bounded_utf16(&[0xd800, 0]).is_err());
    }

    #[test]
    fn structure_length_must_cover_fields_and_stay_in_buffer() {
        assert!(validate_structure_length(64, 64, 128, "adapter").is_ok());
        assert!(validate_structure_length(4, 64, 128, "adapter").is_err());
        assert!(validate_structure_length(256, 64, 128, "adapter").is_err());
    }

    #[test]
    fn malformed_adapter_buffer_is_enumeration_error_not_partial_ok() {
        // Null head — успешно пустой список.
        assert!(
            parse_adapter_buffer(std::ptr::null_mut(), BufferRange { start: 0, end: 0 })
                .unwrap()
                .is_empty()
        );

        // Length в первом u32 (little-endian Windows); остальные поля нули.
        let mut buffer = vec![0u64; 64];
        let start = buffer.as_ptr() as usize;
        buffer[0] = std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>() as u64;
        let truncated = parse_adapter_buffer(
            buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
            BufferRange {
                start,
                end: start + 4,
            },
        );
        assert!(truncated.is_err());

        buffer[0] = 4;
        let insufficient_length = parse_adapter_buffer(
            buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
            BufferRange {
                start,
                end: start + 512,
            },
        );
        assert!(insufficient_length.is_err());

        // Узел gateway/DNS с валидным Length, но null sockaddr — ошибка,
        // а не молча пропущенный сервер.
        let mut gateway_buffer = vec![0u64; 64];
        let gateway_start = gateway_buffer.as_ptr() as usize;
        gateway_buffer[0] = std::mem::size_of::<IP_ADAPTER_GATEWAY_ADDRESS_LH>() as u64;
        assert!(
            first_gateway(
                gateway_buffer
                    .as_mut_ptr()
                    .cast::<IP_ADAPTER_GATEWAY_ADDRESS_LH>(),
                BufferRange {
                    start: gateway_start,
                    end: gateway_start + 512,
                },
            )
            .is_err()
        );

        let mut dns_buffer = vec![0u64; 64];
        let dns_start = dns_buffer.as_ptr() as usize;
        dns_buffer[0] = std::mem::size_of::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>() as u64;
        assert!(
            collect_dns(
                dns_buffer
                    .as_mut_ptr()
                    .cast::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>(),
                BufferRange {
                    start: dns_start,
                    end: dns_start + 512,
                },
            )
            .is_err()
        );
    }

    #[test]
    fn registry_subkey_uses_family_stack() {
        assert!(registry_subkey("{G}", DnsFamily::V4).contains("Services\\Tcpip\\"));
        assert!(registry_subkey("{G}", DnsFamily::V6).contains("Services\\Tcpip6\\"));
    }
}
