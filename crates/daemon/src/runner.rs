//! Изоляция параллельного теста стратегий.
//!
//! Старые попытки нельзя повторять:
//! - `--wf-raw` заменял весь фильтр конструктора и ломал профили стратегии;
//! - `--wf-raw-part` объединяется через OR и расширял захват;
//! - фильтр по одному общему `SrcPort` давал коллизии проб;
//! - одинаковые фильтры нескольких winws2 попадали под `--wf-dup-check`.
//!
//! Новая схема сохраняет прод-пресет целиком и добавляет только
//! `--wf-raw-filter`, который объединяется с итоговым фильтром через AND.
//! Фильтры разных диапазонов различны, поэтому `--wf-dup-check` не отключаем:
//! он по-прежнему защищает от зомби-экземпляра с тем же фильтром.
//! Каждая стратегия получает отдельный диапазон локальных портов, а каждая
//! проба внутри диапазона — отдельный порт. Итоговый фильтр тестер заранее
//! проверяет отдельным запуском `--wf-save`: в боевом запуске эту опцию
//! использовать нельзя, потому что winws2 после сохранения завершается.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Максимальное ожидание сигнала готовности прод-winws2. Сигнал из stdout
/// позволяет продолжить раньше; без сигнала (буферизация pipe) после паузы
/// полагаемся на живость процесса и логируем fallback.
pub const WINWS_READY_DELAY: Duration = Duration::from_millis(2500);

/// Максимальное ожидание готовности тестового winws2: сигнал захвата из
/// stdout или, при его отсутствии из-за буферизации pipe, эта пауза плюс
/// живость процесса. Первые пробы нельзя отправлять по голой сети только
/// потому, что процесс ещё загружает Lua и списки. Старт экземпляров группы
/// сериализуется тестером, чтобы четыре запуска не делили процессор и драйвер.
pub const TEST_WINWS_READY_DELAY: Duration = Duration::from_millis(2500);

/// Сколько стратегий тестируем одновременно. Больше — сеть и процессор
/// начинают влиять на результат сильнее самой стратегии.
pub const PARALLEL_BATCH_SIZE: usize = 4;

/// Конкурентность проб одной стратегии в параллельном режиме.
/// Итого не больше 8 одновременных проб на группу — как baseline и
/// последовательный перепровер, чтобы условия измерения были сопоставимы.
pub const PARALLEL_PROBE_CONCURRENCY: usize = 2;

/// Первый локальный порт диапазонов параллельного теста.
/// Диапазоны лежат ниже Windows ephemeral range и не пересекаются с
/// Discord UDP 50000-50100 из пресетов Flowseal.
pub const PORT_SLOT_BASE: u16 = 20_000;

/// Размер диапазона одной стратегии. Хватает на standard+dpi пробы без
/// повторного использования порта внутри одного теста.
pub const PORT_SLOT_SIZE: u16 = 1024;

/// Сколько непересекающихся диапазонов доступно: 20000..=41503.
pub const MAX_PARALLEL_SLOTS: usize = 21;

/// Непересекающийся диапазон локальных портов одной стратегии.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortSlot {
    pub first: u16,
    pub last: u16,
    pub priority: i32,
}

/// Диапазон портов стратегии по её индексу в манифесте.
pub fn port_slot(index: usize) -> Option<PortSlot> {
    if index >= MAX_PARALLEL_SLOTS {
        return None;
    }
    let offset = u16::try_from(index).ok()?.checked_mul(PORT_SLOT_SIZE)?;
    let first = PORT_SLOT_BASE.checked_add(offset)?;
    let last = first.checked_add(PORT_SLOT_SIZE - 1)?;
    Some(PortSlot {
        first,
        last,
        priority: 100 + i32::try_from(index).ok()?,
    })
}

/// WinDivert-условие локального порта стратегии в обе стороны.
///
/// Для исходящих пакетов локальный порт — `SrcPort`, для входящих ответов —
/// `DstPort`. Направление указано явно: без него чужой входящий пакет с
/// `SrcPort` из диапазона или исходящий на слушающий порт диапазона мог бы
/// попасть не в свой экземпляр при расширении пресета. Условие добавляется
/// через AND к обычному фильтру пресета, поэтому порты назначения,
/// Lua-профили и hostlist-условия не теряются.
pub fn isolation_filter(slot: PortSlot) -> String {
    let first = slot.first;
    let last = slot.last;
    format!(
        "((outbound and ((tcp.SrcPort >= {first} and tcp.SrcPort <= {last}) or \\
         (udp.SrcPort >= {first} and udp.SrcPort <= {last}))) or \\
         (inbound and ((tcp.DstPort >= {first} and tcp.DstPort <= {last}) or \\
         (udp.DstPort >= {first} and udp.DstPort <= {last}))))"
    )
}

/// Добавляет изоляцию параллельного теста к неизменённому пресету стратегии.
///
/// Если пресет уже управляет WinDivert-фильтром сам, параллельный запуск
/// небезопасен: вызывающий код должен перепроверить стратегию последовательно.
pub fn insert_isolation_args(args: &mut Vec<String>, slot: PortSlot) -> Result<(), String> {
    const CONFLICTING: [&str; 6] = [
        "--wf-raw",
        "--wf-raw-part",
        "--wf-raw-filter",
        "--wf-dup-check",
        "--wf-priority",
        "--wf-save",
    ];
    let has_conflict = args.iter().any(|arg| {
        CONFLICTING
            .iter()
            .any(|prefix| arg == prefix || arg.starts_with(&format!("{prefix}=")))
    });
    if has_conflict {
        return Err(
            "strategy preset already contains WinDivert filter options; parallel isolation is unsafe"
                .to_string(),
        );
    }

    // --wf-dup-check намеренно не отключаем: диапазоны различны, значит
    // различны и хэши фильтров, а зомби с тем же фильтром будет отклонён.
    let extra = vec![
        format!("--wf-raw-filter={}", isolation_filter(slot)),
        format!("--wf-priority={}", slot.priority),
    ];
    let position = args
        .iter()
        .position(|arg| arg == "--new" || arg == "--template" || arg.starts_with("--template="))
        .unwrap_or(args.len());
    args.splice(position..position, extra);
    Ok(())
}

/// Проверяет, что winws2 действительно применил диапазон портов.
///
/// Одного живого процесса мало: старая схема тоже запускалась, но фильтр
/// фактически не изолировал экземпляры и все стратегии давали одинаковый счёт.
pub fn saved_filter_matches(contents: &str, slot: PortSlot) -> bool {
    // Пробелы вокруг скобок нормализуем, но границы операторов сохраняем:
    // без них `true or ...` неотличим от идентификаторов вроде `dstport`.
    let normalize = |text: &str| {
        let spaced = text
            .to_ascii_lowercase()
            .replace('(', " ( ")
            .replace(')', " ) ");
        spaced.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let contents = normalize(contents);
    // Несбалансированные скобки не доказывают ничего: фрагмент изоляции мог
    // оказаться внутри чужой, незакрытой ветки выражения.
    let mut depth = 0_i32;
    for byte in contents.bytes() {
        match byte {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        if depth < 0 {
            return false;
        }
    }
    if depth != 0 {
        return false;
    }
    // Любой `or` верхнего уровня обходит изоляцию: в `true or true and
    // (<изоляция>)` первая ветка захватывает трафик без диапазона портов.
    if split_top_level(&contents, " or ").len() > 1 {
        return false;
    }
    // Конструктор winws2 дописывает --wf-raw-filter как отдельный конъюнкт
    // верхнего уровня: `... and (<условие>) and (false or ...)`. Проверяем
    // именно структуру, а не подстроку: условие под `not`, в OR-ветке или
    // внутри чужого конъюнкта изоляцию не доказывает.
    let expected = normalize(&isolation_filter(slot));
    let expected = strip_outer_parentheses(expected.trim());
    split_top_level(&contents, " and ")
        .iter()
        .any(|conjunct| strip_outer_parentheses(conjunct.trim()) == expected)
}

/// Делит нормализованный фильтр по оператору верхнего уровня.
///
/// Оператор передаётся с пробелами (` and ` / ` or `), чтобы не разрезать
/// идентификаторы WinDivert вроде `tcp.dstport` по подстроке `or`.
fn split_top_level(expression: &str, operator: &str) -> Vec<String> {
    let expression = strip_outer_parentheses(expression.trim());
    let bytes = expression.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0_i32;
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b' ' if depth == 0 && i > start && expression[i..].starts_with(operator) => {
                parts.push(expression[start..i].to_string());
                i += operator.len();
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(expression[start..].to_string());
    parts
}

/// Снимает скобки, охватывающие всё выражение целиком.
fn strip_outer_parentheses(mut expression: &str) -> &str {
    loop {
        // Нормализация ставит пробелы вокруг скобок: без trim снятие
        // останавливалось после первого уровня вложенности.
        expression = expression.trim();
        let bytes = expression.as_bytes();
        if bytes.len() < 2 || bytes[0] != b'(' || bytes[bytes.len() - 1] != b')' {
            return expression;
        }
        let mut depth = 0_i32;
        let mut wraps = true;
        for (i, byte) in bytes.iter().enumerate() {
            match byte {
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            if depth == 0 && i + 1 < bytes.len() {
                wraps = false;
                break;
            }
        }
        if !wraps || depth != 0 {
            return expression;
        }
        expression = &expression[1..expression.len() - 1];
    }
}

/// Выдаёт каждой пробе отдельный локальный порт из диапазона стратегии.
///
/// Повторное использование порта внутри теста запрещено: именно общий порт
/// раньше давал коллизии 4-tuple/TIME_WAIT и занижал результаты.
pub struct PortAllocator {
    first: u16,
    last: u16,
    start: u32,
    next: AtomicU32,
}

impl PortAllocator {
    pub fn new(slot: PortSlot) -> Self {
        Self::with_start(slot, 0)
    }

    /// Случайный старт внутри диапазона: повторный тест сразу после прошлого
    /// не должен снова упираться в собственные сокеты в TIME_WAIT.
    pub fn new_randomized(slot: PortSlot) -> Self {
        let size = u32::from(slot.last) - u32::from(slot.first) + 1;
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos() as u64)
            .unwrap_or(0)
            ^ (u64::from(std::process::id()) << 32)
            ^ u64::from(slot.first);
        Self::with_start(slot, (seed % u64::from(size)) as u32)
    }

    fn with_start(slot: PortSlot, start: u32) -> Self {
        Self {
            first: slot.first,
            last: slot.last,
            start,
            next: AtomicU32::new(0),
        }
    }

    pub fn next_port(&self) -> Option<u16> {
        let size = u32::from(self.last) - u32::from(self.first) + 1;
        let offset = self.next.fetch_add(1, Ordering::Relaxed);
        if offset >= size {
            return None;
        }
        let value = u32::from(self.first) + (self.start + offset) % size;
        u16::try_from(value).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_disjoint_and_below_ephemeral_range() {
        let first = port_slot(0).expect("first slot");
        let second = port_slot(1).expect("second slot");
        let last = port_slot(MAX_PARALLEL_SLOTS - 1).expect("last slot");
        assert_eq!((first.first, first.last), (20_000, 21_023));
        assert!(first.last < second.first);
        assert_eq!(last.last, 41_503);
        assert!(port_slot(MAX_PARALLEL_SLOTS).is_none());
    }

    #[test]
    fn isolation_filter_covers_both_directions() {
        let slot = port_slot(2).expect("slot");
        let filter = isolation_filter(slot);
        assert!(filter.contains("outbound"));
        assert!(filter.contains("inbound"));
        assert!(filter.contains("tcp.SrcPort >= 22048"));
        assert!(filter.contains("tcp.DstPort <= 23071"));
        assert!(filter.contains("udp.SrcPort >= 22048"));
        assert!(filter.contains("udp.DstPort <= 23071"));
    }

    #[test]
    fn insert_isolation_args_before_first_template() {
        let slot = port_slot(0).expect("slot");
        let mut args = vec![
            "--wf-tcp-out=80,443".to_string(),
            "--lua-init=@{LUA}zapret-lib.lua".to_string(),
            "--template=i".to_string(),
            "--new".to_string(),
        ];
        insert_isolation_args(&mut args, slot).expect("insert isolation");
        assert_eq!(args[0], "--wf-tcp-out=80,443");
        assert!(args[2].starts_with("--wf-raw-filter="));
        assert_eq!(args[3], "--wf-priority=100");
        // --wf-save завершает winws2, поэтому в боевом запуске его быть не должно.
        // --wf-dup-check не отключаем: фильтры диапазонов и так различны.
        assert!(args.iter().all(|arg| !arg.starts_with("--wf-save")));
        assert!(args.iter().all(|arg| !arg.starts_with("--wf-dup-check")));
        assert_eq!(args[4], "--template=i");
    }

    #[test]
    fn saved_filter_rejects_top_level_or_and_unbalanced() {
        let slot = port_slot(0).expect("slot");
        let isolation = isolation_filter(slot);
        // Изоляция только во второй ветке: первая захватывает всё без диапазона.
        assert!(!saved_filter_matches(
            &format!("true or true and ({isolation})"),
            slot
        ));
        assert!(!saved_filter_matches(
            &format!("(true and ({isolation})) or true"),
            slot
        ));
        // Несбалансированные скобки не являются доказательством фильтра.
        assert!(!saved_filter_matches(
            &format!("((true and ({isolation})"),
            slot
        ));
        // Корректная форма конструктора по-прежнему принимается.
        assert!(saved_filter_matches(
            &format!("(true) and ({isolation}) and (false or true)"),
            slot
        ));
    }

    #[test]
    fn insert_rejects_existing_filter_options() {
        let slot = port_slot(0).expect("slot");
        let mut args = vec!["--wf-raw-part=tcp.SrcPort == 50001".to_string()];
        assert!(insert_isolation_args(&mut args, slot).is_err());
    }

    #[test]
    fn saved_filter_must_contain_slot_bounds() {
        let slot = port_slot(1).expect("slot");
        assert!(saved_filter_matches(
            &format!("tcp.DstPort == 443\nand\n(\n{}\n)", isolation_filter(slot)),
            slot
        ));
        // Границы диапазона без полного условия изоляцию не доказывают.
        assert!(!saved_filter_matches(
            "tcp.SrcPort >= 21024 and tcp.DstPort <= 22047",
            slot
        ));
        // Условие под not/or — не та изоляция, которую добавляет конструктор.
        assert!(!saved_filter_matches(
            &format!("not ({})", isolation_filter(slot)),
            slot
        ));
        assert!(!saved_filter_matches(
            &format!("tcp.DstPort == 443 or ({})", isolation_filter(slot)),
            slot
        ));
        // Даже точный фрагмент конструктора под общим not не засчитывается.
        assert!(!saved_filter_matches(
            &format!("not (true and ({}) and (false))", isolation_filter(slot)),
            slot
        ));
        assert!(!saved_filter_matches("tcp.SrcPort >= 20000", slot));
    }

    #[test]
    fn allocator_never_reuses_port() {
        let allocator = PortAllocator::new(PortSlot {
            first: 20_000,
            last: 20_002,
            priority: 100,
        });
        assert_eq!(allocator.next_port(), Some(20_000));
        assert_eq!(allocator.next_port(), Some(20_001));
        assert_eq!(allocator.next_port(), Some(20_002));
        assert_eq!(allocator.next_port(), None);
    }

    #[test]
    fn allocator_wraps_once_without_reuse() {
        let allocator = PortAllocator::with_start(
            PortSlot {
                first: 20_000,
                last: 20_002,
                priority: 100,
            },
            2,
        );
        assert_eq!(allocator.next_port(), Some(20_002));
        assert_eq!(allocator.next_port(), Some(20_000));
        assert_eq!(allocator.next_port(), Some(20_001));
        assert_eq!(allocator.next_port(), None);
    }

    #[test]
    fn randomized_allocator_stays_in_slot_without_reuse() {
        let slot = port_slot(3).expect("slot");
        let allocator = PortAllocator::new_randomized(slot);
        let mut ports = Vec::new();
        while let Some(port) = allocator.next_port() {
            assert!((slot.first..=slot.last).contains(&port));
            ports.push(port);
        }
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(ports.len(), usize::from(PORT_SLOT_SIZE));
    }
}
