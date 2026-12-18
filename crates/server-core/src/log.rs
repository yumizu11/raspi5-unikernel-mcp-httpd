//! コンソール出力（UART / HDMI フレームバッファ）とMCP取得用メモリ内リングバッファを統合したロガー

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use kernel_os::sync::SpinMutex;

const MAX_RING_ENTRIES: usize = 200;
const MAX_LINE_LEN: usize = 512;

pub type ConsoleSinkFn = fn(&str);

struct LoggerState {
    entries: VecDeque<String>,
    sink: Option<ConsoleSinkFn>,
}

static LOGGER: SpinMutex<LoggerState> = SpinMutex::new(LoggerState {
    entries: VecDeque::new(),
    sink: None,
});

/// プラットフォーム固有のコンソール出力先（QEMU UART や Pi 5 HDMI コンソール）を登録する
pub fn set_console_sink(sink: ConsoleSinkFn) {
    LOGGER.lock().sink = Some(sink);
}

pub fn clear_console_sink() {
    LOGGER.lock().sink = None;
}

pub fn log_record(level: &str, args: fmt::Arguments<'_>) {
    let mut line = String::new();
    let _ = fmt::write(&mut line, format_args!("[{}] {}", level, args));
    if line.len() > MAX_LINE_LEN {
        line.truncate(line.floor_char_boundary(MAX_LINE_LEN));
    }

    let sink_opt = {
        let mut guard = LOGGER.lock();
        let sink = guard.sink;
        if guard.entries.len() >= MAX_RING_ENTRIES {
            guard.entries.pop_front();
        }
        guard.entries.push_back(line.clone());
        sink
    };

    if let Some(sink) = sink_opt {
        sink(&line);
        sink("\n");
    }
}

/// 直近 `max_count` 行のログを取得する（MCP `get_server_status` 用）
pub fn recent_logs(max_count: usize) -> Vec<String> {
    let guard = LOGGER.lock();
    let total = guard.entries.len();
    let skip = total.saturating_sub(max_count);
    guard.entries.iter().skip(skip).cloned().collect()
}

#[macro_export]
macro_rules! kinfo {
    ($($arg:tt)*) => {
        $crate::log::log_record("INFO", core::format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! kwarn {
    ($($arg:tt)*) => {
        $crate::log::log_record("WARN", core::format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! kerror {
    ($($arg:tt)*) => {
        $crate::log::log_record("ERR ", core::format_args!($($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn truncates_at_a_utf8_boundary() {
        let prefix = "x".repeat(MAX_LINE_LEN - "[INFO] ".len() - 1);
        log_record("INFO", format_args!("{prefix}あ"));
        let expected = alloc::format!("[INFO] {prefix}");
        assert!(recent_logs(MAX_RING_ENTRIES).contains(&expected));
    }

    #[test]
    fn detaching_console_preserves_runtime_log_in_memory() {
        static DISPLAYED: AtomicUsize = AtomicUsize::new(0);
        set_console_sink(|line| {
            if line.contains("console-detach-test") {
                DISPLAYED.fetch_add(1, Ordering::Relaxed);
            }
        });
        log_record("INFO", format_args!("console-detach-test ONLINE"));
        clear_console_sink();
        log_record("INFO", format_args!("console-detach-test runtime"));
        assert_eq!(DISPLAYED.load(Ordering::Relaxed), 1);
        assert!(
            recent_logs(MAX_RING_ENTRIES)
                .iter()
                .any(|s| s == "[INFO] console-detach-test runtime")
        );
    }
}
