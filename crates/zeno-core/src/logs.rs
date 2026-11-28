use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum number of log entries retained in memory.
pub const MAX_LOG_ENTRIES: usize = 500;

/// A single privacy-safe diagnostic log entry.
/// Contains only timestamps, test site hostnames, states, and timings — never user traffic or IPs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub timestamp: String,
    pub message: String,
}

/// Bounded in-memory diagnostic log buffer.
#[derive(Debug, Clone)]
pub struct LogBuffer {
    entries: VecDeque<LogEntry>,
    capacity: usize,
}

impl Default for LogBuffer {
    fn default() -> Self {
        Self::new(MAX_LOG_ENTRIES)
    }
}

impl LogBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::with_capacity(capacity.min(MAX_LOG_ENTRIES)),
            capacity: capacity.clamp(1, MAX_LOG_ENTRIES),
        }
    }

    pub fn push(&mut self, message: impl Into<String>) {
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(LogEntry {
            timestamp: format_utc_hms(SystemTime::now()),
            message: message.into(),
        });
    }

    pub fn entries(&self) -> &VecDeque<LogEntry> {
        &self.entries
    }

    pub fn format_all(&self) -> String {
        self.entries
            .iter()
            .map(|e| format!("{}  {}", e.timestamp, e.message))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

fn format_utc_hms(now: SystemTime) -> String {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_buffer_is_bounded() {
        let mut buf = LogBuffer::new(3);
        buf.push("one");
        buf.push("two");
        buf.push("three");
        buf.push("four");
        assert_eq!(buf.entries().len(), 3);
        assert_eq!(buf.entries().front().unwrap().message, "two");
        assert_eq!(buf.entries().back().unwrap().message, "four");
    }
}
