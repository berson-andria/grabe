mod scope;

#[cfg(target_os = "windows")]
pub use etw::{
    EtwMonitor, EventTiming, MonitorConfig, MonitorError, MonitorStats, MonitorStatsHandle,
    TimedEvent,
};
#[cfg(target_os = "windows")]
mod etw;

use grabe_events::{EventKind, RawEvent};

/// Fields from a Kernel-Process process-start event.
pub struct ProcessStartFields<'a> {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_path: &'a [u16],
    pub parent_exe: Option<&'a str>,
    pub command_line: Option<&'a [u16]>,
    pub session_id: u64,
    pub timestamp_ns: u64,
}

/// Convert an ETW process-start payload into the shared event schema.
pub fn normalize_process_start(fields: &ProcessStartFields<'_>) -> RawEvent {
    let mut event = RawEvent::new(
        fields.pid,
        fields.parent_pid,
        0,
        fields.timestamp_ns,
        EventKind::ProcessSpawn,
    );
    event.cgroup_id = 0;
    event.session_id = fields.session_id;
    event.set_exe_path(&decode_utf16(fields.image_path));
    if let Some(parent_exe) = fields.parent_exe {
        event.set_parent_exe(parent_exe);
    }
    if let Some(command_line) = fields.command_line {
        event.set_cmdline(&decode_utf16(command_line));
    } else {
        event.flags |= grabe_events::RawEventFlags::CMDLINE_UNAVAILABLE.bits();
    }
    event
}

fn decode_utf16(value: &[u16]) -> String {
    String::from_utf16_lossy(value)
        .trim_end_matches('\0')
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use grabe_events::{CMDLINE_CAP, EXE_PATH_CAP, EventKind, RawEventFlags};

    fn utf16(value: &str) -> Vec<u16> {
        value.encode_utf16().collect()
    }

    fn fields<'a>(
        image_path: &'a [u16],
        command_line: Option<&'a [u16]>,
    ) -> ProcessStartFields<'a> {
        ProcessStartFields {
            pid: 42,
            parent_pid: 7,
            image_path,
            parent_exe: None,
            command_line,
            session_id: 3,
            timestamp_ns: 123_456,
        }
    }

    #[test]
    fn normal_process_start_is_normalized() {
        let image_path = utf16(r"C:\Browser\browser.exe");
        let command_line = utf16("browser.exe --private");
        let event = normalize_process_start(&fields(&image_path, Some(&command_line)));

        assert_eq!(event.event_kind, EventKind::ProcessSpawn);
        assert_eq!(event.pid, 42);
        assert_eq!(event.ppid, 7);
        assert_eq!(event.uid, 0);
        assert_eq!(event.timestamp_ns, 123_456);
        assert_eq!(event.exe_path.as_str(), r"C:\Browser\browser.exe");
        assert!(event.parent_exe.is_empty());
        assert_eq!(event.cmdline.as_str(), "browser.exe --private");
        assert!(event.cwd.is_empty());
        assert_eq!(event.calling_address, 0);
        assert_eq!(event.cgroup_id, 0);
        assert_eq!(event.session_id, 3);
    }

    #[test]
    fn overlong_command_line_is_truncated_on_a_character_boundary() {
        let image_path = utf16("browser.exe");
        let command_line = utf16(&"€".repeat(CMDLINE_CAP));
        let event = normalize_process_start(&fields(&image_path, Some(&command_line)));

        assert_eq!(event.cmdline.len(), CMDLINE_CAP - 1);
        assert!(event.cmdline.is_char_boundary(event.cmdline.len()));
        assert!(event.flags().contains(RawEventFlags::CMDLINE_TRUNCATED));
    }

    #[test]
    fn invalid_utf16_is_replaced_lossily() {
        let image_path = [0xD800, b'x' as u16];
        let command_line = [b'y' as u16, 0xDC00];
        let event = normalize_process_start(&fields(&image_path, Some(&command_line)));

        assert_eq!(event.exe_path.as_str(), "\u{FFFD}x");
        assert_eq!(event.cmdline.as_str(), "y\u{FFFD}");
    }

    #[test]
    fn parent_image_is_copied_and_truncated_on_a_character_boundary() {
        let image_path = utf16("child.exe");
        let parent_exe = "€".repeat(EXE_PATH_CAP);
        let mut start = fields(&image_path, Some(&[]));
        start.parent_exe = Some(&parent_exe);

        let event = normalize_process_start(&start);

        assert_eq!(event.parent_exe.len(), EXE_PATH_CAP - 2);
        assert!(event.parent_exe.is_char_boundary(event.parent_exe.len()));
        assert_eq!(
            event.parent_exe.as_str(),
            &"€".repeat((EXE_PATH_CAP - 2) / 3)
        );
    }

    #[test]
    fn empty_strings_remain_empty() {
        let event = normalize_process_start(&fields(&[], Some(&[])));

        assert!(event.exe_path.is_empty());
        assert!(event.cmdline.is_empty());
        assert!(event.cwd.is_empty());
        assert_eq!(event.flags, 0);
    }

    #[test]
    fn trailing_nulls_are_removed_and_embedded_nulls_are_preserved() {
        let image_path = [b'a' as u16, 0, b'b' as u16, 0];
        let command_line = [b'x' as u16, 0, b'y' as u16, 0, 0];
        let event = normalize_process_start(&fields(&image_path, Some(&command_line)));

        assert_eq!(event.exe_path.as_str(), "a\0b");
        assert_eq!(event.cmdline.as_str(), "x\0y");
    }

    #[test]
    fn failed_command_line_lookup_marks_data_unavailable() {
        let image_path = utf16("browser.exe");
        let event = normalize_process_start(&fields(&image_path, None));

        assert!(event.cmdline.is_empty());
        assert!(event.flags().contains(RawEventFlags::CMDLINE_UNAVAILABLE));
    }
}
