use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const TERMINATE_EXIT_CODE: u32 = 0x4752_4142;
const IDENTITY_TOLERANCE_NS: u64 = 2_000_000_000;
fn identity_matches(expected: u64, actual: u64) -> bool {
    expected.abs_diff(actual) <= IDENTITY_TOLERANCE_NS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub pid: u32,
    pub expected_start_unix_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    DryRun,
    Suspend,
    Resume,
    Terminate,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Contained { partial: bool },
    DryRun,
    AlreadyExited,
    AccessDenied,
    IdentityMismatch,
    Refused(String),
    Error(u32),
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OutcomeWire {
    Contained,
    ContainedPartial { partial: bool },
    DryRun,
    AlreadyExited,
    AccessDenied,
    IdentityMismatch,
    Refused(String),
    Error(u32),
}

impl Serialize for Outcome {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let wire = match self {
            Self::Contained { partial: false } => OutcomeWire::Contained,
            Self::Contained { partial: true } => OutcomeWire::ContainedPartial { partial: true },
            Self::DryRun => OutcomeWire::DryRun,
            Self::AlreadyExited => OutcomeWire::AlreadyExited,
            Self::AccessDenied => OutcomeWire::AccessDenied,
            Self::IdentityMismatch => OutcomeWire::IdentityMismatch,
            Self::Refused(reason) => OutcomeWire::Refused(reason.clone()),
            Self::Error(code) => OutcomeWire::Error(*code),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Outcome {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(match OutcomeWire::deserialize(deserializer)? {
            OutcomeWire::Contained => Self::Contained { partial: false },
            OutcomeWire::ContainedPartial { partial } => Self::Contained { partial },
            OutcomeWire::DryRun => Self::DryRun,
            OutcomeWire::AlreadyExited => Self::AlreadyExited,
            OutcomeWire::AccessDenied => Self::AccessDenied,
            OutcomeWire::IdentityMismatch => Self::IdentityMismatch,
            OutcomeWire::Refused(reason) => Self::Refused(reason),
            OutcomeWire::Error(code) => Self::Error(code),
        })
    }
}

const SUSPEND_PASS_LIMIT: usize = 16;
const SUSPEND_TIME_LIMIT: Duration = Duration::from_millis(250);

fn suspend_until_stable<E, S>(
    mut enumerate: E,
    mut suspend: S,
    pass_limit: usize,
    time_limit: Duration,
) -> Outcome
where
    E: FnMut() -> Result<Vec<u32>, Outcome>,
    S: FnMut(u32) -> Result<(), Outcome>,
{
    let started = Instant::now();
    let mut suspended = HashSet::new();
    let mut found_any = false;
    for pass in 0..pass_limit {
        if started.elapsed() >= time_limit {
            return if found_any {
                Outcome::Contained { partial: true }
            } else {
                Outcome::AlreadyExited
            };
        }
        let threads = match enumerate() {
            Ok(threads) => threads,
            Err(error) => return error,
        };
        if threads.is_empty() && !found_any {
            return Outcome::AlreadyExited;
        }
        let mut new_threads = 0;
        for thread_id in threads {
            if suspended.insert(thread_id) {
                found_any = true;
                new_threads += 1;
                if let Err(error) = suspend(thread_id) {
                    return error;
                }
            }
        }
        if new_threads == 0 {
            return Outcome::Contained { partial: false };
        }
        if pass + 1 == pass_limit || started.elapsed() >= time_limit {
            return Outcome::Contained { partial: true };
        }
    }
    Outcome::Contained { partial: true }
}

/// Process containment operations. Implementations must return outcomes rather than panic.
pub trait Containment: Send + Sync {
    fn contain(&self, target: Target, mode: Mode) -> Outcome;
}

#[derive(Debug, Clone, Default)]
pub struct GuardRails {
    bundle_dirs: Vec<PathBuf>,
    daemon_pid: Option<u32>,
    parent_pid: Option<u32>,
}

impl GuardRails {
    pub fn for_current_process(bundle_dirs: impl IntoIterator<Item = PathBuf>) -> Self {
        Self::new(bundle_dirs, std::process::id(), current_parent_pid())
    }
    pub fn new(
        bundle_dirs: impl IntoIterator<Item = PathBuf>,
        daemon_pid: u32,
        parent_pid: Option<u32>,
    ) -> Self {
        Self {
            bundle_dirs: bundle_dirs.into_iter().take(4).collect(),
            daemon_pid: Some(daemon_pid),
            parent_pid,
        }
    }

    pub fn register_bundle_dir(&mut self, path: PathBuf) {
        if self.bundle_dirs.len() < 4
            && !self.bundle_dirs.iter().any(|existing| {
                existing
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&path.to_string_lossy())
            })
        {
            self.bundle_dirs.push(path);
        }
    }

    fn refuses_pid(&self, pid: u32) -> bool {
        pid == 0 || pid == 4 || self.daemon_pid == Some(pid) || self.parent_pid == Some(pid)
    }

    fn refuses_image(&self, image: &str) -> bool {
        let is_named_bundle = normalize(image)
            .is_some_and(|normalized| normalized.split('\\').any(|part| part == "tor browser"));
        is_named_bundle
            || self
                .bundle_dirs
                .iter()
                .any(|root| path_is_within(image, &root.to_string_lossy()))
    }
}

#[cfg(not(windows))]
fn current_parent_pid() -> Option<u32> {
    None
}

#[cfg(windows)]
fn current_parent_pid() -> Option<u32> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
    };
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return None;
    }
    let pid = std::process::id();
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..unsafe { std::mem::zeroed() }
    };
    let mut found = None;
    let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) };
    while ok != 0 {
        if entry.th32ProcessID == pid {
            found = Some(entry.th32ParentProcessID);
            break;
        }
        ok = unsafe { Process32NextW(snapshot, &mut entry) };
    }
    unsafe {
        let _ = CloseHandle(snapshot);
    }
    found
}

fn normalize(path: &str) -> Option<String> {
    let path = path
        .strip_prefix(r"\\?\")
        .unwrap_or(path)
        .replace('/', "\\");
    let root_depth = if path.starts_with(r"\\") {
        2
    } else if path.as_bytes().get(1) == Some(&b':') {
        1
    } else {
        0
    };
    let mut parts = Vec::new();
    for part in path.split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.len() > root_depth {
                    parts.pop();
                }
            }
            value => parts.push(value.to_lowercase()),
        }
    }
    let normalized = parts.join("\\");
    (!normalized.is_empty()).then_some(normalized)
}

fn path_is_within(image: &str, root: &str) -> bool {
    let (Some(image), Some(root)) = (normalize(image), normalize(root)) else {
        return false;
    };
    image == root
        || image
            .strip_prefix(&root)
            .is_some_and(|rest| rest.starts_with('\\'))
}

#[derive(Debug, Clone)]
pub struct NativeContainment {
    guards: std::sync::Arc<std::sync::RwLock<GuardRails>>,
}

impl NativeContainment {
    pub fn new(guards: GuardRails) -> Self {
        Self {
            guards: std::sync::Arc::new(std::sync::RwLock::new(guards)),
        }
    }

    pub fn add_bundle_dir(&self, path: PathBuf) {
        if let Ok(mut guards) = self.guards.write() {
            guards.register_bundle_dir(path);
        }
    }

    #[cfg(windows)]
    pub fn contain_current(&self, pid: u32, mode: Mode) -> Outcome {
        windows_backend::current_target(pid)
            .map(|target| self.contain(target, mode))
            .unwrap_or_else(|error| error)
    }
}

#[cfg(not(windows))]
impl Containment for NativeContainment {
    fn contain(&self, target: Target, mode: Mode) -> Outcome {
        let Ok(guards) = self.guards.read() else {
            return Outcome::Error(0);
        };
        if guards.refuses_pid(target.pid) {
            return Outcome::Refused("protected pid".into());
        }
        if mode == Mode::DryRun {
            Outcome::DryRun
        } else {
            Outcome::Refused("containment is unavailable on this platform".into())
        }
    }
}

#[cfg(windows)]
mod windows_backend {
    use super::*;
    use std::mem::MaybeUninit;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME, GetLastError, INVALID_HANDLE_VALUE},
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First,
                Thread32Next,
            },
            Threading::{
                GetProcessTimes, OpenProcess, OpenThread, PROCESS_NAME_WIN32,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, QueryFullProcessImageNameW,
                ResumeThread, SuspendThread, THREAD_SUSPEND_RESUME, TerminateProcess,
            },
        },
    };

    struct Handle(isize);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    fn unix_ns(time: FILETIME) -> u64 {
        let ticks = (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
        ticks
            .saturating_sub(116_444_736_000_000_000)
            .saturating_mul(100)
    }

    fn last_error() -> Outcome {
        let code = unsafe { GetLastError() };
        match code {
            5 => Outcome::AccessDenied,
            87 | 1168 => Outcome::AlreadyExited,
            n => Outcome::Error(n),
        }
    }

    pub(super) fn current_target(pid: u32) -> Result<Target, Outcome> {
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process == 0 {
            return Err(last_error());
        }
        let _process = Handle(process);
        let mut created = MaybeUninit::<FILETIME>::uninit();
        let mut exited = MaybeUninit::<FILETIME>::uninit();
        let mut kernel = MaybeUninit::<FILETIME>::uninit();
        let mut user = MaybeUninit::<FILETIME>::uninit();
        if unsafe {
            GetProcessTimes(
                process,
                created.as_mut_ptr(),
                exited.as_mut_ptr(),
                kernel.as_mut_ptr(),
                user.as_mut_ptr(),
            )
        } == 0
        {
            return Err(last_error());
        }
        Ok(Target {
            pid,
            expected_start_unix_ns: unix_ns(unsafe { created.assume_init() }),
        })
    }

    fn suspend(pid: u32) -> Outcome {
        suspend_until_stable(
            || {
                let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
                if snapshot == INVALID_HANDLE_VALUE {
                    return Err(last_error());
                }
                let _snapshot = Handle(snapshot);
                let mut entry = THREADENTRY32 {
                    dwSize: size_of::<THREADENTRY32>() as u32,
                    ..unsafe { std::mem::zeroed() }
                };
                let mut ids = Vec::new();
                let mut ok = unsafe { Thread32First(snapshot, &mut entry) };
                while ok != 0 {
                    if entry.th32OwnerProcessID == pid {
                        ids.push(entry.th32ThreadID);
                    }
                    ok = unsafe { Thread32Next(snapshot, &mut entry) };
                }
                Ok(ids)
            },
            |thread_id| {
                let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, thread_id) };
                if thread == 0 {
                    return Err(last_error());
                }
                let _thread = Handle(thread);
                if unsafe { SuspendThread(thread) } == u32::MAX {
                    Err(last_error())
                } else {
                    Ok(())
                }
            },
            SUSPEND_PASS_LIMIT,
            SUSPEND_TIME_LIMIT,
        )
    }

    fn resume(pid: u32) -> Outcome {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return last_error();
        }
        let _snapshot = Handle(snapshot);
        let mut entry = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            ..unsafe { std::mem::zeroed() }
        };
        let mut found = false;
        let mut ok = unsafe { Thread32First(snapshot, &mut entry) };
        while ok != 0 {
            if entry.th32OwnerProcessID == pid {
                found = true;
                let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
                if thread == 0 {
                    return last_error();
                }
                let _thread = Handle(thread);
                if unsafe { ResumeThread(thread) } == u32::MAX {
                    return last_error();
                }
            }
            ok = unsafe { Thread32Next(snapshot, &mut entry) };
        }
        if found {
            Outcome::Contained { partial: false }
        } else {
            Outcome::AlreadyExited
        }
    }

    impl Containment for NativeContainment {
        fn contain(&self, target: Target, mode: Mode) -> Outcome {
            std::panic::catch_unwind(|| {
                let Ok(guards) = self.guards.read() else {
                    return Outcome::Error(0);
                };
                if guards.refuses_pid(target.pid) {
                    return Outcome::Refused("protected pid".into());
                }
                let access = PROCESS_QUERY_LIMITED_INFORMATION
                    | if mode == Mode::Terminate {
                        PROCESS_TERMINATE
                    } else {
                        0
                    };
                let process = unsafe { OpenProcess(access, 0, target.pid) };
                if process == 0 {
                    return last_error();
                }
                let _process = Handle(process);
                let mut image_buffer = [0u16; 32768];
                let mut image_len = image_buffer.len() as u32;
                if unsafe {
                    QueryFullProcessImageNameW(
                        process,
                        PROCESS_NAME_WIN32,
                        image_buffer.as_mut_ptr(),
                        &mut image_len,
                    )
                } == 0
                {
                    return last_error();
                }
                let image = String::from_utf16_lossy(&image_buffer[..image_len as usize]);
                if guards.refuses_image(&image) {
                    return Outcome::Refused("protected bundle image".into());
                }
                let mut created = MaybeUninit::<FILETIME>::uninit();
                let mut exited = MaybeUninit::<FILETIME>::uninit();
                let mut kernel = MaybeUninit::<FILETIME>::uninit();
                let mut user = MaybeUninit::<FILETIME>::uninit();
                if unsafe {
                    GetProcessTimes(
                        process,
                        created.as_mut_ptr(),
                        exited.as_mut_ptr(),
                        kernel.as_mut_ptr(),
                        user.as_mut_ptr(),
                    )
                } == 0
                {
                    return last_error();
                }
                let actual = unix_ns(unsafe { created.assume_init() });
                if !identity_matches(target.expected_start_unix_ns, actual) {
                    return Outcome::IdentityMismatch;
                }
                match mode {
                    Mode::DryRun => Outcome::DryRun,
                    Mode::Suspend => suspend(target.pid),
                    Mode::Resume => resume(target.pid),
                    Mode::Terminate => {
                        if unsafe { TerminateProcess(process, TERMINATE_EXIT_CODE) } != 0 {
                            Outcome::Contained { partial: false }
                        } else {
                            last_error()
                        }
                    }
                }
            })
            .unwrap_or(Outcome::Error(0))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    #[test]
    fn guard_rails_cover_bundle_and_protected_pids() {
        let guards = GuardRails::new([PathBuf::from(r"C:\Tor Browser")], 50, Some(40));
        assert!(guards.refuses_image(r"c:/tor browser/Browser/firefox.exe"));
        assert!(guards.refuses_image(r"E:\Custom Apps\Tor Browser\Browser\firefox.exe"));
        assert!(!guards.refuses_image(r"C:\Tor Browserish\firefox.exe"));
        for pid in [0, 4, 40, 50] {
            assert!(guards.refuses_pid(pid));
        }
    }
    #[test]
    fn bundle_path_matching_is_lexical_and_case_insensitive() {
        assert!(path_is_within(r"C:\Tor\..\Tor\app.exe", r"c:\tor"));
        assert!(path_is_within(r"\\?\C:\Tor\app.exe", r"c:\tor"));
        assert!(path_is_within(r"C:\..\Tor\app.exe", r"C:\tor"));
        assert!(!path_is_within(r"C:\tor-old\app.exe", r"C:\tor"));
    }
    struct Mock(Outcome);
    impl Containment for Mock {
        fn contain(&self, _: Target, _: Mode) -> Outcome {
            self.0.clone()
        }
    }
    #[test]
    fn mock_backend_covers_every_outcome() {
        let outcomes = [
            Outcome::Contained { partial: false },
            Outcome::DryRun,
            Outcome::AlreadyExited,
            Outcome::AccessDenied,
            Outcome::IdentityMismatch,
            Outcome::Refused("guard".into()),
            Outcome::Error(123),
        ];
        for expected in outcomes {
            assert_eq!(
                Mock(expected.clone()).contain(
                    Target {
                        pid: 10,
                        expected_start_unix_ns: 1
                    },
                    Mode::Suspend
                ),
                expected
            );
        }
    }

    #[test]
    fn identity_mismatch_is_rejected_outside_two_second_tolerance() {
        assert!(identity_matches(10_000_000_000, 11_999_999_999));
        assert!(!identity_matches(10_000_000_000, 12_000_000_001));
    }

    #[test]
    fn suspend_enumerates_again_until_no_new_threads_appear() {
        let passes = RefCell::new(vec![vec![1], vec![1, 2], vec![1, 2]]);
        let suspended = RefCell::new(Vec::new());
        let outcome = suspend_until_stable(
            || Ok(passes.borrow_mut().remove(0)),
            |id| {
                suspended.borrow_mut().push(id);
                Ok(())
            },
            8,
            Duration::from_secs(1),
        );
        assert_eq!(outcome, Outcome::Contained { partial: false });
        assert_eq!(*suspended.borrow(), vec![1, 2]);
    }

    #[test]
    fn suspend_reports_partial_when_pass_limit_is_hit() {
        let mut next = 0;
        let outcome = suspend_until_stable(
            || {
                next += 1;
                Ok(vec![next])
            },
            |_| Ok(()),
            2,
            Duration::from_secs(1),
        );
        assert_eq!(outcome, Outcome::Contained { partial: true });
    }

    #[test]
    fn suspend_reports_partial_when_time_limit_is_hit() {
        let outcome = suspend_until_stable(
            || Ok(vec![1]),
            |_| {
                std::thread::sleep(Duration::from_millis(5));
                Ok(())
            },
            8,
            Duration::from_millis(1),
        );
        assert_eq!(outcome, Outcome::Contained { partial: true });
    }
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn suspend_and_terminate_harmless_ping() {
        use std::{process::Command, thread, time::Duration};
        let mut child = Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .spawn()
            .unwrap();
        let pid = child.id();
        let expected_start_unix_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        let target = Target {
            pid,
            expected_start_unix_ns,
        };
        let backend = NativeContainment::new(GuardRails::new([], std::process::id(), None));
        // This ignored manual integration test obtains the process identity from the event-like target.
        assert_eq!(
            backend.contain(target, Mode::Suspend),
            Outcome::Contained { partial: false }
        );
        assert!(has_suspended_thread(pid));
        thread::sleep(Duration::from_millis(100));
        assert!(child.try_wait().unwrap().is_none());
        let _ = backend.contain(target, Mode::Terminate);
        assert!(child.wait().unwrap().code().is_some());
    }

    #[cfg(windows)]
    fn has_suspended_thread(pid: u32) -> bool {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
            System::{
                Diagnostics::ToolHelp::{
                    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First,
                    Thread32Next,
                },
                Threading::{OpenThread, ResumeThread, SuspendThread, THREAD_SUSPEND_RESUME},
            },
        };
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut entry = THREADENTRY32 {
            dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
            ..unsafe { std::mem::zeroed() }
        };
        let mut ok = unsafe { Thread32First(snapshot, &mut entry) };
        let mut suspended = false;
        while ok != 0 {
            if entry.th32OwnerProcessID == pid {
                let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
                if thread != 0 {
                    let previous = unsafe { SuspendThread(thread) };
                    if previous != u32::MAX {
                        suspended = previous > 0;
                        let _ = unsafe { ResumeThread(thread) };
                    }
                    let _ = unsafe { CloseHandle(thread) };
                    break;
                }
            }
            ok = unsafe { Thread32Next(snapshot, &mut entry) };
        }
        let _ = unsafe { CloseHandle(snapshot) };
        suspended
    }
}
