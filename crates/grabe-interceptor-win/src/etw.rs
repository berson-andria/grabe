use crate::scope::{
    BUNDLE_SCAN_MAX_PROCESSES, BUNDLE_SCAN_MAX_TIME, ProcessScope, SnapshotProcess,
    add_root_from_source, add_roots,
};
use crate::{ProcessStartFields, normalize_process_start};
use grabe_events::{EventKind, RawEvent};
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::null;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle as ThreadJoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::runtime::Handle;
use tokio::sync::mpsc::{self, Receiver, Sender, UnboundedReceiver, UnboundedSender};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_WMI_INSTANCE_NOT_FOUND, FILETIME, GetLastError, HANDLE,
};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROPERTY_DATA_DESCRIPTOR, ProcessTrace, StartTraceW,
    TdhGetProperty, TdhGetPropertySize, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::core::GUID;

const SESSION_NAME: [u16; 10] = [
    b'g' as u16,
    b'r' as u16,
    b'a' as u16,
    b'b' as u16,
    b'e' as u16,
    b'-' as u16,
    b'e' as u16,
    b't' as u16,
    b'w' as u16,
    0,
];
const SESSION_GUID: GUID = GUID {
    data1: 0x7d385caa,
    data2: 0xa51b,
    data3: 0x40f0,
    data4: [0xa3, 0x8c, 0x45, 0x43, 0x52, 0x41, 0x42, 0x45],
};
const KERNEL_PROCESS_PROVIDER: GUID = GUID {
    data1: 0x22fb2cd6,
    data2: 0x0e7b,
    data3: 0x422b,
    data4: [0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16],
};
const PROCESS_KEYWORD: u64 = 0x10;
// Verified with `logman query providers "Microsoft-Windows-Kernel-Process"`:
// PROCESS is 0x10 and Informational is the provider's lowest advertised level (4).
const PROCESS_PROVIDER_LEVEL: u8 = 4;
const PROCESS_START_EVENT_ID: u16 = 1;
const PROCESS_STOP_EVENT_ID: u16 = 2;
// 64 KB buffers and CPU-scaled counts absorb startup bursts, with a 64 MB cap.
const SESSION_BUFFER_SIZE_KB: u32 = 64;
const SESSION_MIN_BUFFERS_PER_CPU: u32 = 2;
const SESSION_MAX_BUFFERS_PER_CPU: u32 = 4;
const SESSION_MAX_BUFFERS: u32 = 1024;
const SESSION_FLUSH_TIMER_SECONDS: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProviderEnableConfig {
    level: u8,
    match_any_keyword: u64,
    match_all_keyword: u64,
}

const fn provider_enable_config() -> ProviderEnableConfig {
    ProviderEnableConfig {
        level: PROCESS_PROVIDER_LEVEL,
        match_any_keyword: PROCESS_KEYWORD,
        match_all_keyword: 0,
    }
}
const PROPERTY_BUFFER_LIMIT: u32 = 1024 * 1024;
const COMMAND_LINE_LOOKUP_TIMEOUT: Duration = Duration::from_millis(250);
const COMMAND_LINE_QUERY_BUFFER_BYTES: usize = 64 * 1024 + 64;
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
const MAX_CONCURRENT_COMMAND_LINE_LOOKUPS: usize = 64;
const DEVICE_MAP_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

static SESSION_RESERVED: AtomicBool = AtomicBool::new(false);
static CTRL_HANDLER_REGISTERED: AtomicBool = AtomicBool::new(false);
static ACTIVE_SESSION_HANDLE: AtomicU64 = AtomicU64::new(0);
static CTRL_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Session options for optional browser and Tor process roots.
#[derive(Debug, Clone, Default)]
pub struct MonitorConfig {
    /// Browser PID and optional Tor daemon/pluggable-transport roots. Unavailable
    /// PIDs are skipped and counted in [`MonitorStats::roots_skipped`].
    pub root_pids: Vec<u32>,
    /// Forward all process starts, bypassing process-tree filtering.
    pub debug_all: bool,
}

/// Errors reported while creating or running an ETW monitor.
#[derive(Debug, Clone, Error)]
pub enum MonitorError {
    #[error("ETW access was denied; run the interceptor as Administrator")]
    AdministratorRequired,
    #[error("ETW {operation} failed with Win32 status {status}")]
    EtwStatus {
        operation: &'static str,
        status: u32,
    },
    #[error("the ETW session stopped unexpectedly (status {status})")]
    SessionStopped { status: u32 },
    #[error("ETW process event property {property} was unavailable (status {status})")]
    EventPropertyUnavailable { property: &'static str, status: u32 },
    #[error("ETW process event property {property} had an invalid size")]
    EventPropertyMalformed { property: &'static str },
    #[error("the process-tree tracking state is unavailable")]
    TrackingStateUnavailable,
    #[error("the daemon event receiver was closed")]
    EventReceiverClosed,
    #[error("an ETW monitor is already active in this process")]
    AlreadyActive,
    #[error("ETW monitor requires a running Tokio runtime")]
    TokioRuntimeRequired,
    #[error("failed to start {worker} thread: {message}")]
    ThreadStart {
        worker: &'static str,
        message: String,
    },
    #[error("the {worker} thread panicked")]
    ThreadPanicked { worker: &'static str },
    #[error("SetConsoleCtrlHandler failed with Win32 status {status}")]
    ConsoleHandler { status: u32 },
}

/// A live ETW monitor. Errors are delivered independently of the event stream.
pub struct EtwMonitor {
    pub events: Receiver<TimedEvent>,
    pub errors: UnboundedReceiver<MonitorError>,
    session_handle: u64,
    shutdown: Arc<AtomicBool>,
    trace_thread: Option<ThreadJoinHandle<()>>,
    supervisor_thread: Option<ThreadJoinHandle<()>>,
    stopped: bool,
    stats: Arc<MonitorStatsCounters>,
    scope: Arc<Mutex<ProcessScope>>,
}

#[derive(Debug, Clone)]
pub struct TimedEvent {
    pub event: RawEvent,
    pub timing: EventTiming,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct EventTiming {
    pub event_time_ns: u64,
    pub callback_time_ns: u64,
    pub handoff_time_ns: u64,
}

/// Counts accumulated by a live monitor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MonitorStats {
    pub events_seen: u64,
    pub process_start_events: u64,
    pub event_ids: Vec<(u16, u64)>,
    pub events_ignored: u64,
    pub cmdline_unavailable: u64,
    pub cmdline_over_50ms: u64,
    pub cmdline_median_ms: u64,
    pub events_lost: u64,
    pub path_unmapped: u64,
    pub roots_skipped: u64,
    pub roots_unresolved: u64,
    pub roots_seeded: u64,
    pub children_accepted_via_tombstone: u64,
}

#[derive(Default)]
struct MonitorStatsCounters {
    events_seen: AtomicU64,
    process_start_events: AtomicU64,
    cmdline_unavailable: AtomicU64,
    cmdline_over_50ms: AtomicU64,
    cmdline_histogram: Mutex<CmdlineHistogram>,
    events_lost: AtomicU64,
    path_unmapped: AtomicU64,
    roots_skipped: AtomicU64,
    roots_unresolved: AtomicU64,
    roots_seeded: AtomicU64,
    children_accepted_via_tombstone: AtomicU64,
    locally_dropped: AtomicU64,
    event_ids: Mutex<HashMap<u16, u64>>,
    events_ignored: AtomicU64,
}

struct CmdlineHistogram([u64; 64]);
impl Default for CmdlineHistogram {
    fn default() -> Self {
        Self([0; 64])
    }
}

impl MonitorStatsCounters {
    fn record_event_id(&self, event_id: u16) {
        self.events_seen.fetch_add(1, Ordering::Relaxed);
        if event_id == PROCESS_START_EVENT_ID {
            self.process_start_events.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut ids) = self.event_ids.lock() {
            *ids.entry(event_id).or_default() += 1;
        }
        if event_id != PROCESS_START_EVENT_ID && event_id != PROCESS_STOP_EVENT_ID {
            self.events_ignored.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> MonitorStats {
        MonitorStats {
            events_seen: self.events_seen.load(Ordering::Relaxed),
            process_start_events: self.process_start_events.load(Ordering::Relaxed),
            event_ids: {
                let mut ids = self
                    .event_ids
                    .lock()
                    .map(|counts| {
                        counts
                            .iter()
                            .map(|(id, count)| (*id, *count))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                ids.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                ids.truncate(5);
                ids
            },
            events_ignored: self.events_ignored.load(Ordering::Relaxed),
            cmdline_unavailable: self.cmdline_unavailable.load(Ordering::Relaxed),
            cmdline_over_50ms: self.cmdline_over_50ms.load(Ordering::Relaxed),
            cmdline_median_ms: {
                let bins = self
                    .cmdline_histogram
                    .lock()
                    .map(|bins| bins.0)
                    .unwrap_or([0; 64]);
                let total: u64 = bins.iter().sum();
                let mut seen = 0;
                bins.iter()
                    .enumerate()
                    .find_map(|(i, count)| {
                        seen += *count;
                        (seen >= total.div_ceil(2) && total > 0).then_some(if i == 0 {
                            0
                        } else {
                            1u64 << (i - 1)
                        })
                    })
                    .unwrap_or(0)
            },
            events_lost: self.events_lost.load(Ordering::Relaxed),
            path_unmapped: self.path_unmapped.load(Ordering::Relaxed),
            roots_skipped: self.roots_skipped.load(Ordering::Relaxed),
            roots_unresolved: self.roots_unresolved.load(Ordering::Relaxed),
            roots_seeded: self.roots_seeded.load(Ordering::Relaxed),
            children_accepted_via_tombstone: self
                .children_accepted_via_tombstone
                .load(Ordering::Relaxed),
        }
    }
}

/// Cloneable read-only access to a monitor's live counters.
#[derive(Clone)]
pub struct MonitorStatsHandle(Arc<MonitorStatsCounters>);

impl MonitorStatsHandle {
    /// Return a cheap snapshot of the current counters.
    pub fn stats(&self) -> MonitorStats {
        self.0.snapshot()
    }
}

struct SessionReservation(bool);

impl SessionReservation {
    fn acquire() -> Result<Self, MonitorError> {
        SESSION_RESERVED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self(true))
            .map_err(|_| MonitorError::AlreadyActive)
    }

    fn release(mut self) {
        self.0 = false;
        SESSION_RESERVED.store(false, Ordering::Release);
    }
}

impl Drop for SessionReservation {
    fn drop(&mut self) {
        if self.0 {
            SESSION_RESERVED.store(false, Ordering::Release);
        }
    }
}

#[repr(C)]
struct PropertiesBuffer {
    properties: EVENT_TRACE_PROPERTIES,
    logger_name: [u16; 10],
}

impl PropertiesBuffer {
    fn new() -> Self {
        let mut value: Self = unsafe { zeroed() };
        value.logger_name = SESSION_NAME;
        value.properties.Wnode.BufferSize =
            (size_of::<EVENT_TRACE_PROPERTIES>() + size_of::<[u16; 10]>()) as u32;
        value.properties.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        value
    }

    fn for_start() -> Self {
        let mut value = Self::new();
        value.properties.Wnode.Guid = SESSION_GUID;
        value.properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        value.properties.Wnode.ClientContext = 2;
        value.properties.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        let cpus = std::thread::available_parallelism().map_or(1, |count| count.get()) as u32;
        value.properties.BufferSize = SESSION_BUFFER_SIZE_KB;
        value.properties.MinimumBuffers =
            (cpus * SESSION_MIN_BUFFERS_PER_CPU).clamp(2, SESSION_MAX_BUFFERS);
        value.properties.MaximumBuffers = (cpus * SESSION_MAX_BUFFERS_PER_CPU)
            .max(value.properties.MinimumBuffers)
            .min(SESSION_MAX_BUFFERS);
        value.properties.FlushTimer = SESSION_FLUSH_TIMER_SECONDS;
        value
    }
}

struct CapturedStart {
    pid: u32,
    parent_pid: u32,
    image_path: Vec<u16>,
    session_id: u32,
    timestamp_ns: u64,
    callback_time_ns: u64,
    creation_time: u64,
}

struct CallbackState {
    runtime: Handle,
    event_sender: Sender<TimedEvent>,
    errors: UnboundedSender<MonitorError>,
    scope: Arc<Mutex<ProcessScope>>,
    stats: Arc<MonitorStatsCounters>,
    lookup_permits: Arc<Semaphore>,
    shutdown: Arc<AtomicBool>,
    device_map: Arc<Mutex<HashMap<String, String>>>,
    last_device_map_refresh: Arc<Mutex<Instant>>,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

struct OwnedProcess(HANDLE);

impl Drop for OwnedProcess {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

impl EtwMonitor {
    /// Start the real-time Kernel-Process ETW session.
    ///
    /// A Tokio runtime must be active. `root_pids` should include the browser
    /// PID and any Tor daemon or pluggable-transport PIDs to monitor directly.
    pub fn start(config: MonitorConfig) -> Result<Self, MonitorError> {
        let reservation = SessionReservation::acquire()?;
        let runtime = Handle::try_current().map_err(|_| MonitorError::TokioRuntimeRequired)?;
        stop_stale_session()?;
        let session_handle = start_session()?;
        let provider_config = provider_enable_config();
        let enable_status = unsafe {
            EnableTraceEx2(
                session_handle,
                &KERNEL_PROCESS_PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                provider_config.level,
                provider_config.match_any_keyword,
                provider_config.match_all_keyword,
                0,
                null(),
            )
        };
        if enable_status != 0 {
            let _ = stop_session(session_handle);
            return Err(etw_status("provider enable", enable_status));
        }

        let mut scope = ProcessScope::new(config.debug_all);
        let stats = Arc::new(MonitorStatsCounters::default());
        if !config.debug_all {
            let (skipped, unresolved) =
                add_roots(&mut scope, config.root_pids, lookup_process_identity);
            stats.roots_skipped.store(skipped, Ordering::Relaxed);
            stats.roots_unresolved.store(unresolved, Ordering::Relaxed);
        }
        let scope = Arc::new(Mutex::new(scope));

        let (events_sender, events) = mpsc::channel(1024);
        let (errors_sender, errors) = mpsc::unbounded_channel();
        let shutdown = Arc::new(AtomicBool::new(false));
        let trace_finished = Arc::new(AtomicBool::new(false));
        let fatal_reported = Arc::new(AtomicBool::new(false));
        let state = Arc::new(CallbackState {
            runtime: runtime.clone(),
            event_sender: events_sender.clone(),
            errors: errors_sender.clone(),
            scope: Arc::clone(&scope),
            stats: Arc::clone(&stats),
            lookup_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_COMMAND_LINE_LOOKUPS)),
            shutdown: Arc::clone(&shutdown),
            device_map: Arc::new(Mutex::new(query_device_map())),
            last_device_map_refresh: Arc::new(Mutex::new(Instant::now())),
        });

        let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { zeroed() };
        logfile.LoggerName = SESSION_NAME.as_ptr() as *mut u16;
        logfile.Anonymous1 = EVENT_TRACE_LOGFILEW_0 {
            ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
        };
        logfile.Anonymous2 = EVENT_TRACE_LOGFILEW_1 {
            EventRecordCallback: Some(process_event_callback),
        };
        logfile.Context = Arc::as_ptr(&state) as *mut c_void;

        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == usize::MAX as u64 {
            let status = unsafe { GetLastError() };
            let _ = stop_session(session_handle);
            return Err(etw_status("OpenTraceW", status));
        }

        let trace_shutdown = Arc::clone(&shutdown);
        let trace_finished_thread = Arc::clone(&trace_finished);
        let trace_fatal_reported = Arc::clone(&fatal_reported);
        let trace_errors = errors_sender.clone();
        let trace_thread = match thread::Builder::new()
            .name("grabe-etw-trace".to_owned())
            .spawn(move || {
                let status = unsafe { ProcessTrace(&trace_handle, 1, null(), null()) };
                unsafe {
                    CloseTrace(trace_handle);
                }
                trace_finished_thread.store(true, Ordering::Release);
                if !trace_shutdown.load(Ordering::Acquire)
                    && !CTRL_STOP_REQUESTED.load(Ordering::Acquire)
                {
                    report_fatal(
                        &trace_errors,
                        &trace_fatal_reported,
                        MonitorError::SessionStopped { status },
                    );
                }
                drop(state);
            }) {
            Ok(thread) => thread,
            Err(error) => {
                unsafe {
                    CloseTrace(trace_handle);
                }
                let _ = stop_session(session_handle);
                return Err(MonitorError::ThreadStart {
                    worker: "ETW trace",
                    message: error.to_string(),
                });
            }
        };

        let supervisor_shutdown = Arc::clone(&shutdown);
        let supervisor_finished = Arc::clone(&trace_finished);
        let supervisor_fatal_reported = Arc::clone(&fatal_reported);
        let supervisor_stats = Arc::clone(&stats);
        let supervisor_errors = errors_sender.clone();
        let supervisor_events = events_sender;
        let supervisor_thread = match thread::Builder::new()
            .name("grabe-etw-supervisor".to_owned())
            .spawn(move || {
                supervise_session(
                    session_handle,
                    supervisor_shutdown,
                    supervisor_finished,
                    supervisor_fatal_reported,
                    supervisor_stats,
                    supervisor_events,
                    supervisor_errors,
                );
            }) {
            Ok(thread) => thread,
            Err(error) => {
                shutdown.store(true, Ordering::Release);
                let _ = stop_session(session_handle);
                let _ = trace_thread.join();
                return Err(MonitorError::ThreadStart {
                    worker: "ETW supervisor",
                    message: error.to_string(),
                });
            }
        };

        CTRL_STOP_REQUESTED.store(false, Ordering::Release);
        ACTIVE_SESSION_HANDLE.store(session_handle.Value, Ordering::Release);
        if unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) } == 0 {
            let status = unsafe { GetLastError() };
            ACTIVE_SESSION_HANDLE.store(0, Ordering::Release);
            shutdown.store(true, Ordering::Release);
            let _ = stop_session(session_handle);
            let _ = trace_thread.join();
            let _ = supervisor_thread.join();
            return Err(MonitorError::ConsoleHandler { status });
        }
        CTRL_HANDLER_REGISTERED.store(true, Ordering::Release);

        let monitor = Self {
            events,
            errors,
            session_handle: session_handle.Value,
            shutdown,
            trace_thread: Some(trace_thread),
            supervisor_thread: Some(supervisor_thread),
            stopped: false,
            stats,
            scope,
        };
        reservation.release();
        Ok(monitor)
    }

    /// Add a root to this live session. An unavailable PID is counted and skipped.
    pub fn add_root(&self, pid: u32, hint: Option<&std::path::Path>) -> Result<(), MonitorError> {
        let hint = hint.map(|path| path.to_string_lossy().into_owned());
        let mut scope = self
            .scope
            .lock()
            .map_err(|_| MonitorError::TrackingStateUnavailable)?;
        let (resolved, registered) =
            add_root_from_source(&mut scope, pid, hint.as_deref(), lookup_process_identity);
        drop(scope);
        if !resolved {
            self.stats.roots_unresolved.fetch_add(1, Ordering::Relaxed);
        }
        if !registered {
            self.stats.roots_skipped.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(pid, "skipping unavailable monitor root");
        }
        Ok(())
    }

    /// Register a bundle directory for process-start auto-rooting (maximum four).
    pub fn add_bundle_dir(&self, path: impl AsRef<std::path::Path>) -> Result<(), MonitorError> {
        let path = path.as_ref();
        let path_text = path.to_string_lossy();
        let mut scope = self
            .scope
            .lock()
            .map_err(|_| MonitorError::TrackingStateUnavailable)?;
        scope.add_bundle_dir(&path_text);
        let seeded = scope.seed_bundle_processes(
            &path_text,
            snapshot_running_processes(),
            BUNDLE_SCAN_MAX_PROCESSES,
            BUNDLE_SCAN_MAX_TIME,
        );
        self.stats
            .roots_seeded
            .fetch_add(seeded as u64, Ordering::Relaxed);
        Ok(())
    }

    /// Stop the ETW session and join its worker threads.
    pub fn stop(&mut self) -> Result<(), MonitorError> {
        if self.stopped {
            return Ok(());
        }
        self.shutdown.store(true, Ordering::Release);
        CTRL_STOP_REQUESTED.store(true, Ordering::Release);
        let stop_result = stop_session(
            windows_sys::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE {
                Value: self.session_handle,
            },
        );

        let trace_result = join_thread(&mut self.trace_thread, "ETW trace");
        let supervisor_result = join_thread(&mut self.supervisor_thread, "ETW supervisor");

        let handler_result = if CTRL_HANDLER_REGISTERED.swap(false, Ordering::AcqRel)
            && unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 0) } == 0
        {
            Err(MonitorError::ConsoleHandler {
                status: unsafe { GetLastError() },
            })
        } else {
            Ok(())
        };
        ACTIVE_SESSION_HANDLE.store(0, Ordering::Release);
        SESSION_RESERVED.store(false, Ordering::Release);
        self.stopped = true;

        stop_result
            .and(trace_result)
            .and(supervisor_result)
            .and(handler_result)
    }

    /// Return a cheap snapshot of the monitor's event counters.
    pub fn stats(&self) -> MonitorStats {
        self.stats.snapshot()
    }

    /// Clone a read-only handle that remains live while the monitor runs.
    pub fn stats_handle(&self) -> MonitorStatsHandle {
        MonitorStatsHandle(Arc::clone(&self.stats))
    }
}

impl Drop for EtwMonitor {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        if let Err(error) = self.stop() {
            tracing::warn!("failed to stop ETW monitor cleanly: {error}");
        }
    }
}

fn join_thread(
    thread: &mut Option<ThreadJoinHandle<()>>,
    worker: &'static str,
) -> Result<(), MonitorError> {
    if let Some(thread) = thread.take() {
        thread
            .join()
            .map_err(|_| MonitorError::ThreadPanicked { worker })?;
    }
    Ok(())
}

fn stop_stale_session() -> Result<(), MonitorError> {
    let session_name = SESSION_NAME;
    let mut stale_properties = PropertiesBuffer::new();
    let stale_status = unsafe {
        ControlTraceW(
            windows_sys::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE { Value: 0 },
            session_name.as_ptr(),
            &mut stale_properties.properties,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    if stale_status != 0 && stale_status != ERROR_WMI_INSTANCE_NOT_FOUND {
        return Err(etw_status("stale session stop", stale_status));
    }
    Ok(())
}

fn start_session()
-> Result<windows_sys::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE, MonitorError> {
    let session_name = SESSION_NAME;
    let mut properties = PropertiesBuffer::for_start();
    let mut handle = windows_sys::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE { Value: 0 };
    let status = unsafe {
        StartTraceW(
            &mut handle,
            session_name.as_ptr(),
            &mut properties.properties,
        )
    };
    if status != 0 {
        return Err(etw_status("StartTraceW", status));
    }
    Ok(handle)
}

fn stop_session(
    handle: windows_sys::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE,
) -> Result<(), MonitorError> {
    let mut properties = PropertiesBuffer::new();
    let status = unsafe {
        ControlTraceW(
            handle,
            null(),
            &mut properties.properties,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    if status == 0 || status == ERROR_WMI_INSTANCE_NOT_FOUND {
        Ok(())
    } else {
        Err(etw_status("session stop", status))
    }
}

fn etw_status(operation: &'static str, status: u32) -> MonitorError {
    if status == ERROR_ACCESS_DENIED {
        MonitorError::AdministratorRequired
    } else {
        MonitorError::EtwStatus { operation, status }
    }
}

fn report_fatal(
    errors: &UnboundedSender<MonitorError>,
    reported: &AtomicBool,
    error: MonitorError,
) {
    if reported
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
        && errors.send(error).is_err()
    {
        tracing::warn!("ETW error receiver has been dropped");
    }
}

fn supervise_session(
    session_handle: windows_sys::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE,
    shutdown: Arc<AtomicBool>,
    trace_finished: Arc<AtomicBool>,
    fatal_reported: Arc<AtomicBool>,
    stats: Arc<MonitorStatsCounters>,
    events: Sender<TimedEvent>,
    errors: UnboundedSender<MonitorError>,
) {
    let mut last_reported_lost = 0u64;
    let mut last_summary = Instant::now();
    loop {
        thread::sleep(Duration::from_secs(1));
        if shutdown.load(Ordering::Acquire) || CTRL_STOP_REQUESTED.load(Ordering::Acquire) {
            let _ = stop_session(session_handle);
            break;
        }
        if trace_finished.load(Ordering::Acquire) {
            report_fatal(
                &errors,
                &fatal_reported,
                MonitorError::SessionStopped { status: 0 },
            );
            let _ = stop_session(session_handle);
            break;
        }

        let mut properties = PropertiesBuffer::new();
        let status = unsafe {
            ControlTraceW(
                session_handle,
                null(),
                &mut properties.properties,
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        if status != 0 {
            report_fatal(
                &errors,
                &fatal_reported,
                MonitorError::SessionStopped { status },
            );
            break;
        }

        let etw_lost = u64::from(properties.properties.EventsLost)
            + u64::from(properties.properties.LogBuffersLost)
            + u64::from(properties.properties.RealTimeBuffersLost);
        let local_lost = stats.locally_dropped.load(Ordering::Acquire);
        let total_lost = etw_lost.saturating_add(local_lost);
        if last_summary.elapsed() >= Duration::from_secs(60) {
            let snapshot = stats.snapshot();
            tracing::info!(
                events_seen = snapshot.events_seen,
                event_ids = ?snapshot.event_ids,
                events_ignored = snapshot.events_ignored,
                events_lost_total = total_lost,
                children_accepted_via_tombstone = snapshot.children_accepted_via_tombstone,
                "ETW monitor 60s summary"
            );
            last_summary = Instant::now();
        }
        // ETW query values are cumulative; publish their increase as an interval delta.
        if total_lost > last_reported_lost {
            let delta = total_lost - last_reported_lost;
            let now = current_timestamp_ns();
            match events.try_send(TimedEvent {
                event: RawEvent::new(0, 0, 0, now, EventKind::EventLoss { count: delta }),
                timing: EventTiming {
                    event_time_ns: now,
                    callback_time_ns: now,
                    handoff_time_ns: now,
                },
            }) {
                Ok(()) => {
                    last_reported_lost = total_lost;
                    stats.events_lost.fetch_add(delta, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    report_fatal(&errors, &fatal_reported, MonitorError::EventReceiverClosed);
                    let _ = stop_session(session_handle);
                    break;
                }
            }
        }
        let now = current_timestamp_ns();
        match events.try_send(TimedEvent {
            event: RawEvent::new(0, 0, 0, now, EventKind::HookHeartbeat),
            timing: EventTiming {
                event_time_ns: now,
                callback_time_ns: now,
                handoff_time_ns: now,
            },
        }) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => {
                report_fatal(&errors, &fatal_reported, MonitorError::EventReceiverClosed);
                let _ = stop_session(session_handle);
                break;
            }
        }
    }
}

unsafe extern "system" fn process_event_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let record = unsafe { &*record };
    let context = record.UserContext.cast::<CallbackState>();
    if context.is_null() {
        return;
    }
    let state = unsafe { &*context };
    let event_id = record.EventHeader.EventDescriptor.Id;
    state.stats.record_event_id(event_id);
    match event_id {
        PROCESS_START_EVENT_ID => process_start_event(record, state),
        PROCESS_STOP_EVENT_ID => process_stop_event(record, state),
        _ => {}
    }
}

fn query_device_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    for letter in b'A'..=b'Z' {
        let drive = [letter as u16, b':' as u16, 0];
        let mut target = vec![0u16; 1024];
        let length =
            unsafe { QueryDosDeviceW(drive.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        if length == 0 {
            continue;
        }
        let device = String::from_utf16_lossy(&target[..length as usize])
            .split('\0')
            .next()
            .unwrap_or_default()
            .to_owned();
        if !device.is_empty() {
            map.insert(device, format!("{}:", letter as char));
        }
    }
    map
}

fn map_device_path(path: &str, map: &HashMap<String, String>) -> Option<String> {
    map.iter()
        .filter(|(device, _)| {
            path.get(..device.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(device))
                && (path.len() == device.len() || path.as_bytes().get(device.len()) == Some(&b'\\'))
        })
        .max_by_key(|(device, _)| device.len())
        .map(|(device, drive)| format!("{}{}", drive, &path[device.len()..]))
}

fn normalize_device_path(
    map: &Mutex<HashMap<String, String>>,
    last_refresh: &Mutex<Instant>,
    stats: &MonitorStatsCounters,
    path: &str,
) -> String {
    if path.is_empty() {
        return String::new();
    }
    if let Ok(mapping) = map.lock()
        && let Some(normalized) = map_device_path(path, &mapping)
    {
        return normalized;
    }
    if let Ok(mut refreshed) = last_refresh.lock()
        && refreshed.elapsed() >= DEVICE_MAP_REFRESH_INTERVAL
    {
        if let Ok(mut mapping) = map.lock() {
            *mapping = query_device_map();
        }
        *refreshed = Instant::now();
    }
    if let Ok(mapping) = map.lock()
        && let Some(normalized) = map_device_path(path, &mapping)
    {
        return normalized;
    }
    stats.path_unmapped.fetch_add(1, Ordering::Relaxed);
    path.to_owned()
}

fn process_start_event(record: &EVENT_RECORD, state: &CallbackState) {
    let captured = match read_process_start(record) {
        Ok(captured) => captured,
        Err(error) => {
            report_callback_error(state, error);
            return;
        }
    };
    let process_image = crate::decode_utf16(&captured.image_path);
    let process_image = normalize_device_path(
        &state.device_map,
        &state.last_device_map_refresh,
        &state.stats,
        &process_image,
    );
    let (in_scope, parent_exe, via_tombstone) = match state.scope.lock() {
        Ok(mut scope) => scope.process_start(
            captured.pid,
            captured.parent_pid,
            captured.creation_time,
            captured.timestamp_ns,
            &process_image,
        ),
        Err(_) => {
            report_callback_error(state, MonitorError::TrackingStateUnavailable);
            return;
        }
    };
    if !in_scope {
        return;
    }
    if via_tombstone {
        state
            .stats
            .children_accepted_via_tombstone
            .fetch_add(1, Ordering::Relaxed);
    }
    let permit = match Arc::clone(&state.lookup_permits).try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            let _ = state.stats.locally_dropped.fetch_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |count| Some(count.saturating_add(1)),
            );
            return;
        }
    };
    let runtime = state.runtime.clone();
    let event_sender = state.event_sender.clone();
    let errors = state.errors.clone();
    let shutdown = Arc::clone(&state.shutdown);
    let stats = Arc::clone(&state.stats);
    let device_map = Arc::clone(&state.device_map);
    let last_device_map_refresh = Arc::clone(&state.last_device_map_refresh);
    runtime.spawn(async move {
        let pid = captured.pid;
        let creation_time = captured.creation_time;
        let lookup = tokio::task::spawn_blocking(move || {
            let _permit: OwnedSemaphorePermit = permit;
            lookup_command_line(pid, creation_time)
        });
        let lookup_started = Instant::now();
        let looked_up_command_line =
            match tokio::time::timeout(COMMAND_LINE_LOOKUP_TIMEOUT, lookup).await {
                Ok(Ok(value)) => value,
                Ok(Err(error)) => {
                    tracing::warn!("command-line lookup task failed: {error}");
                    None
                }
                Err(_) => {
                    tracing::warn!("command-line lookup timed out");
                    None
                }
            };
        let lookup_ms = lookup_started
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        if lookup_ms > 50 {
            stats.cmdline_over_50ms.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut bins) = stats.cmdline_histogram.lock() {
            let bucket = if lookup_ms == 0 {
                0
            } else {
                (64 - lookup_ms.leading_zeros() as usize).min(63)
            };
            bins.0[bucket] = bins.0[bucket].saturating_add(1);
        }
        if looked_up_command_line.is_none() {
            stats.cmdline_unavailable.fetch_add(1, Ordering::Relaxed);
            tracing::debug!("process command line is unavailable");
        }
        if shutdown.load(Ordering::Acquire) {
            return;
        }

        let image_path: Vec<u16> = process_image.encode_utf16().collect();
        let parent_exe = parent_exe.map(|path| {
            normalize_device_path(&device_map, &last_device_map_refresh, &stats, &path)
        });
        let fields = ProcessStartFields {
            pid: captured.pid,
            parent_pid: captured.parent_pid,
            image_path: &image_path,
            parent_exe: parent_exe.as_deref(),
            command_line: looked_up_command_line.as_deref(),
            session_id: u64::from(captured.session_id),
            timestamp_ns: captured.timestamp_ns,
        };
        let handoff_time_ns = current_timestamp_ns();
        if event_sender
            .send(TimedEvent {
                event: normalize_process_start(&fields),
                timing: EventTiming {
                    event_time_ns: captured.timestamp_ns,
                    callback_time_ns: captured.callback_time_ns,
                    handoff_time_ns,
                },
            })
            .await
            .is_err()
            && errors.send(MonitorError::EventReceiverClosed).is_err()
        {
            tracing::warn!("ETW error receiver has been dropped");
        }
    });
}

fn process_stop_event(record: &EVENT_RECORD, state: &CallbackState) {
    let pid = match read_u32_property(record, "ProcessID") {
        Ok(pid) => pid,
        Err(error) => {
            report_callback_error(state, error.into_monitor_error("ProcessID"));
            return;
        }
    };
    let creation_time = match read_u64_property(record, "CreateTime") {
        Ok(creation_time) => creation_time,
        Err(error) => {
            report_callback_error(state, error.into_monitor_error("CreateTime"));
            return;
        }
    };
    let stop_timestamp_ns = filetime_to_unix_ns(record.EventHeader.TimeStamp);
    match state.scope.lock() {
        Ok(mut scope) => scope.process_stop(pid, creation_time, stop_timestamp_ns),
        Err(_) => report_callback_error(state, MonitorError::TrackingStateUnavailable),
    }
}

fn read_process_start(record: &EVENT_RECORD) -> Result<CapturedStart, MonitorError> {
    let pid = read_u32_property(record, "ProcessID")
        .map_err(|error| error.into_monitor_error("ProcessID"))?;
    let parent_pid = read_u32_property(record, "ParentProcessID")
        .map_err(|error| error.into_monitor_error("ParentProcessID"))?;
    let creation_time = read_u64_property(record, "CreateTime")
        .map_err(|error| error.into_monitor_error("CreateTime"))?;
    let session_id = read_u32_property(record, "SessionID")
        .map_err(|error| error.into_monitor_error("SessionID"))?;
    let image_path = read_utf16_property(record, "ImageName")
        .map_err(|error| error.into_monitor_error("ImageName"))?;

    Ok(CapturedStart {
        pid,
        parent_pid,
        image_path,
        session_id,
        timestamp_ns: filetime_to_unix_ns(record.EventHeader.TimeStamp),
        callback_time_ns: current_timestamp_ns(),
        creation_time,
    })
}

fn report_callback_error(state: &CallbackState, error: MonitorError) {
    if state.errors.send(error).is_err() {
        tracing::warn!("ETW error receiver has been dropped");
    }
}

#[derive(Debug)]
enum PropertyReadError {
    Tdh(u32),
    InvalidSize,
}

impl PropertyReadError {
    fn into_monitor_error(self, property: &'static str) -> MonitorError {
        match self {
            Self::Tdh(status) => MonitorError::EventPropertyUnavailable { property, status },
            Self::InvalidSize => MonitorError::EventPropertyMalformed { property },
        }
    }
}

fn read_u32_property(record: &EVENT_RECORD, name: &'static str) -> Result<u32, PropertyReadError> {
    let value = read_property(record, name)?;
    let bytes: [u8; 4] = value
        .get(..4)
        .ok_or(PropertyReadError::InvalidSize)?
        .try_into()
        .map_err(|_| PropertyReadError::InvalidSize)?;
    Ok(u32::from_ne_bytes(bytes))
}

fn read_u64_property(record: &EVENT_RECORD, name: &'static str) -> Result<u64, PropertyReadError> {
    let value = read_property(record, name)?;
    let bytes: [u8; 8] = value
        .get(..8)
        .ok_or(PropertyReadError::InvalidSize)?
        .try_into()
        .map_err(|_| PropertyReadError::InvalidSize)?;
    Ok(u64::from_ne_bytes(bytes))
}

fn read_utf16_property(
    record: &EVENT_RECORD,
    name: &'static str,
) -> Result<Vec<u16>, PropertyReadError> {
    let bytes = read_property(record, name)?;
    let mut chunks = bytes.chunks_exact(2);
    let mut value: Vec<u16> = chunks
        .by_ref()
        .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
        .collect();
    if !chunks.remainder().is_empty() {
        value.push(0xD800);
    }
    Ok(value)
}

fn read_property(record: &EVENT_RECORD, name: &'static str) -> Result<Vec<u8>, PropertyReadError> {
    let name_wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let descriptor = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name_wide.as_ptr() as usize as u64,
        ArrayIndex: 0,
        Reserved: 0,
    };
    let mut size = 0u32;
    let status = unsafe { TdhGetPropertySize(record, 0, null(), 1, &descriptor, &mut size) };
    if status != 0 {
        return Err(PropertyReadError::Tdh(status));
    }
    if size > PROPERTY_BUFFER_LIMIT {
        return Err(PropertyReadError::InvalidSize);
    }
    let mut value = vec![0u8; size as usize];
    if size == 0 {
        return Ok(value);
    }
    let status =
        unsafe { TdhGetProperty(record, 0, null(), 1, &descriptor, size, value.as_mut_ptr()) };
    if status != 0 {
        return Err(PropertyReadError::Tdh(status));
    }
    Ok(value)
}

fn filetime_to_unix_ns(timestamp: i64) -> u64 {
    u64::try_from(timestamp)
        .ok()
        .map(|ticks| {
            ticks
                .saturating_sub(FILETIME_UNIX_EPOCH)
                .saturating_mul(100)
        })
        .unwrap_or_else(current_timestamp_ns)
}

fn current_timestamp_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn lookup_process_identity(pid: u32) -> (Option<String>, Option<u64>) {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle == 0 {
        return (None, None);
    }
    let handle = OwnedProcess(handle);
    let creation_time = get_creation_time(handle.0);
    let mut buffer = vec![0u16; 32_768];
    let mut length = buffer.len() as u32;
    let success =
        unsafe { QueryFullProcessImageNameW(handle.0, 0, buffer.as_mut_ptr(), &mut length) };
    let image_path = (success != 0 && length <= buffer.len() as u32)
        .then(|| String::from_utf16_lossy(&buffer[..length as usize]));
    (image_path, creation_time)
}

fn snapshot_running_processes() -> Vec<SnapshotProcess> {
    let started = Instant::now();
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == -1isize as HANDLE {
        return Vec::new();
    }
    let snapshot_handle = OwnedProcess(snapshot);
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut result = Vec::new();
    let mut has_entry = unsafe { Process32FirstW(snapshot_handle.0, &mut entry) } != 0;
    while has_entry
        && result.len() < BUNDLE_SCAN_MAX_PROCESSES
        && started.elapsed() < BUNDLE_SCAN_MAX_TIME
    {
        let pid = entry.th32ProcessID;
        let (path, creation_time) = lookup_process_identity(pid);
        if let (Some(image_path), Some(creation_time)) = (path, creation_time) {
            result.push(SnapshotProcess {
                pid,
                parent_pid: entry.th32ParentProcessID,
                creation_time,
                image_path,
            });
        }
        has_entry = unsafe { Process32NextW(snapshot_handle.0, &mut entry) } != 0;
    }
    result
}

fn get_creation_time(process: HANDLE) -> Option<u64> {
    let mut creation_time: FILETIME = unsafe { zeroed() };
    let mut exit_time: FILETIME = unsafe { zeroed() };
    let mut kernel_time: FILETIME = unsafe { zeroed() };
    let mut user_time: FILETIME = unsafe { zeroed() };
    let success = unsafe {
        GetProcessTimes(
            process,
            &mut creation_time,
            &mut exit_time,
            &mut kernel_time,
            &mut user_time,
        )
    };
    if success == 0 {
        return None;
    }
    Some((u64::from(creation_time.dwHighDateTime) << 32) | u64::from(creation_time.dwLowDateTime))
}

fn lookup_command_line(pid: u32, expected_creation_time: u64) -> Option<Vec<u16>> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process == 0 {
        return None;
    }
    let process = OwnedProcess(process);
    if get_creation_time(process.0) != Some(expected_creation_time) {
        return None;
    }

    let word_count = COMMAND_LINE_QUERY_BUFFER_BYTES.div_ceil(size_of::<u64>());
    let mut buffer = vec![0u64; word_count];
    let buffer_size = u32::try_from(buffer.len().checked_mul(size_of::<u64>())?).ok()?;
    let mut returned_size = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            process.0,
            ProcessCommandLineInformation,
            buffer.as_mut_ptr().cast::<c_void>(),
            buffer_size,
            &mut returned_size,
        )
    };
    if status < 0 {
        return None;
    }

    let response: UnicodeString =
        unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast::<UnicodeString>()) };
    let length = usize::from(response.length);
    let maximum_length = usize::from(response.maximum_length);
    if length > maximum_length || length % size_of::<u16>() != 0 {
        return None;
    }
    if length == 0 {
        return Some(Vec::new());
    }

    let start = buffer.as_ptr() as usize;
    let end = start.checked_add(buffer.len().checked_mul(size_of::<u64>())?)?;
    let text_start = response.buffer as usize;
    let text_end = text_start.checked_add(length)?;
    if text_start < start || text_end > end || text_start & (std::mem::align_of::<u16>() - 1) != 0 {
        return None;
    }
    let command_line =
        unsafe { std::slice::from_raw_parts(response.buffer, length / size_of::<u16>()) };
    Some(command_line.to_vec())
}

unsafe extern "system" fn console_ctrl_handler(_control_type: u32) -> i32 {
    CTRL_STOP_REQUESTED.store(true, Ordering::Release);
    let handle = ACTIVE_SESSION_HANDLE.load(Ordering::Acquire);
    if handle != 0 {
        let _ = stop_session(
            windows_sys::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE { Value: handle },
        );
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    #[ignore = "spawns a real Windows ping process"]
    fn can_resolve_and_add_a_running_ping_process_as_a_root() {
        use std::process::{Command, Stdio};
        let mut child = Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("ping should start");
        let pid = child.id();
        let mut scope = ProcessScope::new(false);
        let (resolved, registered) =
            add_root_from_source(&mut scope, pid, None, lookup_process_identity);
        assert!(resolved && registered);
        let (accepted, image, _) =
            scope.process_start(pid + 1, pid, u64::MAX, u64::MAX, "child.exe");
        assert!(accepted);
        let image = image.expect("ping parent image should be available");
        assert!(
            image.to_ascii_lowercase().ends_with(r"\ping.exe"),
            "unexpected image path: {image}"
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn provider_enable_config_is_process_only_at_informational_level() {
        let config = provider_enable_config();
        // Verified against `logman query providers "Microsoft-Windows-Kernel-Process"`.
        assert_eq!(config.match_any_keyword, 0x10);
        assert_eq!(config.match_all_keyword, 0);
        assert_eq!(config.level, 4);
    }

    #[test]
    fn event_counter_tracks_ids_and_ignored_events_from_a_fake_stream() {
        let stats = MonitorStatsCounters::default();
        for event_id in [1, 2, 9, 9, 9, 7, 7, 8, 10] {
            stats.record_event_id(event_id);
        }
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.events_seen, 9);
        assert_eq!(snapshot.process_start_events, 1);
        assert_eq!(snapshot.events_ignored, 7);
        assert_eq!(
            snapshot.event_ids,
            vec![(9, 3), (7, 2), (1, 1), (2, 1), (8, 1)]
        );
    }

    #[test]
    fn session_buffer_settings_scale_with_cpu_count_and_stay_bounded() {
        let properties = PropertiesBuffer::for_start().properties;
        let cpus = std::thread::available_parallelism().map_or(1, |count| count.get()) as u32;
        assert_eq!(properties.BufferSize, SESSION_BUFFER_SIZE_KB);
        assert_eq!(
            properties.MinimumBuffers,
            (cpus * SESSION_MIN_BUFFERS_PER_CPU).max(2)
        );
        assert_eq!(
            properties.MaximumBuffers,
            (cpus * SESSION_MAX_BUFFERS_PER_CPU)
                .max(properties.MinimumBuffers)
                .min(SESSION_MAX_BUFFERS)
        );
        assert_eq!(properties.FlushTimer, SESSION_FLUSH_TIMER_SECONDS);
    }

    #[test]
    fn device_paths_map_by_boundary_and_case() {
        let map = HashMap::from([
            (r"\Device\HarddiskVolume3".to_owned(), "C:".to_owned()),
            (r"\Device\HarddiskVolume30".to_owned(), "D:".to_owned()),
        ]);
        assert_eq!(
            map_device_path(r"\Device\HarddiskVolume3\x.exe", &map).as_deref(),
            Some(r"C:\x.exe")
        );
        assert_eq!(
            map_device_path(r"\device\harddiskvolume3\x.exe", &map).as_deref(),
            Some(r"C:\x.exe")
        );
        assert_eq!(
            map_device_path(r"\Device\HarddiskVolume30\x.exe", &map).as_deref(),
            Some(r"D:\x.exe")
        );
        assert_eq!(
            map_device_path(r"\Device\HarddiskVolume300\x.exe", &map),
            None
        );
        assert_eq!(map_device_path(r"\Device\Mup\host\x.exe", &map), None);
        assert_eq!(map_device_path("", &map), None);
    }

    #[test]
    fn unmapped_and_long_paths_are_preserved_before_raw_event_truncation() {
        let map = Mutex::new(HashMap::from([(
            r"\Device\HarddiskVolume3".to_owned(),
            "C:".to_owned(),
        )]));
        let refresh = Mutex::new(Instant::now());
        let stats = MonitorStatsCounters::default();
        let unmapped = r"\Device\Mup\host\long.exe";
        assert_eq!(
            normalize_device_path(&map, &refresh, &stats, unmapped),
            unmapped
        );
        let long = format!(r"\Device\HarddiskVolume3\{}", "x".repeat(500));
        assert_eq!(
            normalize_device_path(&map, &refresh, &stats, &long).len(),
            503
        );
        assert_eq!(stats.snapshot().path_unmapped, 1);
    }

    #[test]
    fn filetime_conversion_maps_unix_epoch() {
        assert_eq!(filetime_to_unix_ns(FILETIME_UNIX_EPOCH as i64), 0);
    }
}
