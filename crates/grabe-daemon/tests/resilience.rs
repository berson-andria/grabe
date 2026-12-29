use grabe_daemon::{
    DaemonAlert, EventSource, LogSink, RunOptions, init, run_loop, run_loop_with_sink, start,
};
use grabe_events::{AlertLevel, EventKind, RawEvent};
use grabe_logger::{Key, LogError, LogRecord, Logger, LoggerOptions, verify_dir};
use std::{
    collections::VecDeque,
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

static RESILIENCE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Clone)]
struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
    type Writer = CaptureWriterGuard;
    fn make_writer(&'a self) -> Self::Writer {
        CaptureWriterGuard(Arc::clone(&self.0))
    }
}

struct CaptureWriterGuard(Arc<Mutex<Vec<u8>>>);

impl io::Write for CaptureWriterGuard {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Fixture {
    _root: tempfile::TempDir,
    data: PathBuf,
    config: PathBuf,
    threats: PathBuf,
}

impl Fixture {
    fn new(config_body: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        init(&data).unwrap();
        let config = root.path().join("config.toml");
        fs::write(&config, config_body).unwrap();
        let threats = root.path().join("threats");
        fs::create_dir(&threats).unwrap();
        fs::write(threats.join("hashes.toml"), "").unwrap();
        fs::write(threats.join("structural.toml"), "").unwrap();
        Self {
            _root: root,
            data,
            config,
            threats,
        }
    }

    fn start(&self) -> grabe_daemon::Daemon {
        start(&RunOptions {
            config: self.config.clone(),
            threats: self.threats.clone(),
            data_dir: self.data.clone(),
            debug_all: false,
            bundle_dir: None,
            record_events: None,
            contain_mode: None,
        })
        .unwrap()
    }
}

fn event(id: u64) -> RawEvent {
    RawEvent::new(10 + id as u32, 1, 1000, id, EventKind::FileWrite)
}

#[derive(Default)]
struct SinkState {
    fail_appends: usize,
    fail_reopens: bool,
    append_attempts: usize,
    reopen_attempts: usize,
    records: Vec<LogRecord>,
}

#[derive(Clone)]
struct FailingSink(Arc<Mutex<SinkState>>);

impl LogSink for FailingSink {
    fn append(&mut self, record: LogRecord) -> Result<u64, LogError> {
        let mut state = self.0.lock().unwrap();
        state.append_attempts += 1;
        if state.fail_appends > 0 {
            state.fail_appends -= 1;
            return Err(io::Error::other("injected append failure").into());
        }
        state.records.push(record);
        Ok(state.records.len() as u64)
    }

    fn reopen(&mut self) -> Result<(), LogError> {
        let mut state = self.0.lock().unwrap();
        state.reopen_attempts += 1;
        if state.fail_reopens {
            Err(io::Error::other("injected reopen failure").into())
        } else {
            Ok(())
        }
    }
}

struct RealLoggerSink {
    logger: Logger,
    dir: PathBuf,
}

impl LogSink for RealLoggerSink {
    fn append(&mut self, record: LogRecord) -> Result<u64, LogError> {
        self.logger.append(record)
    }
    fn reopen(&mut self) -> Result<(), LogError> {
        // These injected failures do not corrupt Logger's open file handle.
        Ok(())
    }
}

struct DelayedEvents(VecDeque<RawEvent>);

impl EventSource for DelayedEvents {
    async fn next(&mut self) -> Option<grabe_daemon::SourcedEvent> {
        tokio::time::sleep(Duration::from_millis(10)).await;
        self.0.pop_front().map(Into::into)
    }
}

struct CountingDelayedEvents {
    events: VecDeque<RawEvent>,
    delivered: Arc<AtomicUsize>,
}

impl EventSource for CountingDelayedEvents {
    async fn next(&mut self) -> Option<grabe_daemon::SourcedEvent> {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let event = self.events.pop_front()?;
        self.delivered.fetch_add(1, Ordering::SeqCst);
        Some(event.into())
    }
}

struct HeartbeatSource {
    plan: VecDeque<(tokio::time::Instant, Option<RawEvent>)>,
    expects: bool,
}

impl EventSource for HeartbeatSource {
    async fn next(&mut self) -> Option<grabe_daemon::SourcedEvent> {
        let (deadline, event) = self.plan.front()?.clone();
        tokio::time::sleep_until(deadline).await;
        self.plan.pop_front();
        event.map(Into::into)
    }
    fn expects_heartbeat(&self) -> bool {
        self.expects
    }
}

fn closed_watcher() -> tokio::sync::mpsc::Receiver<grabe_watcher::WatcherEvent> {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    drop(tx);
    rx
}

fn logger_for(data: &Path) -> (RealLoggerSink, Key) {
    let key = grabe_logger::load_key(&data.join("audit.key")).unwrap();
    let dir = data.join("recovery-logs");
    let (logger, _) = Logger::open_dir(&dir, key.clone(), LoggerOptions::default()).unwrap();
    (RealLoggerSink { logger, dir }, key)
}

#[tokio::test]
async fn append_outage_buffers_bounded_ring_then_flushes_and_continues() {
    let _test_lock = RESILIENCE_TEST_LOCK.lock().await;
    let fixture = Fixture::new("[daemon]\nmemory_ring_events = 2\n");
    let daemon = fixture.start();
    let mut alerts = daemon.subscribe_alerts();
    let state = Arc::new(Mutex::new(SinkState {
        fail_appends: 5,
        ..Default::default()
    }));
    let events = (1..=5).map(event).collect();
    run_loop_with_sink(
        daemon,
        DelayedEvents(events),
        closed_watcher(),
        FailingSink(state.clone()),
    )
    .await
    .unwrap();
    let state = state.lock().unwrap();
    let kept: Vec<_> = state
        .records
        .iter()
        .filter_map(|r| match r {
            LogRecord::Event(b) => Some(b.event.event.timestamp_ns),
            _ => None,
        })
        .collect();
    assert_eq!(
        kept,
        vec![4, 5],
        "only the newest two events survive the bounded ring"
    );
    assert!(matches!(
        state.records.last(),
        Some(LogRecord::EventLoss { count: 3, .. })
    ));
    drop(state);
    let mut failures = 0;
    while let Ok(alert) = alerts.try_recv() {
        failures += usize::from(matches!(alert, DaemonAlert::LoggerFailure { .. }));
    }
    assert_eq!(failures, 1);
}

#[tokio::test]
async fn reopen_failure_keeps_monitoring_and_alerts_once_for_the_outage() {
    let _test_lock = RESILIENCE_TEST_LOCK.lock().await;
    let fixture = Fixture::new("");
    let daemon = fixture.start();
    let mut alerts = daemon.subscribe_alerts();
    let state = Arc::new(Mutex::new(SinkState {
        fail_appends: 1,
        fail_reopens: true,
        ..Default::default()
    }));
    let delivered = Arc::new(AtomicUsize::new(0));
    run_loop_with_sink(
        daemon,
        CountingDelayedEvents {
            events: (1..=4).map(event).collect(),
            delivered: delivered.clone(),
        },
        closed_watcher(),
        FailingSink(state.clone()),
    )
    .await
    .unwrap();
    let state = state.lock().unwrap();
    assert!(state.records.is_empty());
    assert_eq!(
        delivered.load(Ordering::SeqCst),
        4,
        "monitoring consumed every event"
    );
    assert_eq!(
        state.append_attempts, 1,
        "writes stay buffered while reopen fails"
    );
    assert!(
        state.reopen_attempts > 1,
        "the loop kept trying to reopen the sink"
    );
    drop(state);
    let mut failures = 0;
    while let Ok(alert) = alerts.try_recv() {
        failures += usize::from(matches!(alert, DaemonAlert::LoggerFailure { .. }));
    }
    assert_eq!(failures, 1, "one logger alert for the continuous outage");
}

#[test]
fn mock_event_loss_is_broadcast_and_logged_as_a_one_line_warn() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _test_lock = runtime.block_on(RESILIENCE_TEST_LOCK.lock());
    let fixture = Fixture::new("");
    let daemon = fixture.start();
    let mut alerts = daemon.subscribe_alerts();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(CaptureWriter(Arc::clone(&captured)))
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        runtime.block_on(async {
            run_loop_with_sink(
                daemon,
                grabe_daemon::MockSource::from_events(vec![RawEvent::new(
                    0,
                    0,
                    0,
                    1,
                    EventKind::EventLoss { count: 1 },
                )]),
                closed_watcher(),
                FailingSink(Arc::new(Mutex::new(SinkState::default()))),
            )
            .await
            .unwrap();
        });
    });
    assert!(matches!(
        alerts.try_recv(),
        Ok(DaemonAlert::EventLoss { count: 1 })
    ));
    let output = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
    assert!(output.contains("WARN"), "captured output: {output:?}");
    assert!(output.contains("ETW reported 1 lost events"));
    assert_eq!(output.lines().count(), 1);
    assert!(!output.contains("command"));
}

#[tokio::test]
async fn recovery_uses_real_logger_flushes_ring_in_order_and_verifies() {
    let _test_lock = RESILIENCE_TEST_LOCK.lock().await;
    let fixture = Fixture::new("");
    let daemon = fixture.start();
    let (real_sink, key) = logger_for(&fixture.data);
    let dir = real_sink.dir.clone();
    let state = Arc::new(Mutex::new(2usize));
    struct DelayedReal {
        logger: Option<RealLoggerSink>,
        failures: Arc<Mutex<usize>>,
    }
    impl LogSink for DelayedReal {
        fn append(&mut self, record: LogRecord) -> Result<u64, LogError> {
            let mut n = self.failures.lock().unwrap();
            if *n > 0 {
                *n -= 1;
                Err(io::Error::other("temporary outage").into())
            } else {
                self.logger.as_mut().unwrap().append(record)
            }
        }
        fn reopen(&mut self) -> Result<(), LogError> {
            self.logger.as_mut().unwrap().reopen()
        }
    }
    let mut alerts = daemon.subscribe_alerts();
    let delayed = DelayedReal {
        logger: Some(real_sink),
        failures: state.clone(),
    };
    run_loop_with_sink(
        daemon,
        DelayedEvents((1..=3).map(event).collect()),
        closed_watcher(),
        delayed,
    )
    .await
    .unwrap();
    let report = verify_dir(&dir, &key).unwrap();
    assert!(report.ok, "{report:?}");
    let lines = fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .find(|e| e.path().extension().is_some_and(|x| x == "jsonl"))
        .map(|e| fs::read_to_string(e.path()).unwrap())
        .unwrap();
    let records: Vec<grabe_logger::LogLine> = lines
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let ids: Vec<u32> = records
        .iter()
        .filter_map(|line| match &line.record {
            LogRecord::Event(body) => Some(body.event.event.pid),
            _ => None,
        })
        .collect();
    assert_eq!(
        ids,
        vec![11, 12, 13],
        "buffered records were flushed in source order"
    );
    assert!(matches!(
        alerts.try_recv(),
        Ok(DaemonAlert::LoggerFailure { .. })
    ));
}

#[tokio::test(start_paused = true)]
async fn heartbeat_monitor_alerts_for_missing_and_stopped_heartbeats_once_and_rearms() {
    let _test_lock = RESILIENCE_TEST_LOCK.lock().await;
    let fixture = Fixture::new("[daemon]\nheartbeat_timeout_secs = 1\n");
    let daemon = fixture.start();
    let mut alerts = daemon.subscribe_alerts();
    let now = tokio::time::Instant::now();
    let source = HeartbeatSource {
        expects: true,
        plan: VecDeque::from([
            (
                now + Duration::from_millis(1500),
                Some(RawEvent::new(0, 0, 0, 1, EventKind::HookHeartbeat)),
            ),
            (now + Duration::from_millis(3150), None),
        ]),
    };
    run_loop(daemon, source, closed_watcher()).await.unwrap();
    assert!(matches!(
        alerts.try_recv(),
        Ok(DaemonAlert::HeartbeatLost {
            level: AlertLevel::High
        })
    ));
    assert!(matches!(
        alerts.try_recv(),
        Ok(DaemonAlert::HeartbeatLost {
            level: AlertLevel::High
        })
    ));
    let mut heartbeat_alerts = 0;
    while let Ok(alert) = alerts.try_recv() {
        heartbeat_alerts += usize::from(matches!(alert, DaemonAlert::HeartbeatLost { .. }));
    }
    assert_eq!(
        heartbeat_alerts, 0,
        "no duplicate alerts within either outage"
    );
}

#[tokio::test(start_paused = true)]
async fn heartbeat_timeout_starts_before_first_heartbeat_but_not_for_unmonitored_sources() {
    let _test_lock = RESILIENCE_TEST_LOCK.lock().await;
    let fixture = Fixture::new("[daemon]\nheartbeat_timeout_secs = 1\n");
    let daemon = fixture.start();
    let mut alerts = daemon.subscribe_alerts();
    let now = tokio::time::Instant::now();
    let source = HeartbeatSource {
        expects: true,
        plan: VecDeque::from([(now + Duration::from_millis(1650), None)]),
    };
    run_loop(daemon, source, closed_watcher()).await.unwrap();
    assert!(matches!(
        alerts.try_recv(),
        Ok(DaemonAlert::HeartbeatLost { .. })
    ));

    let fixture = Fixture::new("[daemon]\nheartbeat_timeout_secs = 1\n");
    let daemon = fixture.start();
    let mut alerts = daemon.subscribe_alerts();
    let now = tokio::time::Instant::now();
    let source = HeartbeatSource {
        expects: false,
        plan: VecDeque::from([(now + Duration::from_millis(1500), None)]),
    };
    run_loop(daemon, source, closed_watcher()).await.unwrap();
    let heartbeat_alerts = alerts
        .try_recv()
        .ok()
        .filter(|alert| matches!(alert, DaemonAlert::HeartbeatLost { .. }))
        .is_some();
    assert!(
        !heartbeat_alerts,
        "unmonitored sources must not alert for heartbeats"
    );
}
