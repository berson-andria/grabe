use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub(crate) const BUNDLE_SCAN_MAX_PROCESSES: usize = 4096;
pub(crate) const BUNDLE_SCAN_MAX_TIME: Duration = Duration::from_millis(250);

#[derive(Clone, Debug)]
pub(crate) struct SnapshotProcess {
    pub(crate) pid: u32,
    pub(crate) parent_pid: u32,
    pub(crate) creation_time: u64,
    pub(crate) image_path: String,
}

pub(crate) const TOMBSTONE_RETENTION: Duration = Duration::from_secs(10);
pub(crate) const TOMBSTONE_CAP: usize = 1024;

#[derive(Default)]
pub(crate) struct ProcessScope {
    tracked: HashMap<(u32, u64), TrackedProcess>,
    tombstones: VecDeque<Tombstone>,
    debug_all: bool,
    bundle_dirs: Vec<String>,
}

struct TrackedProcess {
    image_path: String,
    start_timestamp_ns: u64,
}

struct Tombstone {
    pid: u32,
    creation_time: u64,
    image_path: String,
    start_timestamp_ns: u64,
    stop_timestamp_ns: u64,
    retained_at: Instant,
}

impl ProcessScope {
    pub(crate) fn new(debug_all: bool) -> Self {
        Self {
            tracked: HashMap::new(),
            tombstones: VecDeque::new(),
            debug_all,
            bundle_dirs: Vec::new(),
        }
    }

    pub(crate) fn add_root(&mut self, pid: u32, creation_time: u64, image_path: &str) {
        self.tracked.insert(
            (pid, creation_time),
            TrackedProcess {
                image_path: normalize_path(image_path).unwrap_or_default(),
                start_timestamp_ns: creation_timestamp_ns(creation_time),
            },
        );
    }

    pub(crate) fn add_bundle_dir(&mut self, path: &str) {
        if let Some(normalized) = normalize_path(path)
            && !self.bundle_dirs.iter().any(|dir| dir == &normalized)
            && self.bundle_dirs.len() < 4
        {
            self.bundle_dirs.push(normalized);
        }
    }

    pub(crate) fn seed_bundle_processes(
        &mut self,
        bundle_dir: &str,
        processes: impl IntoIterator<Item = SnapshotProcess>,
        max_processes: usize,
        max_time: Duration,
    ) -> usize {
        let Some(bundle_dir) = normalize_path(bundle_dir) else {
            return 0;
        };
        let started = Instant::now();
        let mut snapshot = HashMap::new();
        for process in processes.into_iter().take(max_processes) {
            if started.elapsed() >= max_time {
                break;
            }
            snapshot.insert(process.pid, process);
        }
        let roots = snapshot
            .values()
            .filter(|process| {
                normalize_path(&process.image_path)
                    .is_some_and(|image| path_is_within(&image, &bundle_dir))
            })
            .map(|process| process.pid)
            .collect::<std::collections::HashSet<_>>();
        let eligible = snapshot
            .values()
            .filter(|process| {
                roots.contains(&process.pid) || snapshot_descends_from(process, &snapshot, &roots)
            })
            .cloned()
            .collect::<Vec<_>>();
        let count = eligible.len();
        for process in eligible {
            self.add_root(process.pid, process.creation_time, &process.image_path);
        }
        count
    }

    pub(crate) fn process_start(
        &mut self,
        pid: u32,
        parent_pid: u32,
        creation_time: u64,
        timestamp_ns: u64,
        image_path: &str,
    ) -> (bool, Option<String>, bool) {
        self.process_start_at(
            pid,
            parent_pid,
            creation_time,
            timestamp_ns,
            image_path,
            Instant::now(),
        )
    }

    fn process_start_at(
        &mut self,
        pid: u32,
        parent_pid: u32,
        creation_time: u64,
        timestamp_ns: u64,
        image_path: &str,
        now: Instant,
    ) -> (bool, Option<String>, bool) {
        self.prune_tombstones(now);
        let parent = self
            .tracked
            .iter()
            .filter(|((tracked_pid, parent_start), process)| {
                *tracked_pid == parent_pid
                    && *parent_start < creation_time
                    && process.start_timestamp_ns < timestamp_ns
            })
            .max_by_key(|((_, parent_start), _)| *parent_start)
            .map(|(_, parent)| parent.image_path.clone());
        let tombstone_parent = if parent.is_none() {
            self.tombstones
                .iter()
                .filter(|t| {
                    t.pid == parent_pid
                        && t.creation_time < creation_time
                        && t.start_timestamp_ns < timestamp_ns
                        && timestamp_ns <= t.stop_timestamp_ns
                })
                .max_by_key(|t| t.creation_time)
                .map(|t| t.image_path.clone())
        } else {
            None
        };
        let via_tombstone = tombstone_parent.is_some();
        let parent = parent.or(tombstone_parent);
        let has_tracked_parent = parent.is_some();
        let parent_exe = parent.filter(|path| !path.is_empty());
        self.tracked
            .retain(|(tracked_pid, _), _| *tracked_pid != pid);
        let auto_root = self
            .bundle_dirs
            .iter()
            .any(|dir| normalize_path(image_path).is_some_and(|image| path_is_within(&image, dir)));
        let in_scope = self.debug_all || has_tracked_parent || auto_root;
        if in_scope {
            self.tracked.insert(
                (pid, creation_time),
                TrackedProcess {
                    image_path: image_path.to_owned(),
                    start_timestamp_ns: timestamp_ns,
                },
            );
        }
        (in_scope, parent_exe, in_scope && via_tombstone)
    }

    fn prune_tombstones(&mut self, now: Instant) {
        self.tombstones
            .retain(|t| now.saturating_duration_since(t.retained_at) <= TOMBSTONE_RETENTION);
        while self.tombstones.len() > TOMBSTONE_CAP {
            self.tombstones.pop_front();
        }
    }

    pub(crate) fn process_stop(&mut self, pid: u32, creation_time: u64, stop_timestamp_ns: u64) {
        self.process_stop_at(pid, creation_time, stop_timestamp_ns, Instant::now());
    }

    fn process_stop_at(
        &mut self,
        pid: u32,
        creation_time: u64,
        stop_timestamp_ns: u64,
        now: Instant,
    ) {
        if let Some(process) = self.tracked.remove(&(pid, creation_time)) {
            self.tombstones.push_back(Tombstone {
                pid,
                creation_time,
                image_path: process.image_path,
                start_timestamp_ns: process.start_timestamp_ns,
                stop_timestamp_ns,
                retained_at: now,
            });
            self.prune_tombstones(now);
        }
    }
}

pub(crate) fn add_roots(
    scope: &mut ProcessScope,
    pids: impl IntoIterator<Item = u32>,
    mut identity: impl FnMut(u32) -> (Option<String>, Option<u64>),
) -> (u64, u64) {
    let mut skipped = 0u64;
    let mut unresolved = 0u64;
    for pid in pids {
        let (resolved, registered) = add_root_from_source(scope, pid, None, &mut identity);
        if !resolved {
            unresolved = unresolved.saturating_add(1);
        }
        if !registered {
            skipped = skipped.saturating_add(1);
            tracing::warn!(pid, "skipping unavailable monitor root");
        }
    }
    (skipped, unresolved)
}

pub(crate) fn add_root_from_source(
    scope: &mut ProcessScope,
    pid: u32,
    hint: Option<&str>,
    mut lookup: impl FnMut(u32) -> (Option<String>, Option<u64>),
) -> (bool, bool) {
    let (path, creation_time) = lookup(pid);
    let Some(creation_time) = creation_time else {
        return (false, false);
    };
    let resolved = path.is_some();
    let path = path.as_deref().or(hint).unwrap_or_default();
    scope.add_root(pid, creation_time, path);
    (resolved, true)
}

fn normalize_path(path: &str) -> Option<String> {
    let path = path
        .strip_prefix(r"\\?\")
        .unwrap_or(path)
        .replace('/', r"\");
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
    (!parts.is_empty()).then(|| parts.join("\\"))
}

fn path_is_within(image: &str, dir: &str) -> bool {
    image == dir
        || image
            .strip_prefix(dir)
            .is_some_and(|suffix| suffix.starts_with('\\'))
}

fn snapshot_descends_from(
    process: &SnapshotProcess,
    snapshot: &HashMap<u32, SnapshotProcess>,
    roots: &std::collections::HashSet<u32>,
) -> bool {
    let mut child = process;
    let mut visited = std::collections::HashSet::new();
    for _ in 0..snapshot.len() {
        if !visited.insert(child.pid) {
            return false;
        }
        let Some(parent) = snapshot.get(&child.parent_pid) else {
            return false;
        };
        if parent.creation_time >= child.creation_time {
            return false;
        }
        if roots.contains(&parent.pid) {
            return true;
        }
        child = parent;
    }
    false
}

fn creation_timestamp_ns(creation_time: u64) -> u64 {
    const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
    if creation_time >= FILETIME_UNIX_EPOCH {
        creation_time
            .saturating_sub(FILETIME_UNIX_EPOCH)
            .saturating_mul(100)
    } else {
        creation_time
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_descendants_and_keeps_existing_orphans_after_parent_exit() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100, "");

        assert!(scope.process_start(11, 10, 110, 110, "parent.exe").0);
        assert!(scope.process_start(12, 11, 120, 120, "child.exe").0);
        scope.process_stop(10, 100, 115);
        assert!(scope.process_start(13, 12, 130, 130, "grandchild.exe").0);
        assert!(!scope.process_start(14, 10, 140, 140, "late-child.exe").0);
    }

    #[test]
    fn stopped_pid_reuser_and_its_child_are_not_tracked() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100, "");
        assert!(scope.process_start(11, 10, 110, 110, "old.exe").0);
        scope.process_stop(11, 110, 150);
        assert!(!scope.process_start(11, 99, 210, 210, "reused.exe").0);
        assert!(
            !scope
                .process_start(12, 11, 220, 220, "unrelated-child.exe")
                .0
        );
    }

    #[test]
    fn parent_must_have_started_before_the_child() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 200, "");
        assert!(
            !scope
                .process_start(11, 10, 150, 150, "out-of-order-child.exe")
                .0
        );
    }

    #[test]
    fn out_of_order_stop_then_earlier_child_start_uses_event_timestamps() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100, "");
        assert!(scope.process_start(11, 10, 110, 110, "parent.exe").0);
        scope.process_stop(11, 110, 130);
        let (accepted, _, via_tombstone) = scope.process_start(12, 11, 120, 120, "child.exe");
        assert!(accepted);
        assert!(via_tombstone);
    }

    #[test]
    fn child_timestamp_after_parent_stop_is_rejected() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100, "");
        assert!(scope.process_start(11, 10, 110, 110, "parent.exe").0);
        scope.process_stop(11, 110, 120);
        assert!(!scope.process_start(12, 11, 130, 130, "late.exe").0);
    }

    #[test]
    fn tombstone_expires_and_pid_reuse_is_unrelated() {
        let mut scope = ProcessScope::new(false);
        let start = Instant::now();
        scope.add_root(10, 100, "");
        assert!(scope.process_start(11, 10, 110, 110, "old.exe").0);
        scope.process_stop_at(11, 110, 130, start);
        let (accepted, _, via) = scope.process_start_at(
            12,
            11,
            120,
            120,
            "child.exe",
            start + TOMBSTONE_RETENTION + Duration::from_millis(1),
        );
        assert!(!accepted);
        assert!(!via);
        assert!(
            !scope
                .process_start_at(
                    11,
                    99,
                    210,
                    210,
                    "reused.exe",
                    start + TOMBSTONE_RETENTION + Duration::from_millis(1)
                )
                .0
        );
        assert!(
            !scope
                .process_start_at(
                    12,
                    11,
                    220,
                    220,
                    "reused-unrelated-child.exe",
                    start + TOMBSTONE_RETENTION + Duration::from_millis(1)
                )
                .0
        );
    }

    #[test]
    fn tombstone_count_is_capped() {
        let mut scope = ProcessScope::new(false);
        for index in 1..=(TOMBSTONE_CAP as u32 + 1) {
            scope.add_root(index, u64::from(index) * 10, "");
            assert!(
                scope
                    .process_start(
                        index + 10_000,
                        index,
                        u64::from(index) * 10 + 1,
                        u64::from(index) * 10 + 1,
                        "p.exe"
                    )
                    .0
            );
            scope.process_stop(
                index + 10_000,
                u64::from(index) * 10 + 1,
                u64::from(index) * 10 + 5,
            );
        }
        assert_eq!(scope.tombstones.len(), TOMBSTONE_CAP);
        assert!(
            !scope
                .process_start(
                    TOMBSTONE_CAP as u32 + 20_001,
                    10_001,
                    200_020,
                    200_020,
                    "evicted-child.exe"
                )
                .0
        );
    }

    #[test]
    fn reused_pid_from_an_untracked_parent_leaves_the_tree() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100, "");
        assert!(scope.process_start(11, 10, 110, 110, "child.exe").0);
        scope.process_stop(11, 110, 150);

        assert!(!scope.process_start(11, 99, 210, 210, "reused.exe").0);
        assert!(!scope.process_start(12, 11, 220, 220, "orphan.exe").0);
    }

    #[test]
    fn debug_all_tracks_every_process_start() {
        let mut scope = ProcessScope::new(true);
        assert!(scope.process_start(22, 21, 220, 220, "child.exe").0);
    }

    #[test]
    fn parent_image_is_returned_only_for_a_tracked_parent() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100, "");
        assert!(scope.process_start(11, 10, 110, 110, r"C:\parent.exe").0);

        assert_eq!(
            scope
                .process_start(12, 11, 120, 120, "child.exe")
                .1
                .as_deref(),
            Some(r"C:\parent.exe")
        );
        assert_eq!(scope.process_start(13, 99, 130, 130, "orphan.exe").1, None);
    }

    #[test]
    fn child_keeps_parent_image_snapshot_after_parent_exit() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100, "");
        assert!(scope.process_start(11, 10, 110, 110, "parent.exe").0);

        let (in_scope, parent_exe, _) = scope.process_start(12, 11, 120, 120, "child.exe");
        scope.process_stop(11, 110, 130);

        assert!(in_scope);
        assert_eq!(parent_exe.as_deref(), Some("parent.exe"));
    }

    #[test]
    fn root_image_is_unknown_until_observed_as_a_process_start() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100, "");

        assert_eq!(scope.process_start(11, 10, 110, 110, "child.exe").1, None);
    }

    #[test]
    fn bundle_roots_are_component_aware_case_insensitive_and_lexical() {
        let mut scope = ProcessScope::new(false);
        scope.add_bundle_dir(r"\\?\C:\Tor Browser\.");
        assert!(
            scope
                .process_start(10, 1, 100, 100, r"c:\tor browser\firefox.exe")
                .0
        );
        scope.process_stop(10, 100, 105);
        assert!(
            scope
                .process_start(11, 10, 110, 110, r"c:\tor browser\child.exe")
                .0
        );
        assert!(
            !scope
                .process_start(11, 1, 110, 110, r"C:\Tor Browser2\x.exe")
                .0
        );
        assert!(
            scope
                .process_start(14, 1, 140, 140, r"C:\..\Tor Browser\normalized.exe")
                .0
        );
        assert!(
            !scope
                .process_start(12, 1, 120, 120, r"C:\Other\..\Tor Browser2\x.exe")
                .0
        );
    }

    #[test]
    fn unavailable_roots_are_skipped_and_zero_roots_is_valid() {
        let mut scope = ProcessScope::new(false);
        let (skipped, unresolved) = add_roots(&mut scope, [999], |_| (None, None));
        assert_eq!(skipped, 1);
        assert_eq!(unresolved, 1);
        assert!(!scope.process_start(1, 999, 10, 10, "outside.exe").0);

        let mut empty_scope = ProcessScope::new(false);
        assert_eq!(add_roots(&mut empty_scope, [], |_| (None, None)), (0, 0));
        assert!(!empty_scope.process_start(2, 1, 20, 20, "outside.exe").0);
        assert!(
            ProcessScope::new(true)
                .process_start(2, 1, 20, 20, "anything.exe")
                .0
        );
    }

    #[test]
    fn root_lookup_stores_normalized_image_and_uses_hint_only_on_failure() {
        let mut scope = ProcessScope::new(false);
        let (resolved, registered) =
            add_root_from_source(&mut scope, 20, Some(r"C:\hint\ProcessAttached.exe"), |_| {
                (
                    Some(r"\\?\C:\Tor Browser\Browser\firefox.exe".to_owned()),
                    Some(100),
                )
            });
        assert!(resolved && registered);
        let (accepted, parent_exe, _) = scope.process_start(21, 20, 110, 110, "child.exe");
        assert!(accepted);
        assert_eq!(
            parent_exe.as_deref(),
            Some(r"c:\tor browser\browser\firefox.exe")
        );

        let (resolved, registered) = add_root_from_source(
            &mut scope,
            30,
            Some(r"C:\Tor Browser\ProcessAttached.exe"),
            |_| (None, Some(200)),
        );
        assert!(!resolved && registered);
        let (accepted, parent_exe, _) = scope.process_start(31, 30, 210, 210, "child.exe");
        assert!(accepted);
        assert_eq!(
            parent_exe.as_deref(),
            Some(r"c:\tor browser\processattached.exe")
        );
    }

    #[test]
    fn bundle_scan_seeds_matching_roots_and_running_descendants() {
        let mut scope = ProcessScope::new(false);
        let seeded = scope.seed_bundle_processes(
            r"C:\Tor Browser",
            [
                SnapshotProcess {
                    pid: 10,
                    parent_pid: 1,
                    creation_time: 100,
                    image_path: r"C:\Tor Browser\firefox.exe".into(),
                },
                SnapshotProcess {
                    pid: 11,
                    parent_pid: 10,
                    creation_time: 110,
                    image_path: r"C:\Windows\helper.exe".into(),
                },
                SnapshotProcess {
                    pid: 12,
                    parent_pid: 11,
                    creation_time: 120,
                    image_path: r"C:\Windows\grandchild.exe".into(),
                },
                SnapshotProcess {
                    pid: 13,
                    parent_pid: 1,
                    creation_time: 130,
                    image_path: r"C:\Windows\outside.exe".into(),
                },
            ],
            20,
            Duration::from_secs(1),
        );
        assert_eq!(seeded, 3);
        let (accepted, parent_exe, _) = scope.process_start(14, 12, 140, 140, "shell.exe");
        assert!(accepted);
        assert_eq!(parent_exe.as_deref(), Some(r"c:\windows\grandchild.exe"));
        assert!(!scope.process_start(15, 13, 150, 150, "unrelated.exe").0);
    }

    #[test]
    fn bundle_scan_rejects_reused_parent_pid_by_creation_time() {
        let mut scope = ProcessScope::new(false);
        let seeded = scope.seed_bundle_processes(
            r"C:\Tor Browser",
            [
                SnapshotProcess {
                    pid: 10,
                    parent_pid: 1,
                    creation_time: 100,
                    image_path: r"C:\Tor Browser\firefox.exe".into(),
                },
                SnapshotProcess {
                    pid: 20,
                    parent_pid: 10,
                    creation_time: 90,
                    image_path: r"C:\Windows\old-child.exe".into(),
                },
            ],
            20,
            Duration::from_secs(1),
        );
        assert_eq!(seeded, 1);
        assert!(!scope.process_start(21, 20, 110, 110, "unrelated.exe").0);
    }

    #[test]
    fn bundle_scan_process_limit_is_enforced() {
        let mut scope = ProcessScope::new(false);
        let processes = [
            SnapshotProcess {
                pid: 1,
                parent_pid: 0,
                creation_time: 10,
                image_path: r"C:\Windows\first.exe".into(),
            },
            SnapshotProcess {
                pid: 2,
                parent_pid: 0,
                creation_time: 20,
                image_path: r"C:\Tor Browser\firefox.exe".into(),
            },
        ];
        assert_eq!(
            scope.seed_bundle_processes(r"C:\Tor Browser", processes, 1, Duration::from_secs(1)),
            0
        );
        assert!(!scope.process_start(3, 2, 30, 30, "child.exe").0);
    }

    #[test]
    fn bundle_scan_time_limit_is_enforced() {
        let mut scope = ProcessScope::new(false);
        let process = SnapshotProcess {
            pid: 2,
            parent_pid: 0,
            creation_time: 20,
            image_path: r"C:\Tor Browser\firefox.exe".into(),
        };
        assert_eq!(
            scope.seed_bundle_processes(r"C:\Tor Browser", [process], 20, Duration::ZERO),
            0
        );
    }

    #[test]
    fn root_can_be_added_after_tracking_starts() {
        let mut scope = ProcessScope::new(false);
        assert!(!scope.process_start(2, 1, 20, 20, "before.exe").0);
        scope.add_root(10, 100, "");
        assert!(scope.process_start(11, 10, 110, 110, "after.exe").0);
    }

    #[test]
    fn bundle_directory_registration_is_bounded_to_four() {
        let mut scope = ProcessScope::new(false);
        for index in 0..6 {
            scope.add_bundle_dir(&format!(r"C:\bundle{index}"));
        }
        assert!(scope.process_start(1, 0, 1, 1, r"C:\bundle3\firefox.exe").0);
        assert!(!scope.process_start(2, 0, 2, 2, r"C:\bundle4\firefox.exe").0);
    }
}
