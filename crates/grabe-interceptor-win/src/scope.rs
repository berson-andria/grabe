use std::collections::HashMap;

#[derive(Default)]
pub(crate) struct ProcessScope {
    tracked: HashMap<(u32, u64), TrackedProcess>,
    debug_all: bool,
    bundle_dirs: Vec<String>,
}

struct TrackedProcess {
    image_path: String,
}

impl ProcessScope {
    pub(crate) fn new(debug_all: bool) -> Self {
        Self {
            tracked: HashMap::new(),
            debug_all,
            bundle_dirs: Vec::new(),
        }
    }

    pub(crate) fn add_root(&mut self, pid: u32, creation_time: u64) {
        self.tracked.insert(
            (pid, creation_time),
            TrackedProcess {
                image_path: String::new(),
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

    pub(crate) fn process_start(
        &mut self,
        pid: u32,
        parent_pid: u32,
        creation_time: u64,
        image_path: &str,
    ) -> (bool, Option<String>) {
        let parent = self
            .tracked
            .iter()
            .filter(|((tracked_pid, parent_start), _)| {
                *tracked_pid == parent_pid && *parent_start < creation_time
            })
            .max_by_key(|((_, parent_start), _)| *parent_start)
            .map(|(_, parent)| parent.image_path.clone());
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
                },
            );
        }
        (in_scope, parent_exe)
    }

    pub(crate) fn process_stop(&mut self, pid: u32, creation_time: u64) {
        self.tracked.remove(&(pid, creation_time));
    }
}

pub(crate) fn add_roots(
    scope: &mut ProcessScope,
    pids: impl IntoIterator<Item = u32>,
    mut creation_time: impl FnMut(u32) -> Option<u64>,
) -> u64 {
    let mut skipped = 0u64;
    for pid in pids {
        if let Some(created) = creation_time(pid) {
            scope.add_root(pid, created);
        } else {
            skipped = skipped.saturating_add(1);
            tracing::warn!(pid, "skipping unavailable monitor root");
        }
    }
    skipped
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_descendants_and_keeps_existing_orphans_after_parent_exit() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100);

        assert!(scope.process_start(11, 10, 110, "parent.exe").0);
        assert!(scope.process_start(12, 11, 120, "child.exe").0);
        scope.process_stop(10, 100);
        assert!(scope.process_start(13, 12, 130, "grandchild.exe").0);
        assert!(!scope.process_start(14, 10, 140, "late-child.exe").0);
    }

    #[test]
    fn stopped_pid_reuser_and_its_child_are_not_tracked() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100);
        assert!(scope.process_start(11, 10, 110, "old.exe").0);
        scope.process_stop(11, 110);
        assert!(!scope.process_start(11, 99, 210, "reused.exe").0);
        assert!(!scope.process_start(12, 11, 220, "unrelated-child.exe").0);
    }

    #[test]
    fn parent_must_have_started_before_the_child() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 200);
        assert!(!scope.process_start(11, 10, 150, "out-of-order-child.exe").0);
    }

    #[test]
    fn reused_pid_from_an_untracked_parent_leaves_the_tree() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100);
        assert!(scope.process_start(11, 10, 110, "child.exe").0);
        scope.process_stop(11, 110);

        assert!(!scope.process_start(11, 99, 210, "reused.exe").0);
        assert!(!scope.process_start(12, 11, 220, "orphan.exe").0);
    }

    #[test]
    fn debug_all_tracks_every_process_start() {
        let mut scope = ProcessScope::new(true);
        assert!(scope.process_start(22, 21, 220, "child.exe").0);
    }

    #[test]
    fn parent_image_is_returned_only_for_a_tracked_parent() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100);
        assert!(scope.process_start(11, 10, 110, r"C:\parent.exe").0);

        assert_eq!(
            scope.process_start(12, 11, 120, "child.exe").1.as_deref(),
            Some(r"C:\parent.exe")
        );
        assert_eq!(scope.process_start(13, 99, 130, "orphan.exe").1, None);
    }

    #[test]
    fn child_keeps_parent_image_snapshot_after_parent_exit() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100);
        assert!(scope.process_start(11, 10, 110, "parent.exe").0);

        let (in_scope, parent_exe) = scope.process_start(12, 11, 120, "child.exe");
        scope.process_stop(11, 110);

        assert!(in_scope);
        assert_eq!(parent_exe.as_deref(), Some("parent.exe"));
    }

    #[test]
    fn root_image_is_unknown_until_observed_as_a_process_start() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100);

        assert_eq!(scope.process_start(11, 10, 110, "child.exe").1, None);
    }

    #[test]
    fn bundle_roots_are_component_aware_case_insensitive_and_lexical() {
        let mut scope = ProcessScope::new(false);
        scope.add_bundle_dir(r"\\?\C:\Tor Browser\.");
        assert!(
            scope
                .process_start(10, 1, 100, r"c:\tor browser\firefox.exe")
                .0
        );
        scope.process_stop(10, 100);
        assert!(
            scope
                .process_start(11, 10, 110, r"c:\tor browser\child.exe")
                .0
        );
        assert!(!scope.process_start(11, 1, 110, r"C:\Tor Browser2\x.exe").0);
        assert!(
            scope
                .process_start(14, 1, 140, r"C:\..\Tor Browser\normalized.exe")
                .0
        );
        assert!(
            !scope
                .process_start(12, 1, 120, r"C:\Other\..\Tor Browser2\x.exe")
                .0
        );
    }

    #[test]
    fn unavailable_roots_are_skipped_and_zero_roots_is_valid() {
        let mut scope = ProcessScope::new(false);
        let skipped = add_roots(&mut scope, [999], |_| None);
        assert_eq!(skipped, 1);
        assert!(!scope.process_start(1, 999, 10, "outside.exe").0);

        let mut empty_scope = ProcessScope::new(false);
        assert_eq!(add_roots(&mut empty_scope, [], |_| None), 0);
        assert!(!empty_scope.process_start(2, 1, 20, "outside.exe").0);
        assert!(
            ProcessScope::new(true)
                .process_start(2, 1, 20, "anything.exe")
                .0
        );
    }

    #[test]
    fn root_can_be_added_after_tracking_starts() {
        let mut scope = ProcessScope::new(false);
        assert!(!scope.process_start(2, 1, 20, "before.exe").0);
        scope.add_root(10, 100);
        assert!(scope.process_start(11, 10, 110, "after.exe").0);
    }

    #[test]
    fn bundle_directory_registration_is_bounded_to_four() {
        let mut scope = ProcessScope::new(false);
        for index in 0..6 {
            scope.add_bundle_dir(&format!(r"C:\bundle{index}"));
        }
        assert!(scope.process_start(1, 0, 1, r"C:\bundle3\firefox.exe").0);
        assert!(!scope.process_start(2, 0, 2, r"C:\bundle4\firefox.exe").0);
    }
}
