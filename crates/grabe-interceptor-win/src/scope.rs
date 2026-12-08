use std::collections::HashMap;

#[derive(Default)]
pub(crate) struct ProcessScope {
    tracked: HashMap<u32, TrackedProcess>,
    debug_all: bool,
}

struct TrackedProcess {
    creation_time: u64,
    image_path: String,
}

impl ProcessScope {
    pub(crate) fn new(debug_all: bool) -> Self {
        Self {
            tracked: HashMap::new(),
            debug_all,
        }
    }

    pub(crate) fn add_root(&mut self, pid: u32, creation_time: u64) {
        self.tracked.insert(
            pid,
            TrackedProcess {
                creation_time,
                image_path: String::new(),
            },
        );
    }

    pub(crate) fn process_start(
        &mut self,
        pid: u32,
        parent_pid: u32,
        creation_time: u64,
        image_path: &str,
    ) -> (bool, Option<String>) {
        let parent_exe = self
            .tracked
            .get(&parent_pid)
            .and_then(|parent| (!parent.image_path.is_empty()).then(|| parent.image_path.clone()));
        self.tracked.remove(&pid);
        let in_scope = self.debug_all || self.tracked.contains_key(&parent_pid);
        if in_scope {
            self.tracked.insert(
                pid,
                TrackedProcess {
                    creation_time,
                    image_path: image_path.to_owned(),
                },
            );
        }
        (in_scope, parent_exe)
    }

    pub(crate) fn process_stop(&mut self, pid: u32, creation_time: u64) {
        if self
            .tracked
            .get(&pid)
            .is_some_and(|process| process.creation_time == creation_time)
        {
            self.tracked.remove(&pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_descendants_and_keeps_orphans_after_parent_exit() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100);

        assert!(scope.process_start(11, 10, 110, "parent.exe").0);
        scope.process_stop(10, 100);
        assert!(scope.process_start(12, 11, 120, "child.exe").0);
        assert!(!scope.process_start(13, 10, 130, "orphan.exe").0);
    }

    #[test]
    fn process_stop_does_not_remove_a_reused_pid() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100);
        assert!(scope.process_start(11, 10, 110, "old.exe").0);
        assert!(scope.process_start(11, 10, 210, "new.exe").0);

        scope.process_stop(11, 110);

        assert!(scope.process_start(12, 11, 120, "child.exe").0);
    }

    #[test]
    fn reused_pid_from_an_untracked_parent_leaves_the_tree() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100);
        assert!(scope.process_start(11, 10, 110, "child.exe").0);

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
}
