use std::collections::HashMap;

#[derive(Default)]
pub(crate) struct ProcessScope {
    tracked: HashMap<u32, u64>,
    debug_all: bool,
}

impl ProcessScope {
    pub(crate) fn new(debug_all: bool) -> Self {
        Self {
            tracked: HashMap::new(),
            debug_all,
        }
    }

    pub(crate) fn add_root(&mut self, pid: u32, creation_time: u64) {
        self.tracked.insert(pid, creation_time);
    }

    pub(crate) fn process_start(&mut self, pid: u32, parent_pid: u32, creation_time: u64) -> bool {
        self.tracked.remove(&pid);
        let in_scope = self.debug_all || self.tracked.contains_key(&parent_pid);
        if in_scope {
            self.tracked.insert(pid, creation_time);
        }
        in_scope
    }

    pub(crate) fn process_stop(&mut self, pid: u32, creation_time: u64) {
        if self.tracked.get(&pid) == Some(&creation_time) {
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

        assert!(scope.process_start(11, 10, 110));
        scope.process_stop(10, 100);
        assert!(scope.process_start(12, 11, 120));
        assert!(!scope.process_start(13, 10, 130));
    }

    #[test]
    fn process_stop_does_not_remove_a_reused_pid() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100);
        assert!(scope.process_start(11, 10, 110));
        assert!(scope.process_start(11, 10, 210));

        scope.process_stop(11, 110);

        assert!(scope.process_start(12, 11, 120));
    }

    #[test]
    fn reused_pid_from_an_untracked_parent_leaves_the_tree() {
        let mut scope = ProcessScope::new(false);
        scope.add_root(10, 100);
        assert!(scope.process_start(11, 10, 110));

        assert!(!scope.process_start(11, 99, 210));
        assert!(!scope.process_start(12, 11, 220));
    }

    #[test]
    fn debug_all_tracks_every_process_start() {
        let mut scope = ProcessScope::new(true);
        assert!(scope.process_start(22, 21, 220));
    }
}
