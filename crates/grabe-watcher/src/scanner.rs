//! Synchronous poll core: finds the Tor Browser main process and tracks its lifetime.

use crate::bundle::{detect_bundle, is_candidate_name, parse_version};
use std::collections::HashSet;
use std::path::PathBuf;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Debug, Clone)]
pub struct ProcessAttached {
    pub pid: u32,
    pub exe: PathBuf,
    pub bundle_dir: PathBuf,
    /// Sanitized audit-context version from `application.ini`.
    pub version: Option<String>,
    pub parsed_version: Option<semver::Version>,
}

#[derive(Debug, Clone)]
pub enum WatcherEvent {
    ProcessAttached(ProcessAttached),
    ProcessExited { pid: u32 },
}

pub struct Scanner {
    sys: System,
    attached: Option<(u32, u64)>, // (pid, start_time) guards against PID reuse
}

impl Scanner {
    pub fn new() -> Result<Self, sysinfo::Error> {
        Ok(Self {
            sys: System::new()?,
            attached: None,
        })
    }

    pub fn attached_pid(&self) -> Option<u32> {
        self.attached.map(|a| a.0)
    }

    /// One poll cycle. Returns 0–2 events (exit and/or new attach).
    pub fn poll(&mut self) -> Vec<WatcherEvent> {
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
        );
        let mut out = Vec::new();

        if let Some((pid, start)) = self.attached {
            let alive = self
                .sys
                .process(Pid::from_u32(pid))
                .is_some_and(|p| p.start_time() == start);
            if alive {
                return out;
            }
            self.attached = None;
            out.push(WatcherEvent::ProcessExited { pid });
        }

        // Candidates inside a Tor bundle.
        let mut cands = Vec::new();
        for (pid, p) in self.sys.processes() {
            let name = p.name().to_string_lossy();
            if !is_candidate_name(&name) {
                continue;
            }
            // exe() is None when unreadable (other users' processes without root).
            let Some(exe) = p.exe() else { continue };
            if let Some(bundle) = detect_bundle(exe) {
                cands.push((*pid, p.parent(), p.start_time(), exe.to_path_buf(), bundle));
            }
        }
        // Main process = candidate whose parent is not itself a candidate
        // (content processes `firefox -contentproc` are its children).
        let pids: HashSet<Pid> = cands.iter().map(|c| c.0).collect();
        let main = cands
            .into_iter()
            .filter(|c| c.1.is_none_or(|pp| !pids.contains(&pp)))
            .min_by_key(|c| c.0.as_u32());

        if let Some((pid, _, start, exe, bundle)) = main {
            let version = bundle.version;
            self.attached = Some((pid.as_u32(), start));
            out.push(WatcherEvent::ProcessAttached(ProcessAttached {
                pid: pid.as_u32(),
                exe,
                bundle_dir: bundle.app_dir,
                parsed_version: version.as_deref().and_then(parse_version),
                version,
            }));
        }
        out
    }
}
