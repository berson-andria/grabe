#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
extern crate std;

use arrayvec::{ArrayString, ArrayVec};
use bitflags::bitflags;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

pub const EXE_PATH_CAP: usize = 512;
pub const CMDLINE_CAP: usize = 4096;
pub const CWD_CAP: usize = 512;

/// What kind of syscall-level action produced the event.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum EventKind {
    ProcessSpawn = 0,
    FileWrite = 1,
    SocketConnect = 2,
    EventLoss { count: u64 } = 3,
    HookHeartbeat = 4,
}

impl EventKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::ProcessSpawn),
            1 => Some(Self::FileWrite),
            2 => Some(Self::SocketConnect),
            4 => Some(Self::HookHeartbeat),
            _ => None,
        }
    }
}

bitflags! {
    /// Flags describing data loss/quality in a [`RawEvent`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct RawEventFlags: u8 {
        const EXE_PATH_TRUNCATED = 1 << 0;
        const CMDLINE_TRUNCATED  = 1 << 1;
        const CWD_TRUNCATED      = 1 << 2;
        const CMDLINE_UNAVAILABLE = 1 << 3;
    }
}

/// A single intercepted event, normalized across Linux/Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct RawEvent {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub timestamp_ns: u64,
    #[cfg_attr(feature = "serde", serde(default))]
    pub cgroup_id: u64,
    #[cfg_attr(feature = "serde", serde(default))]
    pub session_id: u64,
    pub event_kind: EventKind,
    pub exe_path: ArrayString<EXE_PATH_CAP>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub parent_exe: ArrayString<EXE_PATH_CAP>,
    pub cmdline: ArrayString<CMDLINE_CAP>,
    pub cwd: ArrayString<CWD_CAP>,
    /// Return address of the syscall instruction (used by the L2 memory-map check).
    pub calling_address: u64,
    /// Truncation markers (cmdlines > 4096 bytes are cut, never rejected).
    #[cfg_attr(feature = "serde", serde(default = "default_flags"))]
    pub flags: u8,
}

#[cfg(feature = "serde")]
fn default_flags() -> u8 {
    0
}

/// Copy `src` into a fixed-capacity string, cutting at a UTF-8 boundary.
/// Returns `true` if truncation happened.
fn fill<const N: usize>(dst: &mut ArrayString<N>, src: &str) -> bool {
    dst.clear();
    let mut end = src.len().min(N);
    while !src.is_char_boundary(end) {
        end -= 1;
    }
    dst.push_str(&src[..end]);
    end < src.len()
}

impl RawEvent {
    pub fn new(pid: u32, ppid: u32, uid: u32, timestamp_ns: u64, kind: EventKind) -> Self {
        Self {
            pid,
            ppid,
            uid,
            timestamp_ns,
            cgroup_id: 0,
            session_id: 0,
            event_kind: kind,
            exe_path: ArrayString::new(),
            parent_exe: ArrayString::new(),
            cmdline: ArrayString::new(),
            cwd: ArrayString::new(),
            calling_address: 0,
            flags: 0,
        }
    }

    pub fn flags(&self) -> RawEventFlags {
        RawEventFlags::from_bits_truncate(self.flags)
    }

    pub fn set_exe_path(&mut self, s: &str) {
        if fill(&mut self.exe_path, s) {
            self.flags |= RawEventFlags::EXE_PATH_TRUNCATED.bits();
        }
    }

    pub fn set_parent_exe(&mut self, s: &str) {
        fill(&mut self.parent_exe, s);
    }

    pub fn set_cmdline(&mut self, s: &str) {
        if fill(&mut self.cmdline, s) {
            self.flags |= RawEventFlags::CMDLINE_TRUNCATED.bits();
        }
    }

    pub fn set_cwd(&mut self, s: &str) {
        if fill(&mut self.cwd, s) {
            self.flags |= RawEventFlags::CWD_TRUNCATED.bits();
        }
    }
}

/// Threat categories (match the NLP classifier labels, plus analyzer-only tags).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ThreatTag {
    ReverseShell,
    DataExfil,
    DownloadExec,
    Persistence,
    Recon,
    Obfuscated,
    PrivEsc,
    /// Sandbox probing (CPUID, /proc/cpuinfo, timing loops).
    SandboxEvasion,
    /// L2: call originated from anonymous/writable memory.
    InjectedCode,
    /// Temporal correlator: fragmented write-then-exec or multi-stage chain.
    MultiStageChain,
    KnownThreat,
    Unresolved,
    SandboxTimeout,
    EventLoss,
    NlpUnavailable,
    ContentTruncated,
    CmdlineUnavailable,
    ParentUnknown,
    /// L0: the executable could not be read, so its hash is unknown.
    HashUnavailable,
    /// L0: a critical rule fired; the score was pinned to 1.0 and later
    /// matching layers were skipped.
    CriticalHit,
}

impl ThreatTag {
    pub const fn flag(self) -> ThreatTags {
        ThreatTags::from_bits_retain(1 << (self as u32))
    }
}

bitflags! {
    /// Set of [`ThreatTag`]s attached to an event (allocation-free).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ThreatTags: u32 {
        const REVERSE_SHELL    = 1 << 0;
        const DATA_EXFIL       = 1 << 1;
        const DOWNLOAD_EXEC    = 1 << 2;
        const PERSISTENCE      = 1 << 3;
        const RECON            = 1 << 4;
        const OBFUSCATED       = 1 << 5;
        const PRIV_ESC         = 1 << 6;
        const SANDBOX_EVASION  = 1 << 7;
        const INJECTED_CODE    = 1 << 8;
        const MULTI_STAGE      = 1 << 9;
        const KNOWN_THREAT     = 1 << 10;
        const UNRESOLVED       = 1 << 11;
        const SANDBOX_TIMEOUT  = 1 << 12;
        const EVENT_LOSS       = 1 << 13;
        const NLP_UNAVAILABLE  = 1 << 14;
        const CONTENT_TRUNCATED = 1 << 15;
        const CMDLINE_UNAVAILABLE = 1 << 16;
        const PARENT_UNKNOWN = 1 << 17;
        const HASH_UNAVAILABLE = 1 << 18;
        const CRITICAL_HIT = 1 << 19;
    }
}

#[cfg(feature = "serde")]
impl Serialize for ThreatTags {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u32(self.bits())
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for ThreatTags {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self::from_bits_truncate(u32::deserialize(d)?))
    }
}

impl From<ThreatTag> for ThreatTags {
    fn from(t: ThreatTag) -> Self {
        t.flag()
    }
}

/// Final policy outcome. v1 never emits `Block` (log/alert only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum Decision {
    /// No evidence of badness found.
    Allow,
    /// Gray zone: send to the sandbox for behavioral observation.
    Detonate,
    Alert(AlertLevel),
    /// Opt-in only (`--block-mode` / lockdown).
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum AlertLevel {
    Info,
    Low,
    High,
}

/// A [`RawEvent`] plus analyzer output.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ClassifiedEvent {
    /// Monotonic id assigned by the daemon.
    pub id: u64,
    pub event: RawEvent,
    /// 0.0 (benign) ..= 1.0 (malicious).
    pub score: f32,
    pub tags: ThreatTags,
    #[cfg_attr(feature = "serde", serde(default))]
    pub matched_rules: ArrayVec<ArrayString<32>, 8>,
}

impl ClassifiedEvent {
    pub fn new(id: u64, event: RawEvent) -> Self {
        Self {
            id,
            event,
            score: 0.0,
            tags: ThreatTags::empty(),
            matched_rules: ArrayVec::new(),
        }
    }

    /// Add to the running score, clamped to 1.0, and merge tags.
    pub fn bump(&mut self, delta: f32, tags: ThreatTags) {
        self.score = (self.score + delta.max(0.0)).clamp(0.0, 1.0);
        self.tags |= tags;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum SandboxVerdict {
    Dirty,
    Clean,
    Timeout,
    #[default]
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Band {
    Allow,
    Detonate,
    Alert,
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Thresholds {
    pub allow_below: f32,
    pub detonate_up_to: f32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            allow_below: 0.2,
            detonate_up_to: 0.8,
        }
    }
}

pub fn score_band(score: f32) -> Band {
    let thresholds = Thresholds::default();
    score_band_with_thresholds(score, thresholds.allow_below, thresholds.detonate_up_to)
}

pub fn score_band_with_thresholds(score: f32, allow_threshold: f32, alert_threshold: f32) -> Band {
    let scaled_score = score * 1000.0;
    let rounded_score = if scaled_score >= 0.0 && scaled_score <= i64::MAX as f32 {
        ((scaled_score + 0.5) as i64) as f32 / 1000.0
    } else if scaled_score < 0.0 && scaled_score >= i64::MIN as f32 {
        ((scaled_score - 0.5) as i64) as f32 / 1000.0
    } else {
        score
    };
    if rounded_score < allow_threshold {
        Band::Allow
    } else if rounded_score <= alert_threshold {
        Band::Detonate
    } else {
        Band::Alert
    }
}

#[cfg(feature = "std")]
mod report {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    #[derive(Debug, Clone, PartialEq, Eq)]
    #[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
    pub struct SyscallEvent {
        pub timestamp_ns: u64,
        pub name: String,
        pub args: String,
        pub ret: i64,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    #[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
    pub struct NetAttempt {
        pub addr: String,
        pub port: u16,
        pub denied: bool,
    }

    /// Output of the sandbox Behavioral Observer.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    #[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
    pub struct BehaviorReport {
        pub syscalls: Vec<SyscallEvent>,
        pub files_accessed: Vec<String>,
        pub net_attempts: Vec<NetAttempt>,
        pub sandbox_evasion_suspected: bool,
        pub timed_out: bool,
        #[cfg_attr(feature = "serde", serde(default))]
        pub sandbox_verdict: SandboxVerdict,
    }
}

#[cfg(feature = "std")]
pub use report::{BehaviorReport, NetAttempt, SyscallEvent};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_thresholds_match_default_score_bands() {
        assert_eq!(
            Thresholds::default(),
            Thresholds {
                allow_below: 0.2,
                detonate_up_to: 0.8,
            }
        );
    }

    #[test]
    fn truncates_on_char_boundary_and_flags() {
        let mut e = RawEvent::new(1, 0, 1000, 5, EventKind::ProcessSpawn);
        let long = "é".repeat(3000); // 6000 bytes
        e.set_cmdline(&long);
        assert!(e.cmdline.len() <= CMDLINE_CAP);
        assert!(e.cmdline.is_char_boundary(e.cmdline.len()));
        assert!(e.flags().contains(RawEventFlags::CMDLINE_TRUNCATED));
        assert!(!e.flags().contains(RawEventFlags::CWD_TRUNCATED));
    }

    #[test]
    fn tag_flags_match_bitflags() {
        assert_eq!(ThreatTag::ReverseShell.flag(), ThreatTags::REVERSE_SHELL);
        assert_eq!(ThreatTag::MultiStageChain.flag(), ThreatTags::MULTI_STAGE);
        assert_eq!(ThreatTag::ParentUnknown.flag(), ThreatTags::PARENT_UNKNOWN);
        assert_eq!(
            ThreatTag::HashUnavailable.flag(),
            ThreatTags::HASH_UNAVAILABLE
        );
        assert_eq!(ThreatTag::CriticalHit.flag(), ThreatTags::CRITICAL_HIT);
    }

    #[test]
    fn score_is_clamped() {
        let mut c = ClassifiedEvent::new(1, RawEvent::new(1, 0, 0, 0, EventKind::FileWrite));
        c.bump(0.7, ThreatTags::RECON);
        c.bump(0.7, ThreatTags::DATA_EXFIL);
        assert_eq!(c.score, 1.0);
        assert!(c.tags.contains(ThreatTags::RECON | ThreatTags::DATA_EXFIL));
    }

    #[test]
    fn negative_delta_does_not_lower_score() {
        let mut c = ClassifiedEvent::new(1, RawEvent::new(1, 0, 0, 0, EventKind::FileWrite));
        c.bump(0.4, ThreatTags::RECON);
        c.bump(-0.2, ThreatTags::DATA_EXFIL);
        assert_eq!(c.score, 0.4);
    }

    #[test]
    fn score_clamps_after_six_tenths_plus_five_tenths() {
        let mut c = ClassifiedEvent::new(1, RawEvent::new(1, 0, 0, 0, EventKind::FileWrite));
        c.bump(0.6, ThreatTags::empty());
        c.bump(0.5, ThreatTags::empty());
        assert_eq!(c.score, 1.0);
    }

    #[test]
    fn threat_tag_bits_are_unique() {
        let bits = [
            ThreatTags::REVERSE_SHELL,
            ThreatTags::DATA_EXFIL,
            ThreatTags::DOWNLOAD_EXEC,
            ThreatTags::PERSISTENCE,
            ThreatTags::RECON,
            ThreatTags::OBFUSCATED,
            ThreatTags::PRIV_ESC,
            ThreatTags::SANDBOX_EVASION,
            ThreatTags::INJECTED_CODE,
            ThreatTags::MULTI_STAGE,
            ThreatTags::KNOWN_THREAT,
            ThreatTags::UNRESOLVED,
            ThreatTags::SANDBOX_TIMEOUT,
            ThreatTags::EVENT_LOSS,
            ThreatTags::NLP_UNAVAILABLE,
            ThreatTags::CONTENT_TRUNCATED,
            ThreatTags::CMDLINE_UNAVAILABLE,
            ThreatTags::PARENT_UNKNOWN,
            ThreatTags::HASH_UNAVAILABLE,
            ThreatTags::CRITICAL_HIT,
        ];
        for (index, bit) in bits.iter().enumerate() {
            assert_eq!(bit.bits().count_ones(), 1);
            for other in &bits[index + 1..] {
                assert_eq!(bit.bits() & other.bits(), 0);
            }
        }
    }

    #[test]
    fn score_band_uses_rounded_boundaries() {
        assert_eq!(score_band(0.199), Band::Allow);
        assert_eq!(score_band(0.2), Band::Detonate);
        assert_eq!(score_band(0.8), Band::Detonate);
        assert_eq!(score_band(0.801), Band::Alert);
    }

    #[test]
    fn score_band_accepts_custom_thresholds() {
        assert_eq!(score_band_with_thresholds(0.3, 0.4, 0.9), Band::Allow);
        assert_eq!(score_band_with_thresholds(0.5, 0.4, 0.9), Band::Detonate);
        assert_eq!(score_band_with_thresholds(0.95, 0.4, 0.9), Band::Alert);
    }

    #[cfg(feature = "serde")]
    #[test]
    fn json_roundtrip() {
        let mut e = RawEvent::new(42, 1, 1000, 123, EventKind::SocketConnect);
        e.set_exe_path("/opt/tor-browser/Browser/firefox");
        e.set_parent_exe("/opt/tor-browser/Browser/parent");
        e.set_cmdline("sh -c id");
        let mut c = ClassifiedEvent::new(7, e);
        c.bump(0.4, ThreatTags::RECON | ThreatTags::PRIV_ESC);
        let json = serde_json::to_string(&c).unwrap();
        let back: ClassifiedEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(c, back);
        let d = serde_json::to_string(&Decision::Detonate).unwrap();
        assert_eq!(d, "\"Detonate\"");
    }

    #[cfg(feature = "serde")]
    #[test]
    fn missing_parent_exe_in_older_json_defaults_to_empty() {
        let event = RawEvent::new(42, 1, 1000, 123, EventKind::ProcessSpawn);
        let mut value = serde_json::to_value(event).unwrap();
        value.as_object_mut().unwrap().remove("parent_exe");

        let decoded: RawEvent = serde_json::from_value(value).unwrap();

        assert!(decoded.parent_exe.is_empty());
    }
}
