//! Linux integration test: fake bundle with a copied `sleep` named `firefox`.
#![cfg(target_os = "linux")]

use grabe_watcher::{AllowlistSource, Scanner, WatcherEvent};
use std::process::Command;

#[test]
fn attach_then_exit_then_reattach() {
    let root = tempfile::tempdir().unwrap();
    let browser = root.path().join("tor-browser").join("Browser");
    std::fs::create_dir_all(&browser).unwrap();
    std::fs::write(browser.join("application.ini"), "[App]\nName=Tor Browser\nVersion=13.5.2\n").unwrap();
    std::fs::copy("/bin/sleep", browser.join("firefox")).unwrap();

    let al = root.path().join("allowlists");
    std::fs::create_dir_all(&al).unwrap();
    std::fs::write(al.join("13.5.2.toml"), "allowed_exe=[\"xdg-open\"]\n").unwrap();

    let mut sc = Scanner::new(al);
    assert!(sc.poll().is_empty(), "nothing running yet");

    let mut child = Command::new(browser.join("firefox")).arg("30").spawn().unwrap();
    let ev = sc.poll();
    let WatcherEvent::ProcessAttached(a) = &ev[0] else { panic!("expected attach, got {ev:?}") };
    assert_eq!(a.pid, child.id());
    assert_eq!(a.version.as_deref(), Some("13.5.2"));
    assert_eq!(a.allowlist_source, AllowlistSource::Pinned);
    assert_eq!(a.parsed_version, Some(semver::Version::new(13, 5, 2)));
    assert!(sc.poll().is_empty(), "stable while running");

    child.kill().unwrap();
    child.wait().unwrap();
    let ev = sc.poll();
    assert!(matches!(ev[0], WatcherEvent::ProcessExited { .. }));

    // Restart with an unknown version -> generic fallback.
    std::fs::write(browser.join("application.ini"), "[App]\nName=Tor Browser\nVersion=99.9.9\n").unwrap();
    let mut child2 = Command::new(browser.join("firefox")).arg("30").spawn().unwrap();
    let ev = sc.poll();
    let WatcherEvent::ProcessAttached(a) = &ev[0] else { panic!("expected re-attach, got {ev:?}") };
    assert_eq!(a.allowlist_source, AllowlistSource::Generic);
    child2.kill().unwrap();
    child2.wait().unwrap();
}
