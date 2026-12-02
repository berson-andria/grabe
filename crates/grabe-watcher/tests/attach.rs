//! Linux integration test: fake bundle with a copied `sleep` named `firefox`.
#![cfg(target_os = "linux")]

use grabe_watcher::{Scanner, WatcherEvent};
use std::process::Command;

#[test]
fn attach_then_exit_then_reattach() {
    let root = tempfile::tempdir().unwrap();
    let browser = root.path().join("tor-browser").join("Browser");
    std::fs::create_dir_all(&browser).unwrap();
    std::fs::write(
        browser.join("application.ini"),
        "[App]\nName=Tor Browser\nVersion=13.5.2\n",
    )
    .unwrap();
    std::fs::copy("/bin/sleep", browser.join("firefox")).unwrap();

    let mut sc = Scanner::new().unwrap();
    assert!(sc.poll().is_empty(), "nothing running yet");

    let mut child = Command::new(browser.join("firefox"))
        .arg("30")
        .spawn()
        .unwrap();
    let ev = sc.poll();
    let WatcherEvent::ProcessAttached(a) = &ev[0] else {
        panic!("expected attach, got {ev:?}")
    };
    assert_eq!(a.pid, child.id());
    assert_eq!(a.version.as_deref(), Some("13.5.2"));
    assert_eq!(a.parsed_version, Some(semver::Version::new(13, 5, 2)));
    assert!(sc.poll().is_empty(), "stable while running");

    child.kill().unwrap();
    child.wait().unwrap();
    let ev = sc.poll();
    assert!(matches!(ev[0], WatcherEvent::ProcessExited { .. }));

    // A restart is attached regardless of its audit-context version.
    std::fs::write(
        browser.join("application.ini"),
        "[App]\nName=Tor Browser\nVersion=99.9.9\n",
    )
    .unwrap();
    let mut child2 = Command::new(browser.join("firefox"))
        .arg("30")
        .spawn()
        .unwrap();
    let ev = sc.poll();
    let WatcherEvent::ProcessAttached(a) = &ev[0] else {
        panic!("expected re-attach, got {ev:?}")
    };
    assert_eq!(a.version.as_deref(), Some("99.9.9"));
    child2.kill().unwrap();
    child2.wait().unwrap();
}
