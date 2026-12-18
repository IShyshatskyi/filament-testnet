//! The real `filament` binary's command line (CLI-2 / CLI-4).
//! Before the change `filament --help` started the node. Nothing here may start it: no port is bound and
//! no data directory is created.
#![cfg(feature = "full-node")]

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_filament");

fn run(dir: &std::path::Path, args: &[&str]) -> Output {
    let mut child = Command::new(BIN)
        .args(args)
        .current_dir(dir)
        .env_remove("FILAMENT_ADDRESS")
        .env_remove("FILAMENT_SIGNING_KEY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let t = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if t.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("filament {args:?} did not exit: it started the node");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn help_and_version_exit_zero_and_start_nothing() {
    let d = tempfile::tempdir().unwrap();
    let data = d.path().join("data");
    for flag in ["--help", "-h"] {
        let o = run(d.path(), &[flag, "--data-dir", data.to_str().unwrap()]);
        assert_eq!(o.status.code(), Some(0), "{flag}");
        let out = text(&o.stdout);
        assert!(out.contains("--keystone-summary-port") && out.contains("--thin-sync"), "{out}");
    }
    let o = run(d.path(), &["--version"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(text(&o.stdout).starts_with("filament "), "{}", text(&o.stdout));
    assert!(!data.exists(), "--help must not create the data directory");
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
}

#[test]
fn an_unknown_flag_exits_two_and_names_it() {
    let d = tempfile::tempdir().unwrap();
    let o = run(d.path(), &["--keystone-sumary-port", "18180"]);
    assert_eq!(o.status.code(), Some(2));
    let e = text(&o.stderr);
    assert!(e.contains("unknown argument '--keystone-sumary-port'") && e.contains("--help"), "{e}");
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
}

#[test]
fn a_bad_or_missing_value_exits_two_instead_of_being_ignored() {
    let d = tempfile::tempdir().unwrap();
    for (args, needle) in [
        (vec!["--port", "abc"], "--port: 'abc' is not a number"),
        (vec!["--port", "70000"], "not a port"),
        (vec!["--keystone"], "--keystone needs a value"),
        (vec!["--manual-peer", "nohostport"], "host:port"),
    ] {
        let o = run(d.path(), &args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(text(&o.stderr).contains(needle), "{args:?}: {}", text(&o.stderr));
    }
}
