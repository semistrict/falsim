//! Exercise the desktop transport with actual CLI processes on macOS.
#![cfg(target_os = "macos")]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

#[test]
fn desktop_owns_workers_and_preserves_client_io() {
    let project = tempfile::tempdir().unwrap();
    let home = project.path().join("long-home-directory".repeat(6));
    std::fs::create_dir(&home).unwrap();
    let cli = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_falsim"));
        cmd.current_dir(project.path())
            .env("HOME", &home)
            .env("FALSIM_DESKTOP", "1");
        cmd
    };
    let offline = cli().arg("--version").output().unwrap();
    assert_eq!(offline.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&offline.stderr).contains("start Falsim.app"));

    let mut server = cli()
        .arg("--desktop-server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(server.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "ready\n");
    let duplicate = cli().arg("--desktop-server").output().unwrap();
    assert_eq!(duplicate.status.code(), Some(2));
    let error = cli().arg("--invalid").output().unwrap();
    assert_eq!(error.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&error.stderr).contains("--invalid"));

    let version = cli()
        .arg("--version")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let result = cli().args(["generate", "man", "pages"]).output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(project.path().join("pages/falsim.1").is_file());
    let version = version.wait_with_output().unwrap();
    assert!(version.status.success());
    assert!(version.stdout.starts_with(b"falsim "));
    drop(server.stdin.take());
    assert!(server.wait().unwrap().success());
    assert_eq!(
        cli().arg("--version").output().unwrap().status.code(),
        Some(2)
    );
}
