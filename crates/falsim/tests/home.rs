//! Project discovery must work before the first recording.

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::process::Command;

#[test]
fn listing_an_empty_read_only_project_creates_no_store() {
    let project = std::env::temp_dir().join(format!("falsim-list-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o555).create(&project).unwrap();
    for args in [&["ls"][..], &["cluster", "ls"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_falsim"))
            .current_dir(&project)
            .env("FALSIM_HOME", project.join("oci"))
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?} failed: {out:?}");
        // CI may run as root, which can write even in a read-only directory.
        assert_eq!(fs::read_dir(&project).unwrap().count(), 0);
    }
    fs::remove_dir(project).unwrap();
}
