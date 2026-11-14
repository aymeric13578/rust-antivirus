use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use antivirus_core::application::commands::ScanDirectoryCommand;
use antivirus_core::application::domain::scanning::{ScanCounters, ScanEvent};
use antivirus_core::application::error::{FileAccessError, ScanError};
use antivirus_core::application::ports::EventPublisher;
use antivirus_core::{default_scanner, new_scan_id};

#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<ScanEvent>>>);

impl EventPublisher for Recorder {
    fn publish(&self, event: ScanEvent) {
        self.0.lock().unwrap().push(event);
    }
}

fn command(root: PathBuf) -> ScanDirectoryCommand {
    ScanDirectoryCommand {
        scan_id: new_scan_id(),
        root,
    }
}

fn write(path: &Path, content: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

const EICAR: &str = concat!(
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
    "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
);

#[test]
fn threat_is_found_in_subfolder_and_symlinks_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    write(&r.join("ok.txt"), b"hello");
    write(&r.join("sub/eicar.txt"), EICAR.as_bytes());
    symlink(r.join("ok.txt"), r.join("sub/link.txt")).unwrap();

    let report = default_scanner(Recorder::default())
        .execute(command(r.to_path_buf()))
        .unwrap();
    assert_eq!(
        report.scan.counters(),
        ScanCounters {
            analyzed: 2,
            detected: 1,
            failed: 0
        }
    );
    assert!(report.scan.fully_analyzed());
}

#[test]
fn clean_tree_has_no_detection() {
    let dir = tempfile::tempdir().unwrap();
    write(&dir.path().join("a.txt"), b"aaa");
    write(&dir.path().join("d/b.txt"), b"bbb");

    let report = default_scanner(Recorder::default())
        .execute(command(dir.path().to_path_buf()))
        .unwrap();
    assert_eq!(
        report.scan.counters(),
        ScanCounters {
            analyzed: 2,
            detected: 0,
            failed: 0
        }
    );
}

#[test]
fn events_start_with_started_and_end_with_completed() {
    let dir = tempfile::tempdir().unwrap();
    write(&dir.path().join("eicar.txt"), EICAR.as_bytes());

    let recorder = Recorder::default();
    default_scanner(recorder.clone())
        .execute(command(dir.path().to_path_buf()))
        .unwrap();

    let events = recorder.0.lock().unwrap();
    assert!(matches!(
        events.first(),
        Some(ScanEvent::ScanStarted { .. })
    ));
    assert!(matches!(
        events.last(),
        Some(ScanEvent::ScanCompleted { .. })
    ));
    assert!(events.iter().any(|e| matches!(
        e,
        ScanEvent::ThreatDetected { path, threat_name, .. }
            if threat_name == "Test.EICAR" && path.as_path().ends_with("eicar.txt")
    )));
}

#[test]
fn missing_root_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let result = default_scanner(Recorder::default()).execute(command(dir.path().join("missing")));
    assert_eq!(
        result.err(),
        Some(ScanError::Walk(FileAccessError::NotFound))
    );
}

#[test]
fn a_truncated_elf_is_counted_in_the_coverage_of_a_scan() {
    let dir = tempfile::tempdir().unwrap();
    write(&dir.path().join("ok.txt"), b"hello");
    write(&dir.path().join("broken.elf"), b"\x7fELF\x02\x01\x01\x00");

    let report = default_scanner(Recorder::default())
        .execute(command(dir.path().to_path_buf()))
        .unwrap();
    assert_eq!(
        report.scan.counters(),
        ScanCounters {
            analyzed: 2,
            detected: 0,
            failed: 0
        }
    );
    assert_eq!(report.coverage.unparseable, 1);
    assert_eq!(report.coverage.content_skipped, 0);
    assert!(!report.coverage.is_complete());
}
