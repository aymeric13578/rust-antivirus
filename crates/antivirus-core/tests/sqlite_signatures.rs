mod common;

use std::path::Path;

use antivirus_core::application::commands::{AnalyzeFileCommand, ScanDirectoryCommand};
use antivirus_core::application::domain::detection::DetectionVerdict;
use antivirus_core::application::domain::scanning::{ScanCounters, ScanEvent};
use antivirus_core::application::error::SignatureRepositoryError;
use antivirus_core::application::ports::EventPublisher;
use antivirus_core::{
    OpenedDatabase, analyzer_with, new_scan_id, open_signature_database, scanner_with,
};
use common::{EICAR, EICAR_SHA256, Fixture};

struct Silent;

impl EventPublisher for Silent {
    fn publish(&self, _event: ScanEvent) {}
}

fn eicar_list() -> String {
    format!("sha256 {EICAR_SHA256} 100 Test.EICAR\n")
}

fn open(f: &Fixture, db: &Path) -> Result<OpenedDatabase, SignatureRepositoryError> {
    open_signature_database(db, &*f.verifier())
}

#[test]
fn eicar_is_detected_with_a_signed_database() {
    let f = Fixture::create();
    let db = f.signed_database("sigs", &eicar_list());
    let file = f.dir.path().join("eicar.txt");
    std::fs::write(&file, EICAR).unwrap();

    let opened = open(&f, &db).unwrap();
    assert_eq!(opened.signed_by, "test-key");
    let analysis = analyzer_with(opened.repository)
        .execute(AnalyzeFileCommand { path: file })
        .unwrap();
    assert!(matches!(
        analysis.verdict,
        DetectionVerdict::Detected { ref threat_name, .. } if threat_name == "Test.EICAR"
    ));
}

#[test]
fn directory_scan_works_with_a_signed_database() {
    let f = Fixture::create();
    let db = f.signed_database("sigs", &eicar_list());
    let scanned = f.dir.path().join("scanned");
    std::fs::create_dir(&scanned).unwrap();
    std::fs::write(scanned.join("eicar.txt"), EICAR).unwrap();
    std::fs::write(scanned.join("ok.txt"), b"hello").unwrap();

    let scanner = scanner_with(open(&f, &db).unwrap().repository, Silent);
    let report = scanner
        .execute(ScanDirectoryCommand {
            scan_id: new_scan_id(),
            root: scanned,
        })
        .unwrap();
    assert_eq!(
        report.scan.counters(),
        ScanCounters {
            analyzed: 2,
            detected: 1,
            failed: 0
        }
    );
}

#[test]
fn missing_database_is_reported_as_unavailable() {
    let f = Fixture::create();
    let result = open(&f, &f.dir.path().join("missing.db"));
    assert!(matches!(
        result.err(),
        Some(SignatureRepositoryError::Unavailable(_))
    ));
}

#[test]
fn database_signed_by_another_key_is_untrusted() {
    let (a, b) = (Fixture::with_id("key-a"), Fixture::with_id("key-b"));
    let db = a.signed_database("sigs", &eicar_list());
    let result = open(&b, &db);
    assert!(matches!(
        result.err(),
        Some(SignatureRepositoryError::Untrusted(_))
    ));
}
