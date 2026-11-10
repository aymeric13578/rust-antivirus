use antivirus_core::application::commands::{AnalyzeFileCommand, ScanDirectoryCommand};
use antivirus_core::application::domain::detection::DetectionVerdict;
use antivirus_core::application::domain::scanning::{ScanCounters, ScanEvent};
use antivirus_core::application::error::SignatureRepositoryError;
use antivirus_core::application::ports::EventPublisher;
use antivirus_core::{
    analyzer_with, init_signature_database, new_scan_id, open_signature_database, scanner_with,
};

const EICAR: &str = concat!(
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
    "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
);

struct Silent;

impl EventPublisher for Silent {
    fn publish(&self, _event: ScanEvent) {}
}

#[test]
fn eicar_is_detected_with_a_sqlite_database() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sig.db");
    let file = dir.path().join("eicar.txt");
    std::fs::write(&file, EICAR).unwrap();

    assert_eq!(init_signature_database(&db).unwrap(), 1);
    let analyzer = analyzer_with(open_signature_database(&db).unwrap());
    let analysis = analyzer.execute(AnalyzeFileCommand { path: file }).unwrap();
    assert!(matches!(
        analysis.verdict,
        DetectionVerdict::Detected { ref threat_name, .. } if threat_name == "Test.EICAR"
    ));
}

#[test]
fn directory_scan_works_with_a_sqlite_database() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sig.db");
    let scanned = dir.path().join("scanned");
    std::fs::create_dir(&scanned).unwrap();
    std::fs::write(scanned.join("eicar.txt"), EICAR).unwrap();
    std::fs::write(scanned.join("ok.txt"), b"hello").unwrap();

    init_signature_database(&db).unwrap();
    let scanner = scanner_with(open_signature_database(&db).unwrap(), Silent);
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
    let dir = tempfile::tempdir().unwrap();
    let result = open_signature_database(&dir.path().join("missing.db"));
    assert!(matches!(
        result.err(),
        Some(SignatureRepositoryError::Unavailable(_))
    ));
}
