use antivirus_core::application::commands::AnalyzeFileCommand;
use antivirus_core::application::domain::detection::DetectionVerdict;
use antivirus_core::{analyzer_with, import_signature_file, open_signature_database};

const EICAR: &str = concat!(
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
    "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
);
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

#[test]
fn imported_signature_detects_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let (list, db, file) = (
        dir.path().join("list.txt"),
        dir.path().join("sig.db"),
        dir.path().join("e.txt"),
    );
    std::fs::write(&file, EICAR).unwrap();
    std::fs::write(&list, format!("sha256 {EICAR_SHA256} 90 Imported.Eicar\n")).unwrap();

    let report = import_signature_file(&db, &list).unwrap();
    assert_eq!((report.imported, report.rejected_count), (1, 0));

    let analyzer = analyzer_with(open_signature_database(&db).unwrap());
    let analysis = analyzer.execute(AnalyzeFileCommand { path: file }).unwrap();
    assert!(matches!(
        analysis.verdict,
        DetectionVerdict::Detected { ref threat_name, score }
            if threat_name == "Imported.Eicar" && score.value() == 90
    ));
}

#[test]
fn rejected_lines_do_not_prevent_valid_ones_from_working() {
    let dir = tempfile::tempdir().unwrap();
    let (list, db, file) = (
        dir.path().join("list.txt"),
        dir.path().join("sig.db"),
        dir.path().join("e.txt"),
    );
    std::fs::write(&file, EICAR).unwrap();
    std::fs::write(
        &list,
        format!("sha256 {EICAR_SHA256} 90 Imported.Eicar\nligne invalide\n"),
    )
    .unwrap();

    let report = import_signature_file(&db, &list).unwrap();
    assert_eq!((report.imported, report.rejected_count), (1, 1));
    assert_eq!(report.rejected[0].line, 2);

    let analyzer = analyzer_with(open_signature_database(&db).unwrap());
    let analysis = analyzer.execute(AnalyzeFileCommand { path: file }).unwrap();
    assert!(analysis.verdict.is_detected());
}
