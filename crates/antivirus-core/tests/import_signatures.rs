mod common;

use antivirus_core::application::commands::AnalyzeFileCommand;
use antivirus_core::application::error::SignatureRepositoryError;
use antivirus_core::{ImportError, analyzer_with, open_signature_database};
use common::{EICAR, EICAR_SHA256, Fixture};

fn untrusted(result: Result<antivirus_core::ImportReport, ImportError>) -> bool {
    matches!(
        result.err(),
        Some(ImportError::Database(SignatureRepositoryError::Untrusted(
            _
        )))
    )
}

#[test]
fn imported_signature_detects_a_file() {
    let f = Fixture::create();
    let db = f.signed_database("l", &format!("sha256 {EICAR_SHA256} 90 Imported.Eicar\n"));
    let file = f.dir.path().join("e.txt");
    std::fs::write(&file, EICAR).unwrap();

    let opened = open_signature_database(&db, &*f.verifier()).unwrap();
    let analysis = analyzer_with(opened.repository)
        .execute(AnalyzeFileCommand { path: file })
        .unwrap();
    assert!(analysis.verdict.is_detected());
}

#[test]
fn rejected_lines_do_not_prevent_valid_ones_from_working() {
    let f = Fixture::create();
    let (list, sig) = f.write_signed_list(
        "l",
        &format!("sha256 {EICAR_SHA256} 90 Imported.Eicar\nligne invalide\n"),
    );
    let db = f.dir.path().join("l.db");

    let report = f.import(&db, &list, &sig).unwrap();
    assert_eq!((report.signatures, report.rejected_count), (1, 1));
    assert_eq!(report.rejected[0].line, 2);
    assert_eq!(report.key_id, "test-key");
}

#[test]
fn modified_list_is_refused_and_no_database_is_created() {
    let f = Fixture::create();
    let (list, sig) = f.write_signed_list("l", &format!("sha256 {EICAR_SHA256} 90 Bon.Nom\n"));
    std::fs::write(&list, format!("sha256 {EICAR_SHA256} 90 Nom.Altere\n")).unwrap();
    let db = f.dir.path().join("l.db");

    assert!(untrusted(f.import(&db, &list, &sig)));
    assert!(!db.exists());
}

#[test]
fn list_signed_by_an_untrusted_key_is_refused() {
    let (signer, verifier) = (Fixture::with_id("key-a"), Fixture::with_id("key-b"));
    let (list, sig) = signer.write_signed_list("l", &format!("sha256 {EICAR_SHA256} 90 X\n"));
    let db = verifier.dir.path().join("l.db");

    assert!(untrusted(verifier.import(&db, &list, &sig)));
    assert!(!db.exists());
}

#[test]
fn missing_signature_file_is_refused() {
    let f = Fixture::create();
    let list = f.dir.path().join("l.txt");
    std::fs::write(&list, format!("sha256 {EICAR_SHA256} 90 X\n")).unwrap();
    let db = f.dir.path().join("l.db");

    let result = f.import(&db, &list, &f.dir.path().join("absente.sig"));
    assert!(matches!(result.err(), Some(ImportError::Io(_))));
    assert!(!db.exists());
}

#[test]
fn garbage_signature_file_is_refused() {
    let f = Fixture::create();
    let (list, sig) = f.write_signed_list("l", &format!("sha256 {EICAR_SHA256} 90 X\n"));
    std::fs::write(&sig, "n'importe quoi").unwrap();
    let db = f.dir.path().join("l.db");

    assert!(untrusted(f.import(&db, &list, &sig)));
    assert!(!db.exists());
}
