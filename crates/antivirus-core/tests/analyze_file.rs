use std::os::unix::fs::symlink;

use antivirus_core::application::commands::AnalyzeFileCommand;
use antivirus_core::application::domain::detection::DetectionVerdict;
use antivirus_core::application::domain::file::FileType;
use antivirus_core::application::error::{AnalysisError, FileAccessError};
use antivirus_core::default_analyzer;

fn command(path: &std::path::Path) -> AnalyzeFileCommand {
    AnalyzeFileCommand {
        path: path.to_path_buf(),
    }
}

#[test]
fn eicar_file_is_detected() {
    // Fabriqué à l'exécution, en deux morceaux, pour ne pas être signalé dans le dépôt.
    let eicar = concat!(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    );
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("eicar.txt");
    std::fs::write(&file, eicar).unwrap();

    let analysis = default_analyzer().execute(command(&file)).unwrap();
    assert!(matches!(
        analysis.verdict,
        DetectionVerdict::Detected { ref threat_name, .. } if threat_name == "Test.EICAR"
    ));
}

#[test]
fn ordinary_file_is_not_detected() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("hello.txt");
    std::fs::write(&file, b"hello").unwrap();

    let analysis = default_analyzer().execute(command(&file)).unwrap();
    assert_eq!(analysis.verdict, DetectionVerdict::NotDetected);
    assert_eq!(analysis.file_type, FileType::Unknown);
    assert_eq!(
        analysis.digests.sha256.to_hex(),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
}

#[test]
fn file_type_comes_from_content_not_extension() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("innocent.txt");
    std::fs::write(&file, b"\x7fELF\x02\x01\x01\x00").unwrap();

    let analysis = default_analyzer().execute(command(&file)).unwrap();
    assert_eq!(analysis.file_type, FileType::Elf);
}

#[test]
fn symlink_is_refused_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("t.bin");
    let link = dir.path().join("l.bin");
    std::fs::write(&target, b"x").unwrap();
    symlink(&target, &link).unwrap();

    assert_eq!(
        default_analyzer().execute(command(&link)).err(),
        Some(AnalysisError::Access(FileAccessError::SymbolicLink))
    );
}
