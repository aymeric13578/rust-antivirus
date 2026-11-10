use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use super::ImportError;
use super::signature_list::{RejectedLine, parse_signature_list};
use crate::repositories::SqliteSignatureRepository;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportReport {
    /// Lignes valides écrites en base.
    pub imported: usize,
    /// Nombre exact de lignes rejetées.
    pub rejected_count: u64,
    /// Détail des premiers rejets (plafonné).
    pub rejected: Vec<RejectedLine>,
}

/// Importe une liste de signatures dans une base SQLite (voir ADR-013).
pub fn import_signature_file(database: &Path, list: &Path) -> Result<ImportReport, ImportError> {
    let file =
        File::open(list).map_err(|e| ImportError::Io(format!("{} : {e}", list.display())))?;
    let parsed = parse_signature_list(BufReader::new(file))?;

    let imported = if parsed.signatures.is_empty() {
        0
    } else {
        SqliteSignatureRepository::import(database, parsed.signatures)?
    };
    Ok(ImportReport {
        imported,
        rejected_count: parsed.rejected_count,
        rejected: parsed.rejected,
    })
}

#[cfg(test)]
mod tests {
    use antivirus_application::ports::SignatureRepository;
    use antivirus_domain::file::{FileHash, HashAlgorithm};

    use super::*;

    fn hash(i: u32) -> FileHash {
        FileHash::from_hex(HashAlgorithm::Sha256, &format!("{i:064x}")).unwrap()
    }

    #[test]
    fn imports_thousands_of_lines_and_reports_rejections() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("list.txt");
        let db = dir.path().join("sig.db");

        let mut text = String::from("# liste de test\n");
        for i in 0..5000u32 {
            text.push_str(&format!("sha256 {i:064x} 80 Test.Threat{i}\n"));
        }
        text.push_str("garbage\n");
        text.push_str("sha256 abcd 50 Trop.Court\n");
        text.push_str(&format!("sha256 {:064x} 101 Score.Invalide\n", 1));
        std::fs::write(&list, text).unwrap();

        let report = import_signature_file(&db, &list).unwrap();
        assert_eq!(report.imported, 5000);
        assert_eq!(report.rejected_count, 3);
        let lines: Vec<u64> = report.rejected.iter().map(|r| r.line).collect();
        assert_eq!(lines, vec![5002, 5003, 5004]);

        let repo = SqliteSignatureRepository::open(&db).unwrap();
        let found = repo.find_by_hash(&hash(4999)).unwrap().unwrap();
        assert_eq!(found.threat_name(), "Test.Threat4999");
        assert_eq!(repo.find_by_hash(&hash(5000)), Ok(None));
    }

    #[test]
    fn database_is_not_created_when_no_line_is_valid() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("list.txt");
        let db = dir.path().join("sig.db");
        std::fs::write(&list, "garbage\n").unwrap();

        let report = import_signature_file(&db, &list).unwrap();
        assert_eq!(report.imported, 0);
        assert_eq!(report.rejected_count, 1);
        assert!(!db.exists());
    }

    #[test]
    fn refuses_a_database_that_is_not_a_signature_database() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("list.txt");
        let db = dir.path().join("garbage.db");
        std::fs::write(&list, format!("sha256 {:064x} 50 Test.A\n", 1)).unwrap();
        std::fs::write(&db, vec![b'x'; 2048]).unwrap();

        let result = import_signature_file(&db, &list);
        assert!(matches!(result.err(), Some(ImportError::Database(_))));
    }

    #[test]
    fn last_line_wins_for_a_duplicate_hash() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("list.txt");
        let db = dir.path().join("sig.db");
        let text = format!(
            "sha256 {0:064x} 50 Old.Name\nsha256 {0:064x} 60 New.Name\n",
            7
        );
        std::fs::write(&list, text).unwrap();

        assert_eq!(import_signature_file(&db, &list).unwrap().imported, 2);
        let repo = SqliteSignatureRepository::open(&db).unwrap();
        let found = repo.find_by_hash(&hash(7)).unwrap().unwrap();
        assert_eq!(found.threat_name(), "New.Name");
        assert_eq!(found.score().value(), 60);
    }

    #[test]
    fn missing_list_file_is_an_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        let result = import_signature_file(&db, &dir.path().join("nope.txt"));
        assert!(matches!(result.err(), Some(ImportError::Io(_))));
        assert!(!db.exists());
    }
}
