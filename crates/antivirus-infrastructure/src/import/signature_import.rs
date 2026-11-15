use std::fs::File;
use std::io::Read;
use std::path::Path;

use antivirus_application::ports::ContentVerifier;

use super::{ImportError, MAX_INPUT_BYTES, RejectedLine};
use crate::repositories::SqliteSignatureRepository;

/// Un fichier `.sig` légitime fait moins de 512 octets : on n'en lit jamais plus de 1024.
const MAX_SIGNATURE_FILE_READ: u64 = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportReport {
    /// Signatures présentes en base après l'import (empreintes distinctes).
    pub signatures: usize,
    /// Identifiant de la clé qui a signé la liste.
    pub key_id: String,
    /// Nombre exact de lignes rejetées.
    pub rejected_count: u64,
    /// Détail des premiers rejets (plafonné).
    pub rejected: Vec<RejectedLine>,
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, ImportError> {
    let io = |e: std::io::Error| ImportError::Io(format!("{} : {e}", path.display()));
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(io)?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() as u64 > limit {
        return Err(ImportError::InputTooLarge { limit });
    }
    Ok(bytes)
}

/// Importe une liste SIGNÉE (voir ADR-013, ADR-015, ADR-016). Remplace le contenu de la base.
pub fn import_signature_file(
    database: &Path,
    list: &Path,
    signature: &Path,
    verifier: &dyn ContentVerifier,
) -> Result<ImportReport, ImportError> {
    let list_bytes = read_bounded(list, MAX_INPUT_BYTES)?;
    let signature_bytes = read_bounded(signature, MAX_SIGNATURE_FILE_READ)?;
    Ok(SqliteSignatureRepository::import_signed(
        database,
        &list_bytes,
        &signature_bytes,
        verifier,
    )?)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use antivirus_application::error::SignatureRepositoryError;
    use antivirus_application::ports::SignatureRepository;

    use super::*;
    use crate::test_support::{SumVerifier, hash, line};

    fn write_pair(dir: &Path, text: &str) -> (PathBuf, PathBuf) {
        let (list, sig) = (dir.join("list.txt"), dir.join("list.sig"));
        std::fs::write(&list, text).unwrap();
        std::fs::write(&sig, SumVerifier::sign(1, text.as_bytes())).unwrap();
        (list, sig)
    }

    fn import(db: &Path, list: &Path, sig: &Path) -> Result<ImportReport, ImportError> {
        import_signature_file(db, list, sig, &SumVerifier)
    }

    #[test]
    fn imports_thousands_of_lines_and_reports_rejections() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        let mut text = String::from("# liste de test\n");
        for i in 0..5000u32 {
            text.push_str(&line(i));
        }
        text.push_str("garbage\nsha256 abcd 50 Trop.Court\n");
        text.push_str(&format!("sha256 {:064x} 101 Score.Invalide\n", 1));
        let (list, sig) = write_pair(dir.path(), &text);

        let report = import(&db, &list, &sig).unwrap();
        assert_eq!((report.signatures, report.rejected_count), (5000, 3));
        assert_eq!(report.key_id, "test-key");
        let lines: Vec<u64> = report.rejected.iter().map(|r| r.line).collect();
        assert_eq!(lines, vec![5002, 5003, 5004]);

        let repo = crate::SqliteSignatureRepository::open(&db, &SumVerifier).unwrap();
        let found = repo.find_by_hash(&hash(4999)).unwrap().unwrap();
        assert_eq!(found.threat_name(), "Test.Threat4999");
        assert_eq!(repo.find_by_hash(&hash(5000)), Ok(None));
    }

    #[test]
    fn database_is_not_created_when_no_line_is_valid() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        let (list, sig) = write_pair(dir.path(), "garbage\n");
        assert!(import(&db, &list, &sig).is_err());
        assert!(!db.exists());
    }

    #[test]
    fn refuses_a_file_that_is_not_a_signature_database() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("garbage.db");
        std::fs::write(&db, vec![b'x'; 2048]).unwrap();
        let (list, sig) = write_pair(dir.path(), &line(1));
        assert!(matches!(
            import(&db, &list, &sig).err(),
            Some(ImportError::Database(_))
        ));
    }

    #[test]
    fn modified_list_is_refused_and_no_database_is_created() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        let (list, sig) = write_pair(dir.path(), &line(1));
        std::fs::write(&list, line(2)).unwrap();

        let result = import(&db, &list, &sig);
        assert!(matches!(
            result.err(),
            Some(ImportError::Database(SignatureRepositoryError::Untrusted(
                _
            )))
        ));
        assert!(!db.exists());
    }

    #[test]
    fn missing_list_file_is_an_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let (_, sig) = write_pair(dir.path(), &line(1));
        let result = import(
            &dir.path().join("sig.db"),
            &dir.path().join("nope.txt"),
            &sig,
        );
        assert!(matches!(result.err(), Some(ImportError::Io(_))));
    }

    #[test]
    fn missing_signature_file_is_an_io_error_and_nothing_is_created() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        let (list, _) = write_pair(dir.path(), &line(1));
        let result = import(&db, &list, &dir.path().join("none.sig"));
        assert!(matches!(result.err(), Some(ImportError::Io(_))));
        assert!(!db.exists());
    }

    #[test]
    fn oversized_signature_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (list, sig) = write_pair(dir.path(), &line(1));
        std::fs::write(&sig, vec![b'a'; 5000]).unwrap();
        let result = import(&dir.path().join("sig.db"), &list, &sig);
        assert!(matches!(
            result.err(),
            Some(ImportError::InputTooLarge { .. })
        ));
    }
}
