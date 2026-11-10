use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;

use antivirus_application::error::SignatureRepositoryError;

fn unavailable(msg: impl ToString) -> SignatureRepositoryError {
    SignatureRepositoryError::Unavailable(msg.to_string())
}

/// Crée le fichier avec les droits 0600 s'il n'existe pas (atomique : O_EXCL).
/// Un fichier existant est laissé tel quel ; un lien symbolique est refusé.
pub(super) fn create_private_if_missing(path: &Path) -> Result<(), SignatureRepositoryError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path).map_err(unavailable)?;
            if meta.file_type().is_symlink() {
                return Err(unavailable("la base ne peut pas être un lien symbolique"));
            }
            Ok(())
        }
        Err(e) => Err(unavailable(e)),
    }
}

/// Avertissement si la base peut être modifiée par le groupe ou d'autres utilisateurs.
#[cfg(unix)]
pub fn write_exposure(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let mode = fs::metadata(path).ok()?.mode() & 0o777;
    (mode & 0o022 != 0).then(|| {
        format!("droits {mode:03o} : base modifiable par le groupe ou d'autres utilisateurs")
    })
}

#[cfg(not(unix))]
pub fn write_exposure(_path: &Path) -> Option<String> {
    None
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use antivirus_domain::detection::ThreatScore;
    use antivirus_domain::file::{FileHash, HashAlgorithm};
    use antivirus_domain::signature::Signature;

    use super::*;
    use crate::repositories::SqliteSignatureRepository;

    fn sig() -> Signature {
        Signature::new(
            FileHash::from_digest(HashAlgorithm::Sha256, [1; 32]),
            "Test.A",
            ThreatScore::new(50).unwrap(),
        )
        .unwrap()
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn set_mode(path: &Path, m: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(m)).unwrap();
    }

    #[test]
    fn new_database_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        SqliteSignatureRepository::import(&db, [sig()]).unwrap();
        assert_eq!(mode(&db), 0o600);
    }

    #[test]
    fn existing_database_keeps_its_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        SqliteSignatureRepository::import(&db, [sig()]).unwrap();
        set_mode(&db, 0o644);
        SqliteSignatureRepository::import(&db, [sig()]).unwrap();
        assert_eq!(mode(&db), 0o644);
    }

    #[test]
    fn symlink_as_database_path_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.db");
        let link = dir.path().join("link.db");
        symlink(&target, &link).unwrap();

        let result = SqliteSignatureRepository::import(&link, [sig()]);
        assert!(matches!(
            result.err(),
            Some(SignatureRepositoryError::Unavailable(_))
        ));
        assert!(!target.exists());
    }

    #[test]
    fn exposure_is_reported_only_when_others_can_write() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f.db");
        fs::write(&file, b"x").unwrap();
        let cases = [
            (0o600, false),
            (0o644, false),
            (0o640, false),
            (0o620, true),
            (0o664, true),
            (0o666, true),
        ];
        for (m, expected) in cases {
            set_mode(&file, m);
            assert_eq!(write_exposure(&file).is_some(), expected, "mode {m:o}");
        }
    }

    #[test]
    fn exposure_of_a_missing_file_is_none() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(write_exposure(&dir.path().join("missing.db")), None);
    }
}
