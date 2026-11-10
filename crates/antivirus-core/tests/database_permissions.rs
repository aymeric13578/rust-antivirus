use std::os::unix::fs::PermissionsExt;

use antivirus_core::{init_signature_database, write_exposure};

#[test]
fn database_created_by_init_is_private() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sig.db");
    init_signature_database(&db).unwrap();

    assert_eq!(
        std::fs::metadata(&db).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(write_exposure(&db), None);
}
