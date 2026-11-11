mod common;

use std::os::unix::fs::PermissionsExt;

use antivirus_core::write_exposure;
use common::{EICAR_SHA256, Fixture};

#[test]
fn database_created_by_import_is_private() {
    let f = Fixture::create();
    let db = f.signed_database("l", &format!("sha256 {EICAR_SHA256} 90 X\n"));

    assert_eq!(
        std::fs::metadata(&db).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(write_exposure(&db), None);
}
