mod common;

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use antivirus_core::application::domain::file::{FileHash, HashAlgorithm};
use antivirus_core::application::error::SignatureRepositoryError;
use antivirus_core::application::ports::SignatureRepository;
use antivirus_core::{
    ImportError, load_signed_rules, load_signed_rules_with_state, open_signature_database,
};
use common::{EICAR_SHA256, Fixture};

const RULES: &str = r#"rule R { strings: $a = "x" condition: $a }"#;

fn list_text(name: &str) -> String {
    format!("sha256 {EICAR_SHA256} 90 {name}\n")
}

fn untrusted<T>(result: Result<T, ImportError>) -> bool {
    matches!(
        result.err(),
        Some(ImportError::Database(SignatureRepositoryError::Untrusted(
            _
        )))
    )
}

fn threat_name(f: &Fixture, db: &Path) -> String {
    let opened = open_signature_database(db, &*f.verifier()).unwrap();
    let hash = FileHash::from_hex(HashAlgorithm::Sha256, EICAR_SHA256).unwrap();
    opened
        .repository
        .find_by_hash(&hash)
        .unwrap()
        .unwrap()
        .threat_name()
        .to_string()
}

// ---------- séparation de domaine ----------

#[test]
fn a_list_signature_is_not_accepted_for_rules() {
    let f = Fixture::create();
    let (rules, sig) = f.write_signed_list("r", RULES);
    let err = load_signed_rules(&rules, &sig, &*f.verifier())
        .err()
        .unwrap();
    assert!(err.to_string().contains("invalide"), "{err}");
}

#[test]
fn a_rules_signature_is_not_accepted_for_a_signature_list() {
    let f = Fixture::create();
    let (list, sig) = f.write_signed_rules("l", &list_text("X"));
    let db = f.dir.path().join("s.db");
    assert!(untrusted(f.import(&db, &list, &sig)));
    assert!(!db.exists());
}

// ---------- anti-rollback de la base ----------

#[test]
fn an_older_signed_list_cannot_replace_a_newer_one() {
    let f = Fixture::create();
    let db = f.dir.path().join("s.db");
    let (l1, s1) = f.write_signed_list_v("old", &list_text("Old"), 1);
    let (l2, s2) = f.write_signed_list_v("new", &list_text("New"), 2);
    let (l3, s3) = f.write_signed_list_v("newer", &list_text("Newer"), 3);

    f.import(&db, &l2, &s2).unwrap();
    assert!(untrusted(f.import(&db, &l1, &s1)));
    assert_eq!(threat_name(&f, &db), "New");

    f.import(&db, &l2, &s2).unwrap(); // même version : acceptée
    f.import(&db, &l3, &s3).unwrap();
    assert_eq!(threat_name(&f, &db), "Newer");
}

// ---------- anti-rollback des règles ----------

fn state_in(f: &Fixture) -> std::path::PathBuf {
    f.dir.path().join("rules.state")
}

#[test]
fn the_first_load_creates_a_private_state_file() {
    let f = Fixture::create();
    let (rules, sig) = f.write_signed_rules_v("r3", RULES, 3);
    load_signed_rules_with_state(&rules, &sig, &state_in(&f), &*f.verifier()).unwrap();
    assert_eq!(
        std::fs::read_to_string(state_in(&f)).unwrap(),
        "antivirus-state-v1 3\n"
    );
    assert_eq!(
        std::fs::metadata(state_in(&f))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn an_older_rules_version_is_refused_and_the_state_is_kept() {
    let f = Fixture::create();
    let (new, new_sig) = f.write_signed_rules_v("r5", RULES, 5);
    let (old, old_sig) = f.write_signed_rules_v("r4", RULES, 4);
    let state = state_in(&f);
    load_signed_rules_with_state(&new, &new_sig, &state, &*f.verifier()).unwrap();

    let err = load_signed_rules_with_state(&old, &old_sig, &state, &*f.verifier())
        .err()
        .unwrap();
    assert!(err.to_string().contains("retour en arrière"), "{err}");
    assert_eq!(
        std::fs::read_to_string(&state).unwrap(),
        "antivirus-state-v1 5\n"
    );
}

#[test]
fn the_same_version_can_be_reloaded_and_a_newer_one_updates_the_state() {
    let f = Fixture::create();
    let (r5, s5) = f.write_signed_rules_v("r5", RULES, 5);
    let (r6, s6) = f.write_signed_rules_v("r6", RULES, 6);
    let state = state_in(&f);
    for _ in 0..2 {
        load_signed_rules_with_state(&r5, &s5, &state, &*f.verifier()).unwrap();
    }
    load_signed_rules_with_state(&r6, &s6, &state, &*f.verifier()).unwrap();
    assert_eq!(
        std::fs::read_to_string(&state).unwrap(),
        "antivirus-state-v1 6\n"
    );
}

#[test]
fn refused_rules_never_write_the_state() {
    let f = Fixture::create();
    let (rules, sig) = f.write_signed_rules_v("r", RULES, 9);
    std::fs::write(&rules, format!("{RULES}\n// altéré")).unwrap();
    assert!(load_signed_rules_with_state(&rules, &sig, &state_in(&f), &*f.verifier()).is_err());
    assert!(!state_in(&f).exists());
}

#[test]
fn a_corrupt_or_symlinked_state_is_refused() {
    let f = Fixture::create();
    let (rules, sig) = f.write_signed_rules("r", RULES);
    let state = state_in(&f);

    std::fs::write(&state, "garbage").unwrap();
    assert!(load_signed_rules_with_state(&rules, &sig, &state, &*f.verifier()).is_err());
    std::fs::write(&state, "antivirus-state-v1 0\n").unwrap();
    assert!(load_signed_rules_with_state(&rules, &sig, &state, &*f.verifier()).is_err());

    std::fs::remove_file(&state).unwrap();
    let target = f.dir.path().join("target.state");
    std::fs::write(&target, "antivirus-state-v1 1\n").unwrap();
    symlink(&target, &state).unwrap();
    assert!(load_signed_rules_with_state(&rules, &sig, &state, &*f.verifier()).is_err());
}
