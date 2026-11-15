use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use antivirus_core::application::ports::SignatureDomain;
use antivirus_core::{build_verifier, generate_key_pair, sign_list_file, sign_rules_file};

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn private_key_is_0600_and_public_key_is_not_writable_by_others() {
    let dir = tempfile::tempdir().unwrap();
    let (private, public) = (dir.path().join("p.key"), dir.path().join("p.pub"));
    generate_key_pair("k1", &private, &public).unwrap();
    assert_eq!(mode(&private), 0o600);
    assert_eq!(mode(&public) & 0o022, 0);
}

#[test]
fn existing_files_are_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let (private, public) = (dir.path().join("p.key"), dir.path().join("p.pub"));
    generate_key_pair("k1", &private, &public).unwrap();
    let before = std::fs::read_to_string(&private).unwrap();

    assert!(generate_key_pair("k1", &private, &public).is_err());
    assert_eq!(std::fs::read_to_string(&private).unwrap(), before);
}

#[test]
fn two_generated_keys_are_different() {
    let dir = tempfile::tempdir().unwrap();
    let (p1, p2) = (dir.path().join("a.key"), dir.path().join("b.key"));
    generate_key_pair("k1", &p1, &dir.path().join("a.pub")).unwrap();
    generate_key_pair("k1", &p2, &dir.path().join("b.pub")).unwrap();
    assert_ne!(std::fs::read(&p1).unwrap(), std::fs::read(&p2).unwrap());
}

#[test]
fn public_file_works_as_a_trust_file_and_the_version_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let (private, public) = (dir.path().join("p.key"), dir.path().join("p.pub"));
    let (list, sig) = (dir.path().join("l.txt"), dir.path().join("l.sig"));
    generate_key_pair("k1", &private, &public).unwrap();
    std::fs::write(&list, b"contenu").unwrap();

    assert_eq!(sign_list_file(&private, &list, &sig, 3).unwrap(), "k1");
    let verifier = build_verifier(Some(public.as_path())).unwrap();
    let sig_bytes = std::fs::read(&sig).unwrap();
    let verified = verifier
        .verify(SignatureDomain::SignatureList, b"contenu", &sig_bytes)
        .unwrap();
    assert_eq!((verified.key_id.as_str(), verified.version), ("k1", 3));
    assert!(
        verifier
            .verify(SignatureDomain::SignatureList, b"contenu.", &sig_bytes)
            .is_err()
    );
    assert!(
        verifier
            .verify(SignatureDomain::RuleSet, b"contenu", &sig_bytes)
            .is_err()
    );
}

#[test]
fn rules_and_lists_are_signed_in_different_domains() {
    let dir = tempfile::tempdir().unwrap();
    let (private, public) = (dir.path().join("p.key"), dir.path().join("p.pub"));
    let (file, sig) = (dir.path().join("f.txt"), dir.path().join("f.sig"));
    generate_key_pair("k1", &private, &public).unwrap();
    std::fs::write(&file, b"contenu").unwrap();
    sign_rules_file(&private, &file, &sig, 1).unwrap();

    let verifier = build_verifier(Some(public.as_path())).unwrap();
    let sig_bytes = std::fs::read(&sig).unwrap();
    assert!(
        verifier
            .verify(SignatureDomain::RuleSet, b"contenu", &sig_bytes)
            .is_ok()
    );
    assert!(
        verifier
            .verify(SignatureDomain::SignatureList, b"contenu", &sig_bytes)
            .is_err()
    );
}

#[test]
fn version_zero_is_refused_and_creates_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let (private, public) = (dir.path().join("p.key"), dir.path().join("p.pub"));
    let (list, sig) = (dir.path().join("l.txt"), dir.path().join("l.sig"));
    generate_key_pair("k1", &private, &public).unwrap();
    std::fs::write(&list, b"x").unwrap();
    assert!(sign_list_file(&private, &list, &sig, 0).is_err());
    assert!(!sig.exists());
}

#[test]
fn invalid_key_id_creates_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let (private, public) = (dir.path().join("p.key"), dir.path().join("p.pub"));
    assert!(generate_key_pair("id invalide", &private, &public).is_err());
    assert!(!private.exists() && !public.exists());
}

#[test]
fn signature_file_is_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let (private, public) = (dir.path().join("p.key"), dir.path().join("p.pub"));
    let (list, sig) = (dir.path().join("l.txt"), dir.path().join("l.sig"));
    generate_key_pair("k1", &private, &public).unwrap();
    std::fs::write(&list, b"x").unwrap();
    std::fs::write(&sig, b"existant").unwrap();

    assert!(sign_list_file(&private, &list, &sig, 1).is_err());
    assert_eq!(std::fs::read(&sig).unwrap(), b"existant");
}

#[test]
fn garbage_private_key_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let (private, list) = (dir.path().join("p.key"), dir.path().join("l.txt"));
    std::fs::write(&private, "pas une clé").unwrap();
    std::fs::write(&list, b"x").unwrap();
    assert!(sign_list_file(&private, &list, &dir.path().join("l.sig"), 1).is_err());
}

// Valide tant qu'AUCUNE clé n'est embarquée : à adapter le jour où la clé de production l'est.
#[test]
fn verifier_without_any_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("trust.txt");
    std::fs::write(&empty, "# vide\n").unwrap();
    assert!(build_verifier(None).is_err());
    assert!(build_verifier(Some(empty.as_path())).is_err());
}

#[test]
fn malformed_trust_file_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let trust = dir.path().join("trust.txt");
    std::fs::write(&trust, "pas une clé\n").unwrap();
    assert!(build_verifier(Some(trust.as_path())).is_err());
}
