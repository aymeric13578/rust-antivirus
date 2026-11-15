use std::collections::HashMap;

use antivirus_application::ports::{
    ContentVerifier, SignatureDomain, VerificationError, VerifiedSignature,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::envelope::{self, is_valid_key_id, malformed, signed_message};

const ALGORITHM: &str = "ed25519";

/// Clé publique de confiance, identifiée par un nom (ex. `prod-2026`).
#[derive(Debug, Clone)]
pub struct TrustedKey {
    id: String,
    key: VerifyingKey,
}

impl TrustedKey {
    pub fn new(id: impl Into<String>, public_key: [u8; 32]) -> Result<Self, VerificationError> {
        let id = id.into();
        if !is_valid_key_id(&id) {
            return Err(malformed("identifiant de clé invalide"));
        }
        let key = VerifyingKey::from_bytes(&public_key)
            .map_err(|_| malformed("clé publique invalide"))?;
        Ok(Self { id, key })
    }
}

/// Vérifieur Ed25519 : le TrustStore est injecté par la composition root.
#[derive(Debug, Clone)]
pub struct Ed25519Verifier {
    keys: HashMap<String, VerifyingKey>,
}

impl Ed25519Verifier {
    /// Refuse deux clés portant le même identifiant.
    pub fn new(keys: impl IntoIterator<Item = TrustedKey>) -> Result<Self, VerificationError> {
        let mut map = HashMap::new();
        for trusted in keys {
            if map.insert(trusted.id, trusted.key).is_some() {
                return Err(malformed("identifiant de clé en double dans le TrustStore"));
            }
        }
        Ok(Self { keys: map })
    }
}

impl ContentVerifier for Ed25519Verifier {
    fn verify(
        &self,
        domain: SignatureDomain,
        content: &[u8],
        signature_file: &[u8],
    ) -> Result<VerifiedSignature, VerificationError> {
        let envelope = envelope::parse(signature_file)?;
        if envelope.algorithm != ALGORITHM {
            return Err(VerificationError::UnsupportedAlgorithm(format!(
                "{:?}",
                envelope.algorithm
            )));
        }
        let key = self
            .keys
            .get(&envelope.key_id)
            .ok_or_else(|| VerificationError::UnknownKey(format!("{:?}", envelope.key_id)))?;
        let bytes: [u8; 64] = envelope
            .signature
            .try_into()
            .map_err(|_| malformed("la signature doit faire 64 octets"))?;

        key.verify_strict(
            &signed_message(domain, envelope.version, content),
            &Signature::from_bytes(&bytes),
        )
        .map_err(|_| VerificationError::InvalidSignature)?;
        Ok(VerifiedSignature {
            key_id: envelope.key_id,
            version: envelope.version,
        })
    }
}

/// Signataire Ed25519 (outil de signature et tests). Pas de `Debug` : ne jamais
/// risquer d'afficher une clé privée.
pub struct Ed25519Signer {
    key_id: String,
    key: SigningKey,
}

impl Ed25519Signer {
    pub fn from_seed(key_id: impl Into<String>, seed: [u8; 32]) -> Result<Self, VerificationError> {
        let key_id = key_id.into();
        if !is_valid_key_id(&key_id) {
            return Err(malformed("identifiant de clé invalide"));
        }
        Ok(Self {
            key_id,
            key: SigningKey::from_bytes(&seed),
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Produit le contenu du fichier `.sig` pour ce domaine, cette version et ce contenu.
    /// Une version 0 produit un fichier que le vérifieur refusera.
    pub fn sign(&self, domain: SignatureDomain, version: u64, content: &[u8]) -> String {
        let signature = self.key.sign(&signed_message(domain, version, content));
        envelope::render(ALGORITHM, &self.key_id, version, &signature.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: SignatureDomain = SignatureDomain::SignatureList;
    const RULES: SignatureDomain = SignatureDomain::RuleSet;

    fn signer(id: &str, seed: u8) -> Ed25519Signer {
        Ed25519Signer::from_seed(id, [seed; 32]).unwrap()
    }

    fn trust(s: &Ed25519Signer) -> TrustedKey {
        TrustedKey::new(s.key_id(), s.public_key()).unwrap()
    }

    fn verifier_for(s: &Ed25519Signer) -> Ed25519Verifier {
        Ed25519Verifier::new([trust(s)]).unwrap()
    }

    fn is_malformed<T>(r: Result<T, VerificationError>) -> bool {
        matches!(r.err(), Some(VerificationError::Malformed(_)))
    }

    #[test]
    fn accepts_a_valid_signature_and_reports_key_and_version() {
        let s = signer("k1", 1);
        let result =
            verifier_for(&s).verify(LIST, b"ma liste", s.sign(LIST, 7, b"ma liste").as_bytes());
        assert_eq!(
            result,
            Ok(VerifiedSignature {
                key_id: "k1".into(),
                version: 7
            })
        );
    }

    #[test]
    fn accepts_empty_content() {
        let s = signer("k1", 1);
        assert!(
            verifier_for(&s)
                .verify(LIST, b"", s.sign(LIST, 1, b"").as_bytes())
                .is_ok()
        );
    }

    #[test]
    fn rejects_content_modified_by_one_byte() {
        let s = signer("k1", 1);
        let sig = s.sign(LIST, 1, b"liste");
        assert_eq!(
            verifier_for(&s).verify(LIST, b"listf", sig.as_bytes()),
            Err(VerificationError::InvalidSignature)
        );
    }

    #[test]
    fn a_signature_for_one_domain_is_refused_in_the_other() {
        let s = signer("k1", 1);
        let v = verifier_for(&s);
        assert_eq!(
            v.verify(RULES, b"x", s.sign(LIST, 1, b"x").as_bytes()),
            Err(VerificationError::InvalidSignature)
        );
        assert_eq!(
            v.verify(LIST, b"x", s.sign(RULES, 1, b"x").as_bytes()),
            Err(VerificationError::InvalidSignature)
        );
        assert!(
            v.verify(RULES, b"x", s.sign(RULES, 1, b"x").as_bytes())
                .is_ok()
        );
    }

    #[test]
    fn the_version_is_signed_so_it_cannot_be_changed() {
        let s = signer("k1", 1);
        let file = s.sign(LIST, 1, b"x");
        let signature = envelope::parse(file.as_bytes()).unwrap().signature;
        let replayed = envelope::render(ALGORITHM, "k1", 2, &signature);
        assert_eq!(
            verifier_for(&s).verify(LIST, b"x", replayed.as_bytes()),
            Err(VerificationError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_a_modified_signature() {
        let s = signer("k1", 1);
        let mut bytes = s.sign(LIST, 1, b"liste").into_bytes();
        let i = bytes.len() - 2; // dernier chiffre hexa, avant le retour à la ligne
        bytes[i] = if bytes[i] == b'0' { b'1' } else { b'0' };
        assert_eq!(
            verifier_for(&s).verify(LIST, b"liste", &bytes),
            Err(VerificationError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_an_unknown_key() {
        let signing = signer("k1", 1);
        let trusted = signer("autre", 1);
        let result =
            verifier_for(&trusted).verify(LIST, b"x", signing.sign(LIST, 1, b"x").as_bytes());
        assert!(matches!(result, Err(VerificationError::UnknownKey(_))));
    }

    #[test]
    fn rejects_same_key_id_with_a_different_key() {
        let signing = signer("k1", 1);
        let impostor = signer("k1", 2);
        assert_eq!(
            verifier_for(&impostor).verify(LIST, b"x", signing.sign(LIST, 1, b"x").as_bytes()),
            Err(VerificationError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_an_unsupported_algorithm() {
        let v = verifier_for(&signer("k1", 1));
        let file = format!("antivirus-sig-v2 rsa k1 1 {}\n", "00".repeat(64));
        assert!(matches!(
            v.verify(LIST, b"x", file.as_bytes()),
            Err(VerificationError::UnsupportedAlgorithm(_))
        ));
    }

    #[test]
    fn rejects_malformed_signature_files() {
        let v = verifier_for(&signer("k1", 1));
        let long = vec![b'a'; 600];
        let bad_hex = b"antivirus-sig-v2 ed25519 k1 1 zz\n".to_vec();
        let short = format!("antivirus-sig-v2 ed25519 k1 1 {}\n", "00".repeat(32)).into_bytes();
        let two_lines =
            format!("antivirus-sig-v2 ed25519 k1 1 {}\nautre\n", "00".repeat(64)).into_bytes();
        let v1 = format!("antivirus-sig-v1 ed25519 k1 {}\n", "00".repeat(64)).into_bytes();
        let cases: Vec<&[u8]> = vec![
            b"",
            b"garbage",
            &long,
            b"v9 ed25519 k1 1 00\n",
            &bad_hex,
            &short,
            &two_lines,
            &v1,
            b"\xff\xfe",
        ];
        for case in cases {
            assert!(is_malformed(v.verify(LIST, b"x", case)), "cas : {case:?}");
        }
    }

    #[test]
    fn signature_over_raw_content_is_not_accepted() {
        // Une signature produite sans le préfixe de domaine ne doit pas passer.
        let raw = SigningKey::from_bytes(&[1; 32]).sign(b"liste");
        let forged = envelope::render(ALGORITHM, "k1", 1, &raw.to_bytes());
        let s = signer("k1", 1);
        assert_eq!(
            verifier_for(&s).verify(LIST, b"liste", forged.as_bytes()),
            Err(VerificationError::InvalidSignature)
        );
        assert!(
            verifier_for(&s)
                .verify(LIST, b"liste", s.sign(LIST, 1, b"liste").as_bytes())
                .is_ok()
        );
    }

    #[test]
    fn tolerates_a_missing_or_crlf_line_ending() {
        let s = signer("k1", 1);
        let v = verifier_for(&s);
        let sig = s.sign(LIST, 1, b"x");
        let bare = sig.trim_end();
        assert!(v.verify(LIST, b"x", bare.as_bytes()).is_ok());
        assert!(
            v.verify(LIST, b"x", format!("{bare}\r\n").as_bytes())
                .is_ok()
        );
    }

    #[test]
    fn invalid_key_ids_are_rejected_and_never_echoed() {
        assert!(is_malformed(Ed25519Signer::from_seed(
            "id invalide",
            [1; 32]
        )));
        assert!(is_malformed(TrustedKey::new("", [1; 32])));

        let v = verifier_for(&signer("k1", 1));
        let file = format!("antivirus-sig-v2 ed25519 k\u{1b}1 1 {}\n", "00".repeat(64));
        let err = v.verify(LIST, b"x", file.as_bytes()).err().unwrap();
        assert!(matches!(err, VerificationError::Malformed(_)));
        assert!(!err.to_string().contains('\u{1b}'));
    }

    #[test]
    fn duplicate_key_ids_are_refused() {
        let a = signer("k1", 1);
        let b = signer("k1", 2);
        assert!(is_malformed(Ed25519Verifier::new([trust(&a), trust(&b)])));
    }

    #[test]
    fn key_rotation_old_and_new_keys_both_verify() {
        let old = signer("prod-2025", 1);
        let new = signer("prod-2026", 2);
        let v = Ed25519Verifier::new([trust(&old), trust(&new)]).unwrap();
        assert_eq!(
            v.verify(LIST, b"x", old.sign(LIST, 1, b"x").as_bytes())
                .unwrap()
                .key_id,
            "prod-2025"
        );
        assert_eq!(
            v.verify(LIST, b"x", new.sign(LIST, 1, b"x").as_bytes())
                .unwrap()
                .key_id,
            "prod-2026"
        );
    }
}
