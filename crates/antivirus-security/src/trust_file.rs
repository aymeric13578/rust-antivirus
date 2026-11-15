use antivirus_application::ports::VerificationError;

use crate::ed25519::TrustedKey;
use crate::envelope::{decode_hex, encode_hex};

fn bad(line: usize, msg: &str) -> VerificationError {
    VerificationError::Malformed(format!("fichier de confiance, ligne {line} : {msg}"))
}

/// Ligne de fichier de confiance : `<id> <clé publique hexa>`.
pub fn render_public_key(key_id: &str, public_key: &[u8; 32]) -> String {
    format!("{key_id} {}\n", encode_hex(public_key))
}

/// Une clé par ligne ; lignes vides et `#` ignorées. Le contenu des lignes
/// invalides n'est jamais recopié dans l'erreur (seulement le numéro).
pub fn parse_trust_file(text: &str) -> Result<Vec<TrustedKey>, VerificationError> {
    let mut keys = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let (Some(id), Some(hex), None) = (tokens.next(), tokens.next(), tokens.next()) else {
            return Err(bad(
                number,
                "deux champs attendus (identifiant, clé publique hexa)",
            ));
        };
        let bytes = decode_hex(hex).ok_or_else(|| bad(number, "clé non hexadécimale"))?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| bad(number, "la clé publique doit faire 32 octets"))?;
        keys.push(
            TrustedKey::new(id, key).map_err(|_| bad(number, "identifiant ou clé invalide"))?,
        );
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use antivirus_application::ports::ContentVerifier;

    use antivirus_application::ports::SignatureDomain;

    use super::*;
    use crate::ed25519::{Ed25519Signer, Ed25519Verifier};

    fn signer(id: &str, seed: u8) -> Ed25519Signer {
        Ed25519Signer::from_seed(id, [seed; 32]).unwrap()
    }

    #[test]
    fn parses_keys_ignores_comments_and_builds_a_working_verifier() {
        let (a, b) = (signer("k1", 1), signer("k2", 2));
        let text = format!(
            "# clés de confiance\n\n{}{}",
            render_public_key("k1", &a.public_key()),
            render_public_key("k2", &b.public_key())
        );
        let keys = parse_trust_file(&text).unwrap();
        assert_eq!(keys.len(), 2);
        let verifier = Ed25519Verifier::new(keys).unwrap();
        assert!(
            verifier
                .verify(
                    SignatureDomain::SignatureList,
                    b"x",
                    a.sign(SignatureDomain::SignatureList, 1, b"x").as_bytes()
                )
                .is_ok()
        );
        assert!(
            verifier
                .verify(
                    SignatureDomain::SignatureList,
                    b"x",
                    b.sign(SignatureDomain::SignatureList, 1, b"x").as_bytes()
                )
                .is_ok()
        );
    }

    #[test]
    fn rejects_bad_lines_without_echoing_them() {
        let pk = signer("k1", 1).public_key();
        let short = format!("k1 {}", "00".repeat(31));
        let extra = format!("k1 {} extra", encode_hex(&pk));
        let esc = format!("k\u{1b}1 {}", encode_hex(&pk));
        for case in [
            "seul",
            "k1 zz",
            short.as_str(),
            extra.as_str(),
            esc.as_str(),
        ] {
            let err = parse_trust_file(case).expect_err(case);
            assert!(!err.to_string().contains('\u{1b}'));
        }
    }

    #[test]
    fn error_reports_the_line_number() {
        let err = parse_trust_file("# commentaire\nn'importe quoi\n")
            .err()
            .unwrap();
        assert!(err.to_string().contains("ligne 2"));
    }

    #[test]
    fn empty_file_gives_no_keys() {
        assert!(parse_trust_file("# rien\n\n").unwrap().is_empty());
    }

    #[test]
    fn crlf_line_endings_are_accepted() {
        let pk = signer("k1", 1).public_key();
        let text = format!("k1 {}\r\n", encode_hex(&pk));
        assert_eq!(parse_trust_file(&text).unwrap().len(), 1);
    }
}
