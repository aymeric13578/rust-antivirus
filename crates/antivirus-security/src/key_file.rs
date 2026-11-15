use antivirus_application::ports::VerificationError;

use crate::ed25519::Ed25519Signer;
use crate::envelope::{decode_hex, encode_hex, malformed};

const PRIVATE_FORMAT: &str = "antivirus-key-v1";

/// Fichier de clé privée : `antivirus-key-v1 ed25519 <id> <graine hexa>`.
pub fn render_private_key(key_id: &str, seed: &[u8; 32]) -> String {
    format!("{PRIVATE_FORMAT} ed25519 {key_id} {}\n", encode_hex(seed))
}

/// Les messages d'erreur ne recopient jamais le contenu du fichier (la graine est secrète).
pub fn parse_private_key(text: &str) -> Result<Ed25519Signer, VerificationError> {
    let mut tokens = text.split_whitespace();
    let (Some(format), Some(algorithm), Some(id), Some(seed), None) = (
        tokens.next(),
        tokens.next(),
        tokens.next(),
        tokens.next(),
        tokens.next(),
    ) else {
        return Err(malformed("clé privée : quatre champs attendus"));
    };
    if format != PRIVATE_FORMAT || algorithm != "ed25519" {
        return Err(malformed("clé privée : format ou algorithme inconnus"));
    }
    let bytes =
        decode_hex(seed).ok_or_else(|| malformed("clé privée : graine non hexadécimale"))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| malformed("clé privée : la graine doit faire 32 octets"))?;
    Ed25519Signer::from_seed(id, seed)
}

#[cfg(test)]
mod tests {
    use antivirus_application::ports::SignatureDomain;

    use super::*;

    #[test]
    fn private_key_roundtrip() {
        let original = Ed25519Signer::from_seed("k1", [5; 32]).unwrap();
        let parsed = parse_private_key(&render_private_key("k1", &[5; 32])).unwrap();
        assert_eq!(parsed.key_id(), "k1");
        assert_eq!(parsed.public_key(), original.public_key());
    }

    #[test]
    fn parsed_key_signs_like_the_original() {
        let original = Ed25519Signer::from_seed("k1", [5; 32]).unwrap();
        let parsed = parse_private_key(&render_private_key("k1", &[5; 32])).unwrap();
        assert_eq!(
            parsed.sign(SignatureDomain::SignatureList, 1, b"x"),
            original.sign(SignatureDomain::SignatureList, 1, b"x")
        );
    }

    #[test]
    fn rejects_malformed_private_keys() {
        let short = format!("antivirus-key-v1 ed25519 k1 {}", "00".repeat(31));
        let extra = format!("antivirus-key-v1 ed25519 k1 {} x", "00".repeat(32));
        let esc = format!("antivirus-key-v1 ed25519 k\u{1b}1 {}", "00".repeat(32));
        let cases = [
            "",
            "garbage",
            "antivirus-key-v1 rsa k1 00",
            "antivirus-key-v1 ed25519 k1 zz",
            short.as_str(),
            extra.as_str(),
            esc.as_str(),
        ];
        for case in cases {
            assert!(parse_private_key(case).is_err(), "cas : {case:?}");
        }
    }

    #[test]
    fn errors_never_echo_the_seed() {
        let seed_hex = "ab".repeat(31);
        let err = parse_private_key(&format!("antivirus-key-v1 ed25519 k1 {seed_hex}"));
        assert!(!err.err().unwrap().to_string().contains(&seed_hex));
    }
}
