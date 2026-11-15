use antivirus_application::ports::{SignatureDomain, VerificationError};

pub(crate) const FORMAT: &str = "antivirus-sig-v2";
const LEGACY_FORMAT: &str = "antivirus-sig-v1";
pub(crate) const MAX_SIGNATURE_FILE_LEN: usize = 512;
pub(crate) const MAX_KEY_ID_LEN: usize = 64;

/// Préfixe du message signé (séparation de domaine, voir ADR-032).
const MESSAGE_PREFIX: &[u8] = b"antivirus-signed-v2\0";

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Envelope {
    pub algorithm: String,
    pub key_id: String,
    pub version: u64,
    pub signature: Vec<u8>,
}

pub(crate) fn malformed(msg: &str) -> VerificationError {
    VerificationError::Malformed(msg.to_string())
}

pub(crate) fn is_valid_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_KEY_ID_LEN
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Octets réellement signés : préfixe, domaine, version (taille fixe), puis contenu.
pub(crate) fn signed_message(domain: SignatureDomain, version: u64, content: &[u8]) -> Vec<u8> {
    let label = domain.label().as_bytes();
    let mut message = Vec::with_capacity(MESSAGE_PREFIX.len() + label.len() + 9 + content.len());
    message.extend_from_slice(MESSAGE_PREFIX);
    message.extend_from_slice(label);
    message.push(0);
    message.extend_from_slice(&version.to_be_bytes());
    message.extend_from_slice(content);
    message
}

pub(crate) fn render(algorithm: &str, key_id: &str, version: u64, signature: &[u8]) -> String {
    format!(
        "{FORMAT} {algorithm} {key_id} {version} {}\n",
        encode_hex(signature)
    )
}

/// Les messages d'erreur ne recopient jamais le contenu du fichier.
pub(crate) fn parse(bytes: &[u8]) -> Result<Envelope, VerificationError> {
    if bytes.len() > MAX_SIGNATURE_FILE_LEN {
        return Err(malformed("fichier de signature trop long"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| malformed("UTF-8 invalide"))?;
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if line.contains(['\n', '\r']) {
        return Err(malformed("une seule ligne attendue"));
    }

    let mut tokens = line.split_whitespace();
    let first = tokens.next();
    if first == Some(LEGACY_FORMAT) {
        return Err(malformed("ancien format v1 : re-signez avec une version"));
    }
    let (Some(format), Some(algorithm), Some(key_id), Some(version), Some(signature), None) = (
        first,
        tokens.next(),
        tokens.next(),
        tokens.next(),
        tokens.next(),
        tokens.next(),
    ) else {
        return Err(malformed("cinq champs attendus"));
    };
    if format != FORMAT {
        return Err(malformed("format ou version inconnus"));
    }
    if !is_valid_key_id(key_id) {
        return Err(malformed("identifiant de clé invalide"));
    }
    if version.len() > 20 || !version.bytes().all(|b| b.is_ascii_digit()) {
        return Err(malformed("version invalide"));
    }
    let version: u64 = version.parse().map_err(|_| malformed("version invalide"))?;
    if version == 0 {
        return Err(malformed("la version doit être >= 1"));
    }
    let signature = decode_hex(signature).ok_or_else(|| malformed("signature non hexadécimale"))?;
    Ok(Envelope {
        algorithm: algorithm.to_string(),
        key_id: key_id.to_string(),
        version,
        signature,
    })
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let raw = text.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, _) = raw.as_chunks::<2>();
    pairs
        .iter()
        .map(|&[high, low]| Some((nibble(high)? << 4) | nibble(low)?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: SignatureDomain = SignatureDomain::SignatureList;

    #[test]
    fn render_then_parse_roundtrip() {
        let text = render("ed25519", "prod-2026", 7, &[0, 1, 254, 255]);
        let env = parse(text.as_bytes()).unwrap();
        assert_eq!(env.algorithm, "ed25519");
        assert_eq!(env.key_id, "prod-2026");
        assert_eq!(env.version, 7);
        assert_eq!(env.signature, vec![0, 1, 254, 255]);
    }

    #[test]
    fn the_message_depends_on_domain_version_and_content() {
        let base = signed_message(LIST, 1, b"abc");
        assert!(base.starts_with(MESSAGE_PREFIX));
        assert!(base.ends_with(b"abc"));
        assert_ne!(base, signed_message(SignatureDomain::RuleSet, 1, b"abc"));
        assert_ne!(base, signed_message(LIST, 2, b"abc"));
        assert_ne!(base, signed_message(LIST, 1, b"abd"));
    }

    #[test]
    fn the_old_v1_format_is_refused_with_a_clear_reason() {
        let err = parse(format!("antivirus-sig-v1 ed25519 k1 {}\n", "00".repeat(64)).as_bytes());
        assert!(err.unwrap_err().to_string().contains("ancien format v1"));
    }

    #[test]
    fn invalid_versions_are_refused() {
        for version in ["0", "+5", "-1", "abc", "1.5", "99999999999999999999999"] {
            let text = format!(
                "antivirus-sig-v2 ed25519 k1 {version} {}\n",
                "00".repeat(64)
            );
            assert!(parse(text.as_bytes()).is_err(), "version {version}");
        }
    }
}
