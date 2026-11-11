use antivirus_application::ports::VerificationError;

pub(crate) const FORMAT: &str = "antivirus-sig-v1";
pub(crate) const MAX_SIGNATURE_FILE_LEN: usize = 512;
pub(crate) const MAX_KEY_ID_LEN: usize = 64;

/// Préfixe de séparation de domaine : une signature faite pour un autre usage
/// ne peut pas être rejouée ici.
const DOMAIN: &[u8] = b"antivirus-signature-list-v1\0";

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Envelope {
    pub algorithm: String,
    pub key_id: String,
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

/// Octets réellement signés : préfixe de domaine puis contenu.
pub(crate) fn signed_message(content: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(DOMAIN.len() + content.len());
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(content);
    message
}

pub(crate) fn render(algorithm: &str, key_id: &str, signature: &[u8]) -> String {
    format!("{FORMAT} {algorithm} {key_id} {}\n", encode_hex(signature))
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
    let (Some(format), Some(algorithm), Some(key_id), Some(signature), None) = (
        tokens.next(),
        tokens.next(),
        tokens.next(),
        tokens.next(),
        tokens.next(),
    ) else {
        return Err(malformed("quatre champs attendus"));
    };
    if format != FORMAT {
        return Err(malformed("format ou version inconnus"));
    }
    if !is_valid_key_id(key_id) {
        return Err(malformed("identifiant de clé invalide"));
    }
    let signature = decode_hex(signature).ok_or_else(|| malformed("signature non hexadécimale"))?;
    Ok(Envelope {
        algorithm: algorithm.to_string(),
        key_id: key_id.to_string(),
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

    #[test]
    fn render_then_parse_roundtrip() {
        let text = render("ed25519", "prod-2026", &[0, 1, 254, 255]);
        let env = parse(text.as_bytes()).unwrap();
        assert_eq!(env.algorithm, "ed25519");
        assert_eq!(env.key_id, "prod-2026");
        assert_eq!(env.signature, vec![0, 1, 254, 255]);
    }

    #[test]
    fn signed_message_is_prefixed_with_the_domain() {
        let m = signed_message(b"abc");
        assert!(m.starts_with(DOMAIN));
        assert!(m.ends_with(b"abc"));
        assert_eq!(m.len(), DOMAIN.len() + 3);
    }
}
