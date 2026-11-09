use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    Sha256,
    Blake3,
}

impl HashAlgorithm {
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Blake3 => 32,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashError {
    InvalidLength { expected: usize, actual: usize },
    InvalidHex,
}

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "longueur de condensat invalide : {actual} octets au lieu de {expected}"
                )
            }
            Self::InvalidHex => write!(f, "chaîne hexadécimale invalide"),
        }
    }
}

impl std::error::Error for HashError {}

/// Empreinte d'un contenu, liée à l'algorithme qui l'a produite.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileHash {
    algorithm: HashAlgorithm,
    digest: Box<[u8]>,
}

impl FileHash {
    pub fn from_bytes(algorithm: HashAlgorithm, bytes: &[u8]) -> Result<Self, HashError> {
        let expected = algorithm.digest_len();
        if bytes.len() != expected {
            return Err(HashError::InvalidLength {
                expected,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            algorithm,
            digest: bytes.into(),
        })
    }

    pub fn from_hex(algorithm: HashAlgorithm, hex: &str) -> Result<Self, HashError> {
        let raw = hex.as_bytes();
        if !hex.is_ascii() || !raw.len().is_multiple_of(2) {
            return Err(HashError::InvalidHex);
        }
        let mut bytes = Vec::with_capacity(raw.len() / 2);
        let (pairs, _) = raw.as_chunks::<2>();
        for &[hi, lo] in pairs {
            let high = nibble(hi).ok_or(HashError::InvalidHex)?;
            let low = nibble(lo).ok_or(HashError::InvalidHex)?;
            bytes.push((high << 4) | low);
        }
        Self::from_bytes(algorithm, &bytes)
    }

    /// Construit une empreinte à partir d'un condensat de 32 octets
    /// (valide pour tous les algorithmes actuels).
    pub fn from_digest(algorithm: HashAlgorithm, digest: [u8; 32]) -> Self {
        debug_assert_eq!(algorithm.digest_len(), 32);
        Self {
            algorithm,
            digest: Box::from(digest),
        }
    }

    pub const fn algorithm(&self) -> HashAlgorithm {
        self.algorithm
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.digest
    }

    pub fn to_hex(&self) -> String {
        self.digest.iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for FileHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.algorithm.name(), self.to_hex())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn hex_roundtrip() {
        let h = FileHash::from_hex(HashAlgorithm::Sha256, SHA256_EMPTY).unwrap();
        assert_eq!(h.to_hex(), SHA256_EMPTY);
        assert_eq!(h.to_string(), format!("sha256:{SHA256_EMPTY}"));
    }

    #[test]
    fn uppercase_hex_is_normalized() {
        let h = FileHash::from_hex(HashAlgorithm::Sha256, &SHA256_EMPTY.to_uppercase()).unwrap();
        assert_eq!(h.to_hex(), SHA256_EMPTY);
    }

    #[test]
    fn rejects_wrong_length() {
        assert_eq!(
            FileHash::from_hex(HashAlgorithm::Sha256, "abcd"),
            Err(HashError::InvalidLength {
                expected: 32,
                actual: 2
            })
        );
    }

    #[test]
    fn rejects_invalid_hex() {
        assert_eq!(
            FileHash::from_hex(HashAlgorithm::Blake3, "zz"),
            Err(HashError::InvalidHex)
        );
        assert_eq!(
            FileHash::from_hex(HashAlgorithm::Blake3, "abc"),
            Err(HashError::InvalidHex)
        );
    }

    #[test]
    fn same_digest_different_algorithm_is_not_equal() {
        let a = FileHash::from_hex(HashAlgorithm::Sha256, SHA256_EMPTY).unwrap();
        let b = FileHash::from_hex(HashAlgorithm::Blake3, SHA256_EMPTY).unwrap();
        assert_ne!(a, b);
    }
}
