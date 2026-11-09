use super::hash::{FileHash, HashAlgorithm};

/// Empreintes d'un même contenu, calculées avec deux algorithmes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDigests {
    pub sha256: FileHash,
    pub blake3: FileHash,
}

impl FileDigests {
    pub fn from_raw(sha256: [u8; 32], blake3: [u8; 32]) -> Self {
        Self {
            sha256: FileHash::from_digest(HashAlgorithm::Sha256, sha256),
            blake3: FileHash::from_digest(HashAlgorithm::Blake3, blake3),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_hash_keeps_its_own_algorithm() {
        let d = FileDigests::from_raw([1; 32], [1; 32]);
        assert_eq!(d.sha256.algorithm(), HashAlgorithm::Sha256);
        assert_eq!(d.blake3.algorithm(), HashAlgorithm::Blake3);
        assert_ne!(d.sha256, d.blake3);
    }

    #[test]
    fn from_digest_matches_from_bytes() {
        let a = FileHash::from_digest(HashAlgorithm::Sha256, [7; 32]);
        let b = FileHash::from_bytes(HashAlgorithm::Sha256, &[7; 32]).unwrap();
        assert_eq!(a, b);
    }
}
