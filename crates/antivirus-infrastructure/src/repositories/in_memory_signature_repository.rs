use std::collections::HashMap;

use antivirus_application::error::SignatureRepositoryError;
use antivirus_application::ports::SignatureRepository;
use antivirus_domain::file::FileHash;
use antivirus_domain::signature::Signature;

/// Dépôt de signatures en mémoire (tests et premier jalon).
#[derive(Debug, Default, Clone)]
pub struct InMemorySignatureRepository {
    by_hash: HashMap<FileHash, Signature>,
}

impl InMemorySignatureRepository {
    pub fn new(signatures: impl IntoIterator<Item = Signature>) -> Self {
        Self {
            by_hash: signatures
                .into_iter()
                .map(|s| (s.hash().clone(), s))
                .collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }
}

impl SignatureRepository for InMemorySignatureRepository {
    fn find_by_hash(&self, hash: &FileHash) -> Result<Option<Signature>, SignatureRepositoryError> {
        Ok(self.by_hash.get(hash).cloned())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use antivirus_application::ports::FileHasher;
    use antivirus_domain::detection::ThreatScore;
    use antivirus_domain::file::HashAlgorithm;

    use super::*;
    use crate::hashing::StreamingHasher;

    fn sig(byte: u8, algorithm: HashAlgorithm) -> Signature {
        Signature::new(
            FileHash::from_digest(algorithm, [byte; 32]),
            "Test.Threat",
            ThreatScore::new(80).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn finds_a_known_hash() {
        let s = sig(1, HashAlgorithm::Sha256);
        let repo = InMemorySignatureRepository::new([s.clone()]);
        assert_eq!(repo.find_by_hash(s.hash()), Ok(Some(s)));
    }

    #[test]
    fn unknown_hash_is_none_not_an_error() {
        let repo = InMemorySignatureRepository::new([sig(1, HashAlgorithm::Sha256)]);
        let other = FileHash::from_digest(HashAlgorithm::Sha256, [2; 32]);
        assert_eq!(repo.find_by_hash(&other), Ok(None));
    }

    #[test]
    fn same_digest_with_another_algorithm_does_not_match() {
        let repo = InMemorySignatureRepository::new([sig(1, HashAlgorithm::Sha256)]);
        let other = FileHash::from_digest(HashAlgorithm::Blake3, [1; 32]);
        assert_eq!(repo.find_by_hash(&other), Ok(None));
    }

    #[test]
    fn eicar_test_file_is_matched_end_to_end() {
        // Le fichier de test EICAR, fabriqué en mémoire et coupé en deux morceaux
        // pour que ce source ne soit pas signalé par un antivirus.
        let eicar = concat!(
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
            "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        );
        let hashed = StreamingHasher
            .hash(&mut Cursor::new(eicar.as_bytes().to_vec()))
            .unwrap();
        let signature = Signature::new(
            hashed.digests.sha256.clone(),
            "Test.EICAR",
            ThreatScore::new(100).unwrap(),
        )
        .unwrap();
        let repo = InMemorySignatureRepository::new([signature]);

        let found = repo.find_by_hash(&hashed.digests.sha256).unwrap();
        assert_eq!(found.unwrap().threat_name(), "Test.EICAR");

        // Un seul octet de différence : plus de correspondance.
        let mut altered = eicar.as_bytes().to_vec();
        altered[0] = b'Y';
        let other = StreamingHasher.hash(&mut Cursor::new(altered)).unwrap();
        assert_eq!(repo.find_by_hash(&other.digests.sha256), Ok(None));
    }
}
