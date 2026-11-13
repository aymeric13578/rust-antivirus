use antivirus_application::error::DetectionError;
use antivirus_application::ports::{DetectionStrategy, DetectionSubject, SignatureRepository};
use antivirus_domain::detection::DetectionVerdict;

const NAME: &str = "signature";

/// Détection par empreinte SHA-256 connue.
pub struct SignatureStrategy<R: SignatureRepository> {
    repository: R,
}

impl<R: SignatureRepository> SignatureStrategy<R> {
    pub fn new(repository: R) -> Self {
        Self { repository }
    }
}

impl<R: SignatureRepository> DetectionStrategy for SignatureStrategy<R> {
    fn name(&self) -> &'static str {
        NAME
    }

    fn inspect(&self, subject: &DetectionSubject<'_>) -> Result<DetectionVerdict, DetectionError> {
        let found = self
            .repository
            .find_by_hash(&subject.digests.sha256)
            .map_err(|e| DetectionError::Failed {
                strategy: NAME,
                reason: e.to_string(),
            })?;
        Ok(found.map_or(DetectionVerdict::NotDetected, |s| s.verdict()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use antivirus_application::error::SignatureRepositoryError;
    use antivirus_domain::detection::ThreatScore;
    use antivirus_domain::file::{
        FileDigests, FileHash, FilePath, FileSize, FileType, HashAlgorithm,
    };
    use antivirus_domain::signature::Signature;

    use super::*;

    struct StubRepo {
        answer: Result<Option<Signature>, SignatureRepositoryError>,
        queried: Arc<Mutex<Vec<FileHash>>>,
    }

    impl StubRepo {
        fn new(answer: Result<Option<Signature>, SignatureRepositoryError>) -> Self {
            Self {
                answer,
                queried: Arc::default(),
            }
        }
    }

    impl SignatureRepository for StubRepo {
        fn find_by_hash(
            &self,
            hash: &FileHash,
        ) -> Result<Option<Signature>, SignatureRepositoryError> {
            self.queried.lock().unwrap().push(hash.clone());
            self.answer.clone()
        }
    }

    fn signature() -> Signature {
        Signature::new(
            FileHash::from_digest(HashAlgorithm::Sha256, [1; 32]),
            "Test.Threat",
            ThreatScore::new(90).unwrap(),
        )
        .unwrap()
    }

    fn inspect(strategy: &SignatureStrategy<StubRepo>) -> Result<DetectionVerdict, DetectionError> {
        let path = FilePath::new("/f").unwrap();
        let digests = FileDigests::from_raw([1; 32], [2; 32]);
        strategy.inspect(&DetectionSubject {
            path: &path,
            size: FileSize::new(1),
            file_type: FileType::Unknown,
            digests: &digests,
            content: None,
        })
    }

    #[test]
    fn a_match_gives_the_signature_verdict() {
        let s = SignatureStrategy::new(StubRepo::new(Ok(Some(signature()))));
        assert_eq!(inspect(&s), Ok(signature().verdict()));
    }

    #[test]
    fn no_match_gives_not_detected() {
        let s = SignatureStrategy::new(StubRepo::new(Ok(None)));
        assert_eq!(inspect(&s), Ok(DetectionVerdict::NotDetected));
    }

    #[test]
    fn repository_failure_becomes_a_strategy_failure() {
        let failure = SignatureRepositoryError::Unavailable("base corrompue".into());
        let s = SignatureStrategy::new(StubRepo::new(Err(failure)));
        let err = inspect(&s).err().unwrap();
        let DetectionError::Failed { strategy, reason } = err;
        assert_eq!(strategy, "signature");
        assert!(reason.contains("base corrompue"));
    }

    #[test]
    fn it_queries_with_the_sha256_not_the_blake3() {
        let repo = StubRepo::new(Ok(None));
        let queried = Arc::clone(&repo.queried);
        inspect(&SignatureStrategy::new(repo)).unwrap();
        assert_eq!(
            *queried.lock().unwrap(),
            vec![FileHash::from_digest(HashAlgorithm::Sha256, [1; 32])]
        );
    }
}
