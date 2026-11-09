use std::io::{Cursor, Read};

use antivirus_domain::detection::DetectionVerdict;
use antivirus_domain::file::{FileDigests, FilePath, FileSize, FileType};

use crate::commands::AnalyzeFileCommand;
use crate::error::{AnalysisError, FileAccessError};
use crate::ports::{
    FileAnalyzer, FileContentReader, FileHasher, FileTypeDetector, HEADER_LEN, SignatureRepository,
};

/// Résultat de l'analyse d'un fichier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAnalysis {
    pub path: FilePath,
    pub size: FileSize,
    pub file_type: FileType,
    pub digests: FileDigests,
    pub verdict: DetectionVerdict,
}

pub struct AnalyzeFileUseCase<
    R: FileContentReader,
    D: FileTypeDetector,
    H: FileHasher,
    S: SignatureRepository,
> {
    reader: R,
    detector: D,
    hasher: H,
    signatures: S,
    max_file_size: FileSize,
}

impl<R: FileContentReader, D: FileTypeDetector, H: FileHasher, S: SignatureRepository>
    AnalyzeFileUseCase<R, D, H, S>
{
    pub fn new(reader: R, detector: D, hasher: H, signatures: S, max_file_size: FileSize) -> Self {
        Self {
            reader,
            detector,
            hasher,
            signatures,
            max_file_size,
        }
    }

    pub fn execute(&self, command: AnalyzeFileCommand) -> Result<FileAnalysis, AnalysisError> {
        let path = FilePath::new(command.path)?;
        tracing::debug!(%path, "analyse demandée");
        let opened = self.reader.open(&path)?;
        let size = opened.size();
        if size > self.max_file_size {
            return Err(AnalysisError::FileTooLarge {
                size,
                limit: self.max_file_size,
            });
        }

        let mut content = opened.into_content();
        let header = read_header(&mut content)?;
        let file_type = self.detector.detect(&header);
        tracing::debug!(%path, size = size.bytes(), file_type = file_type.name(), "format identifié");

        // En-tête déjà lu + reste du flux : le fichier n'est ouvert qu'une fois.
        // Lecture bornée à limite + 1 : un fichier qui grossit pendant la lecture est détecté.
        let read_limit = self.max_file_size.bytes().saturating_add(1);
        let mut stream = Cursor::new(header).chain(content).take(read_limit);
        let hashed = self.hasher.hash(&mut stream)?;

        if hashed.bytes_read > self.max_file_size.bytes() {
            return Err(AnalysisError::FileTooLarge {
                size: FileSize::new(hashed.bytes_read),
                limit: self.max_file_size,
            });
        }

        // Si la recherche échoue, l'analyse échoue : jamais de « non détecté » par défaut.
        let found = self.signatures.find_by_hash(&hashed.digests.sha256)?;
        let verdict = found.map_or(DetectionVerdict::NotDetected, |s| s.verdict());
        match &verdict {
            DetectionVerdict::Detected { threat_name, score } => {
                tracing::warn!(%path, threat = %threat_name, score = score.value(), "menace détectée");
            }
            DetectionVerdict::NotDetected => tracing::debug!(%path, "aucune détection"),
        }

        Ok(FileAnalysis {
            path,
            size,
            file_type,
            digests: hashed.digests,
            verdict,
        })
    }
}

impl<R: FileContentReader, D: FileTypeDetector, H: FileHasher, S: SignatureRepository> FileAnalyzer
    for AnalyzeFileUseCase<R, D, H, S>
{
    fn analyze(&self, command: AnalyzeFileCommand) -> Result<FileAnalysis, AnalysisError> {
        self.execute(command)
    }
}

/// Lit au plus `HEADER_LEN` octets, jamais plus.
fn read_header<C: Read>(content: C) -> Result<Vec<u8>, FileAccessError> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    content
        .take(HEADER_LEN as u64)
        .read_to_end(&mut header)
        .map_err(|e| FileAccessError::Io(e.to_string()))?;
    Ok(header)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use antivirus_domain::detection::ThreatScore;
    use antivirus_domain::file::{FileHash, FilePathError, HashAlgorithm};
    use antivirus_domain::signature::Signature;

    use super::*;
    use crate::error::SignatureRepositoryError;
    use crate::ports::{HashedContent, OpenedFile};

    /// Faux lecteur en mémoire : aucun accès disque.
    struct FakeReader {
        files: HashMap<PathBuf, Result<Vec<u8>, FileAccessError>>,
        /// Si présent, annonce cette taille au lieu de la vraie (simule un fichier qui change).
        declared_size: Option<u64>,
    }

    impl FakeReader {
        fn with(path: &str, entry: Result<Vec<u8>, FileAccessError>) -> Self {
            Self {
                files: HashMap::from([(PathBuf::from(path), entry)]),
                declared_size: None,
            }
        }

        fn lying_about_size(mut self, declared: u64) -> Self {
            self.declared_size = Some(declared);
            self
        }
    }

    impl FileContentReader for FakeReader {
        fn open(&self, path: &FilePath) -> Result<OpenedFile, FileAccessError> {
            match self.files.get(path.as_path()) {
                None => Err(FileAccessError::NotFound),
                Some(Err(e)) => Err(e.clone()),
                Some(Ok(bytes)) => {
                    let size = self.declared_size.unwrap_or(bytes.len() as u64);
                    Ok(OpenedFile::new(
                        FileSize::new(size),
                        Box::new(Cursor::new(bytes.clone())),
                    ))
                }
            }
        }
    }

    struct StubDetector(FileType);

    impl FileTypeDetector for StubDetector {
        fn detect(&self, _header: &[u8]) -> FileType {
            self.0
        }
    }

    struct ProbeDetector(Arc<AtomicUsize>);

    impl FileTypeDetector for ProbeDetector {
        fn detect(&self, header: &[u8]) -> FileType {
            self.0.store(header.len(), Ordering::SeqCst);
            FileType::Unknown
        }
    }

    /// Hasher factice : lit tout le flux, mémorise les octets vus, renvoie des empreintes fixes.
    #[derive(Clone, Default)]
    struct RecordingHasher {
        seen: Arc<Mutex<Vec<u8>>>,
    }

    impl FileHasher for RecordingHasher {
        fn hash(&self, content: &mut dyn Read) -> Result<HashedContent, FileAccessError> {
            let mut buf = Vec::new();
            content
                .read_to_end(&mut buf)
                .map_err(|e| FileAccessError::Io(e.to_string()))?;
            let bytes_read = buf.len() as u64;
            *self.seen.lock().unwrap() = buf;
            Ok(HashedContent {
                digests: FileDigests::from_raw([1; 32], [2; 32]),
                bytes_read,
            })
        }
    }

    /// Faux dépôt : réponse fixe, et mémorise les empreintes demandées.
    #[derive(Clone)]
    struct StubRepo {
        answer: Result<Option<Signature>, SignatureRepositoryError>,
        queried: Arc<Mutex<Vec<FileHash>>>,
    }

    impl StubRepo {
        fn with(answer: Result<Option<Signature>, SignatureRepositoryError>) -> Self {
            Self {
                answer,
                queried: Arc::default(),
            }
        }

        fn none() -> Self {
            Self::with(Ok(None))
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

    fn threat_signature() -> Signature {
        Signature::new(
            FileHash::from_digest(HashAlgorithm::Sha256, [1; 32]),
            "Test.Threat",
            ThreatScore::new(90).unwrap(),
        )
        .unwrap()
    }

    fn command(path: &str) -> AnalyzeFileCommand {
        AnalyzeFileCommand {
            path: PathBuf::from(path),
        }
    }

    fn use_case(
        reader: FakeReader,
        limit: u64,
    ) -> AnalyzeFileUseCase<FakeReader, StubDetector, RecordingHasher, StubRepo> {
        AnalyzeFileUseCase::new(
            reader,
            StubDetector(FileType::Unknown),
            RecordingHasher::default(),
            StubRepo::none(),
            FileSize::new(limit),
        )
    }

    #[test]
    fn returns_path_and_size_for_regular_file() {
        let uc = use_case(FakeReader::with("/a.bin", Ok(vec![0; 10])), 100);
        let result = uc.execute(command("/a.bin")).unwrap();
        assert_eq!(result.size, FileSize::new(10));
        assert_eq!(result.path.as_path(), std::path::Path::new("/a.bin"));
    }

    #[test]
    fn rejects_empty_path() {
        let uc = use_case(FakeReader::with("/a.bin", Ok(vec![])), 100);
        assert_eq!(
            uc.execute(command("")),
            Err(AnalysisError::InvalidPath(FilePathError::Empty))
        );
    }

    #[test]
    fn propagates_not_found() {
        let uc = use_case(FakeReader::with("/a.bin", Ok(vec![])), 100);
        assert_eq!(
            uc.execute(command("/missing")),
            Err(AnalysisError::Access(FileAccessError::NotFound))
        );
    }

    #[test]
    fn propagates_permission_denied() {
        let uc = use_case(
            FakeReader::with("/a.bin", Err(FileAccessError::PermissionDenied)),
            100,
        );
        assert_eq!(
            uc.execute(command("/a.bin")),
            Err(AnalysisError::Access(FileAccessError::PermissionDenied))
        );
    }

    #[test]
    fn rejects_file_above_limit() {
        let uc = use_case(FakeReader::with("/big", Ok(vec![0; 101])), 100);
        assert_eq!(
            uc.execute(command("/big")),
            Err(AnalysisError::FileTooLarge {
                size: FileSize::new(101),
                limit: FileSize::new(100)
            })
        );
    }

    #[test]
    fn accepts_file_exactly_at_limit() {
        let uc = use_case(FakeReader::with("/edge", Ok(vec![0; 100])), 100);
        assert!(uc.execute(command("/edge")).is_ok());
    }

    #[test]
    fn reports_the_type_given_by_the_detector() {
        let uc = AnalyzeFileUseCase::new(
            FakeReader::with("/a.bin", Ok(vec![1, 2, 3])),
            StubDetector(FileType::Elf),
            RecordingHasher::default(),
            StubRepo::none(),
            FileSize::new(100),
        );
        assert_eq!(
            uc.execute(command("/a.bin")).unwrap().file_type,
            FileType::Elf
        );
    }

    #[test]
    fn header_is_bounded_to_header_len() {
        let seen = Arc::new(AtomicUsize::new(usize::MAX));
        let uc = AnalyzeFileUseCase::new(
            FakeReader::with("/big.bin", Ok(vec![0; 2000])),
            ProbeDetector(Arc::clone(&seen)),
            RecordingHasher::default(),
            StubRepo::none(),
            FileSize::new(10_000),
        );
        uc.execute(command("/big.bin")).unwrap();
        assert_eq!(seen.load(Ordering::SeqCst), HEADER_LEN);
    }

    #[test]
    fn empty_file_gives_empty_header() {
        let seen = Arc::new(AtomicUsize::new(usize::MAX));
        let uc = AnalyzeFileUseCase::new(
            FakeReader::with("/empty", Ok(vec![])),
            ProbeDetector(Arc::clone(&seen)),
            RecordingHasher::default(),
            StubRepo::none(),
            FileSize::new(100),
        );
        uc.execute(command("/empty")).unwrap();
        assert_eq!(seen.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn hasher_sees_the_whole_file_including_the_header() {
        let content: Vec<u8> = (0..2000u32).map(|i| (i % 251) as u8).collect();
        let hasher = RecordingHasher::default();
        let uc = AnalyzeFileUseCase::new(
            FakeReader::with("/f", Ok(content.clone())),
            StubDetector(FileType::Unknown),
            hasher.clone(),
            StubRepo::none(),
            FileSize::new(10_000),
        );
        uc.execute(command("/f")).unwrap();
        assert_eq!(*hasher.seen.lock().unwrap(), content);
    }

    #[test]
    fn returns_the_digests_given_by_the_hasher() {
        let uc = use_case(FakeReader::with("/a", Ok(vec![0; 5])), 100);
        let result = uc.execute(command("/a")).unwrap();
        assert_eq!(result.digests, FileDigests::from_raw([1; 32], [2; 32]));
    }

    #[test]
    fn file_growing_during_read_is_rejected() {
        // Le descripteur annonce 10 octets, mais le contenu en contient 200 (limite : 100).
        let reader = FakeReader::with("/grow", Ok(vec![0; 200])).lying_about_size(10);
        let uc = use_case(reader, 100);
        assert_eq!(
            uc.execute(command("/grow")),
            Err(AnalysisError::FileTooLarge {
                size: FileSize::new(101),
                limit: FileSize::new(100)
            })
        );
    }

    #[test]
    fn matching_signature_gives_detected_verdict() {
        let uc = AnalyzeFileUseCase::new(
            FakeReader::with("/bad", Ok(vec![0; 5])),
            StubDetector(FileType::Unknown),
            RecordingHasher::default(),
            StubRepo::with(Ok(Some(threat_signature()))),
            FileSize::new(100),
        );
        assert_eq!(
            uc.execute(command("/bad")).unwrap().verdict,
            DetectionVerdict::Detected {
                threat_name: "Test.Threat".into(),
                score: ThreatScore::new(90).unwrap()
            }
        );
    }

    #[test]
    fn no_match_gives_not_detected_not_safe() {
        let uc = use_case(FakeReader::with("/a", Ok(vec![0; 5])), 100);
        assert_eq!(
            uc.execute(command("/a")).unwrap().verdict,
            DetectionVerdict::NotDetected
        );
    }

    #[test]
    fn repository_failure_makes_the_analysis_fail() {
        let uc = AnalyzeFileUseCase::new(
            FakeReader::with("/a", Ok(vec![0; 5])),
            StubDetector(FileType::Unknown),
            RecordingHasher::default(),
            StubRepo::with(Err(SignatureRepositoryError::Unavailable(
                "base corrompue".into(),
            ))),
            FileSize::new(100),
        );
        assert_eq!(
            uc.execute(command("/a")),
            Err(AnalysisError::Signatures(
                SignatureRepositoryError::Unavailable("base corrompue".into())
            ))
        );
    }

    #[test]
    fn repository_is_queried_with_the_sha256() {
        let repo = StubRepo::none();
        let uc = AnalyzeFileUseCase::new(
            FakeReader::with("/a", Ok(vec![0; 5])),
            StubDetector(FileType::Unknown),
            RecordingHasher::default(),
            repo.clone(),
            FileSize::new(100),
        );
        uc.execute(command("/a")).unwrap();
        assert_eq!(
            *repo.queried.lock().unwrap(),
            vec![FileHash::from_digest(HashAlgorithm::Sha256, [1; 32])]
        );
    }
}
