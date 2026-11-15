use std::io::{Cursor, Read};

use antivirus_domain::detection::DetectionVerdict;
use antivirus_domain::file::{FileDigests, FilePath, FileSize, FileType};

use crate::commands::AnalyzeFileCommand;
use crate::error::{AnalysisError, FileAccessError};
use crate::ports::{DetectionNote, ParseError};
use crate::ports::{
    DetectionStrategy, DetectionSubject, FileAnalyzer, FileContentReader, FileHasher,
    FileTypeDetector, HEADER_LEN,
};

/// Taille maximale d'un fichier dont le contenu est donné aux stratégies (voir ADR-019).
pub const MAX_CONTENT_ANALYSIS_SIZE: u64 = 64 * 1024 * 1024;

/// Les stratégies de contenu ont-elles pu s'exécuter ?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentAnalysis {
    Performed,
    /// Fichier trop gros : seules les empreintes ont été examinées.
    SkippedTooLarge,
    /// Le parseur du format a échoué ; ce n'est pas une détection (ADR-023).
    Unparseable(ParseError),
    /// Le budget de recherche des règles est épuisé ; ce n'est pas une détection (ADR-031).
    RulesIncomplete,
}

/// Résultat de l'analyse d'un fichier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAnalysis {
    pub path: FilePath,
    pub size: FileSize,
    pub file_type: FileType,
    pub digests: FileDigests,
    pub verdict: DetectionVerdict,
    pub content_analysis: ContentAnalysis,
}

pub struct AnalyzeFileUseCase<
    R: FileContentReader,
    D: FileTypeDetector,
    H: FileHasher,
    S: DetectionStrategy,
> {
    reader: R,
    detector: D,
    hasher: H,
    detection: S,
    max_file_size: FileSize,
    content_limit: FileSize,
}

impl<R: FileContentReader, D: FileTypeDetector, H: FileHasher, S: DetectionStrategy>
    AnalyzeFileUseCase<R, D, H, S>
{
    pub fn new(reader: R, detector: D, hasher: H, detection: S, max_file_size: FileSize) -> Self {
        Self {
            reader,
            detector,
            hasher,
            detection,
            max_file_size,
            content_limit: FileSize::new(MAX_CONTENT_ANALYSIS_SIZE),
        }
    }

    /// Change la limite au-delà de laquelle le contenu n'est pas donné aux stratégies.
    #[must_use]
    pub fn with_content_limit(mut self, limit: FileSize) -> Self {
        self.content_limit = limit;
        self
    }

    /// Jamais plus grande que la taille maximale d'analyse.
    fn effective_content_limit(&self) -> u64 {
        self.content_limit.bytes().min(self.max_file_size.bytes())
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

        // Lecture unique d'un préfixe : tout le fichier s'il tient dans la limite
        // (+1 octet pour détecter un fichier qui a grossi), sinon seulement l'en-tête.
        let content_limit = self.effective_content_limit();
        let wants_content = size.bytes() <= content_limit;
        let prefix_len = if wants_content {
            content_limit.saturating_add(1)
        } else {
            HEADER_LEN as u64
        };
        let capacity = size.bytes().saturating_add(1).min(prefix_len);
        let mut prefix = Vec::with_capacity(usize::try_from(capacity).unwrap_or(HEADER_LEN));
        let mut content = opened.into_content();
        content
            .by_ref()
            .take(prefix_len)
            .read_to_end(&mut prefix)
            .map_err(|e| FileAccessError::Io(e.to_string()))?;

        let in_memory = wants_content && prefix.len() as u64 <= content_limit;
        let file_type = self
            .detector
            .detect(&prefix[..prefix.len().min(HEADER_LEN)]);
        tracing::debug!(%path, size = size.bytes(), file_type = file_type.name(), "format identifié");

        // Préfixe déjà lu + reste du flux : le fichier n'est ouvert qu'une fois.
        // Lecture bornée à limite + 1 : un fichier qui grossit pendant la lecture est détecté.
        let read_limit = self.max_file_size.bytes().saturating_add(1);
        let mut stream = Cursor::new(&prefix[..]).chain(content).take(read_limit);
        let hashed = self.hasher.hash(&mut stream)?;

        if hashed.bytes_read > self.max_file_size.bytes() {
            return Err(AnalysisError::FileTooLarge {
                size: FileSize::new(hashed.bytes_read),
                limit: self.max_file_size,
            });
        }

        // Si une stratégie échoue, l'analyse échoue : jamais de « non détecté » par défaut.
        let subject = DetectionSubject {
            path: &path,
            size,
            file_type,
            digests: &hashed.digests,
            content: in_memory.then_some(&prefix[..]),
        };
        let assessment = self.detection.assess(&subject)?;
        let verdict = assessment.verdict;
        match &verdict {
            DetectionVerdict::Detected { threat_name, score } => {
                tracing::warn!(%path, threat = %threat_name, score = score.value(), "menace détectée");
            }
            DetectionVerdict::NotDetected => tracing::debug!(%path, "aucune détection"),
        }

        let unparseable = assessment.notes.iter().find_map(|note| match note {
            DetectionNote::UnparseableExecutable(reason) => Some(*reason),
            DetectionNote::RulesIncomplete => None,
        });
        let rules_incomplete = assessment
            .notes
            .iter()
            .any(|note| matches!(note, DetectionNote::RulesIncomplete));
        let content_analysis = if !in_memory {
            tracing::info!(%path, "analyse de contenu non effectuée : fichier trop gros");
            ContentAnalysis::SkippedTooLarge
        } else if let Some(reason) = unparseable {
            tracing::info!(%path, %reason, "exécutable illisible");
            ContentAnalysis::Unparseable(reason)
        } else if rules_incomplete {
            tracing::info!(%path, "règles : budget de recherche épuisé");
            ContentAnalysis::RulesIncomplete
        } else {
            ContentAnalysis::Performed
        };

        Ok(FileAnalysis {
            path,
            size,
            file_type,
            digests: hashed.digests,
            verdict,
            content_analysis,
        })
    }
}

impl<R: FileContentReader, D: FileTypeDetector, H: FileHasher, S: DetectionStrategy> FileAnalyzer
    for AnalyzeFileUseCase<R, D, H, S>
{
    fn analyze(&self, command: AnalyzeFileCommand) -> Result<FileAnalysis, AnalysisError> {
        self.execute(command)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use antivirus_domain::detection::ThreatScore;
    use antivirus_domain::file::FilePathError;

    use super::*;
    use crate::error::DetectionError;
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

    /// Fausse stratégie : réponse fixe, et mémorise ce qu'elle a reçu.
    #[derive(Clone)]
    struct StubStrategy {
        answer: Result<DetectionVerdict, DetectionError>,
        seen: Arc<Mutex<Vec<(FileType, FileDigests)>>>,
    }

    impl StubStrategy {
        fn with(answer: Result<DetectionVerdict, DetectionError>) -> Self {
            Self {
                answer,
                seen: Arc::default(),
            }
        }

        fn none() -> Self {
            Self::with(Ok(DetectionVerdict::NotDetected))
        }
    }

    impl DetectionStrategy for StubStrategy {
        fn name(&self) -> &'static str {
            "stub"
        }

        fn inspect(
            &self,
            subject: &DetectionSubject<'_>,
        ) -> Result<DetectionVerdict, DetectionError> {
            self.seen
                .lock()
                .unwrap()
                .push((subject.file_type, subject.digests.clone()));
            self.answer.clone()
        }
    }

    fn command(path: &str) -> AnalyzeFileCommand {
        AnalyzeFileCommand {
            path: PathBuf::from(path),
        }
    }

    fn use_case(
        reader: FakeReader,
        limit: u64,
    ) -> AnalyzeFileUseCase<FakeReader, StubDetector, RecordingHasher, StubStrategy> {
        AnalyzeFileUseCase::new(
            reader,
            StubDetector(FileType::Unknown),
            RecordingHasher::default(),
            StubStrategy::none(),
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
            StubStrategy::none(),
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
            StubStrategy::none(),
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
            StubStrategy::none(),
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
            StubStrategy::none(),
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
    fn detected_verdict_from_the_strategy_is_returned() {
        let verdict = DetectionVerdict::Detected {
            threat_name: "Test.Threat".into(),
            score: ThreatScore::new(90).unwrap(),
        };
        let uc = AnalyzeFileUseCase::new(
            FakeReader::with("/bad", Ok(vec![0; 5])),
            StubDetector(FileType::Unknown),
            RecordingHasher::default(),
            StubStrategy::with(Ok(verdict.clone())),
            FileSize::new(100),
        );
        assert_eq!(uc.execute(command("/bad")).unwrap().verdict, verdict);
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
    fn strategy_failure_makes_the_analysis_fail() {
        let failure = DetectionError::Failed {
            strategy: "stub",
            reason: "base corrompue".into(),
        };
        let uc = AnalyzeFileUseCase::new(
            FakeReader::with("/a", Ok(vec![0; 5])),
            StubDetector(FileType::Unknown),
            RecordingHasher::default(),
            StubStrategy::with(Err(failure.clone())),
            FileSize::new(100),
        );
        assert_eq!(
            uc.execute(command("/a")),
            Err(AnalysisError::Detection(failure))
        );
    }

    #[test]
    fn strategy_receives_the_type_and_the_digests() {
        let strategy = StubStrategy::none();
        let uc = AnalyzeFileUseCase::new(
            FakeReader::with("/a", Ok(vec![0; 5])),
            StubDetector(FileType::Elf),
            RecordingHasher::default(),
            strategy.clone(),
            FileSize::new(100),
        );
        uc.execute(command("/a")).unwrap();
        assert_eq!(
            *strategy.seen.lock().unwrap(),
            vec![(FileType::Elf, FileDigests::from_raw([1; 32], [2; 32]))]
        );
    }

    /// Stratégie qui mémorise le contenu reçu.
    #[derive(Clone, Default)]
    struct ContentProbe {
        seen: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
    }

    impl DetectionStrategy for ContentProbe {
        fn name(&self) -> &'static str {
            "probe"
        }

        fn inspect(
            &self,
            subject: &DetectionSubject<'_>,
        ) -> Result<DetectionVerdict, DetectionError> {
            self.seen
                .lock()
                .unwrap()
                .push(subject.content.map(<[u8]>::to_vec));
            Ok(DetectionVerdict::NotDetected)
        }
    }

    fn content_case(
        reader: FakeReader,
        content_limit: u64,
        max: u64,
    ) -> (
        AnalyzeFileUseCase<FakeReader, StubDetector, RecordingHasher, ContentProbe>,
        ContentProbe,
        RecordingHasher,
    ) {
        let probe = ContentProbe::default();
        let hasher = RecordingHasher::default();
        let uc = AnalyzeFileUseCase::new(
            reader,
            StubDetector(FileType::Unknown),
            hasher.clone(),
            probe.clone(),
            FileSize::new(max),
        )
        .with_content_limit(FileSize::new(content_limit));
        (uc, probe, hasher)
    }

    fn sample(len: u32) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn strategies_receive_the_whole_content_under_the_limit() {
        let data = sample(1000);
        let (uc, probe, _) = content_case(FakeReader::with("/f", Ok(data.clone())), 5000, 10_000);
        let result = uc.execute(command("/f")).unwrap();
        assert_eq!(result.content_analysis, ContentAnalysis::Performed);
        assert_eq!(*probe.seen.lock().unwrap(), vec![Some(data)]);
    }

    #[test]
    fn a_file_exactly_at_the_content_limit_is_analyzed() {
        let data = sample(100);
        let (uc, probe, _) = content_case(FakeReader::with("/f", Ok(data.clone())), 100, 10_000);
        let result = uc.execute(command("/f")).unwrap();
        assert_eq!(result.content_analysis, ContentAnalysis::Performed);
        assert_eq!(*probe.seen.lock().unwrap(), vec![Some(data)]);
    }

    #[test]
    fn a_file_one_byte_over_the_limit_is_hashed_but_not_given_to_strategies() {
        let data = sample(101);
        let (uc, probe, hasher) =
            content_case(FakeReader::with("/f", Ok(data.clone())), 100, 10_000);
        let result = uc.execute(command("/f")).unwrap();
        assert_eq!(result.content_analysis, ContentAnalysis::SkippedTooLarge);
        assert_eq!(*probe.seen.lock().unwrap(), vec![None]);
        assert_eq!(*hasher.seen.lock().unwrap(), data);
    }

    #[test]
    fn a_file_that_grows_beyond_the_limit_while_read_falls_back_to_streaming() {
        // Le descripteur annonce 10 octets, le contenu en fait 200 (limite de contenu : 100).
        let data = sample(200);
        let reader = FakeReader::with("/f", Ok(data.clone())).lying_about_size(10);
        let (uc, probe, hasher) = content_case(reader, 100, 1000);
        let result = uc.execute(command("/f")).unwrap();
        assert_eq!(result.content_analysis, ContentAnalysis::SkippedTooLarge);
        assert_eq!(*probe.seen.lock().unwrap(), vec![None]);
        assert_eq!(*hasher.seen.lock().unwrap(), data);
    }

    use crate::ports::DetectionAssessment;

    /// Stratégie qui signale toujours un exécutable illisible.
    struct NoteStrategy;

    impl DetectionStrategy for NoteStrategy {
        fn name(&self) -> &'static str {
            "note"
        }

        fn inspect(
            &self,
            _subject: &DetectionSubject<'_>,
        ) -> Result<DetectionVerdict, DetectionError> {
            Ok(DetectionVerdict::NotDetected)
        }

        fn assess(
            &self,
            _subject: &DetectionSubject<'_>,
        ) -> Result<DetectionAssessment, DetectionError> {
            Ok(DetectionAssessment {
                verdict: DetectionVerdict::NotDetected,
                notes: vec![DetectionNote::UnparseableExecutable(ParseError::Truncated)],
            })
        }
    }

    fn note_case(
        limit: u64,
    ) -> AnalyzeFileUseCase<FakeReader, StubDetector, RecordingHasher, NoteStrategy> {
        AnalyzeFileUseCase::new(
            FakeReader::with("/f", Ok(vec![0; 101])),
            StubDetector(FileType::Elf),
            RecordingHasher::default(),
            NoteStrategy,
            FileSize::new(10_000),
        )
        .with_content_limit(FileSize::new(limit))
    }

    #[test]
    fn an_unparseable_note_becomes_the_content_analysis_status_without_a_detection() {
        let result = note_case(1000).execute(command("/f")).unwrap();
        assert_eq!(
            result.content_analysis,
            ContentAnalysis::Unparseable(ParseError::Truncated)
        );
        assert_eq!(result.verdict, DetectionVerdict::NotDetected);
    }

    #[test]
    fn skipped_too_large_takes_precedence_over_a_note() {
        let result = note_case(100).execute(command("/f")).unwrap();
        assert_eq!(result.content_analysis, ContentAnalysis::SkippedTooLarge);
    }

    /// Stratégie qui produit des notes fixes.
    struct ManyNotes(Vec<DetectionNote>);

    impl DetectionStrategy for ManyNotes {
        fn name(&self) -> &'static str {
            "notes"
        }

        fn inspect(
            &self,
            _subject: &DetectionSubject<'_>,
        ) -> Result<DetectionVerdict, DetectionError> {
            Ok(DetectionVerdict::NotDetected)
        }

        fn assess(
            &self,
            _subject: &DetectionSubject<'_>,
        ) -> Result<DetectionAssessment, DetectionError> {
            Ok(DetectionAssessment {
                verdict: DetectionVerdict::NotDetected,
                notes: self.0.clone(),
            })
        }
    }

    fn status_with(notes: Vec<DetectionNote>, content_limit: u64) -> ContentAnalysis {
        AnalyzeFileUseCase::new(
            FakeReader::with("/f", Ok(vec![0; 101])),
            StubDetector(FileType::Elf),
            RecordingHasher::default(),
            ManyNotes(notes),
            FileSize::new(10_000),
        )
        .with_content_limit(FileSize::new(content_limit))
        .execute(command("/f"))
        .unwrap()
        .content_analysis
    }

    #[test]
    fn a_rules_incomplete_note_becomes_the_content_analysis_status() {
        assert_eq!(
            status_with(vec![DetectionNote::RulesIncomplete], 1000),
            ContentAnalysis::RulesIncomplete
        );
    }

    #[test]
    fn unparseable_takes_precedence_over_incomplete_rules() {
        let notes = vec![
            DetectionNote::RulesIncomplete,
            DetectionNote::UnparseableExecutable(ParseError::Truncated),
        ];
        assert_eq!(
            status_with(notes, 1000),
            ContentAnalysis::Unparseable(ParseError::Truncated)
        );
    }

    #[test]
    fn skipped_too_large_takes_precedence_over_incomplete_rules() {
        assert_eq!(
            status_with(vec![DetectionNote::RulesIncomplete], 100),
            ContentAnalysis::SkippedTooLarge
        );
    }
}
