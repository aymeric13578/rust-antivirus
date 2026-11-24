//! Quarantaine : port et cas d'usage (voir ADR-038).
use std::fmt;
use std::path::PathBuf;

use antivirus_domain::detection::{DetectionVerdict, Severity, ThreatScore};
use antivirus_domain::file::{FileHash, FilePath};
use antivirus_domain::quarantine::{QuarantineEntry, QuarantineId};

use crate::commands::AnalyzeFileCommand;
use crate::error::{AnalysisError, FileAccessError};
use crate::ports::FileAnalyzer;

/// Ce que le magasin doit mettre en quarantaine. Le SHA-256 est celui du scan :
/// le magasin DOIT le revérifier sur le fichier qu'il déplace.
#[derive(Debug, Clone, Copy)]
pub struct QuarantineRequest<'a> {
    pub path: &'a FilePath,
    pub expected_sha256: &'a FileHash,
    pub threat_name: &'a str,
    pub score: ThreatScore,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    Access(FileAccessError),
    /// Le fichier n'a plus l'empreinte du scan : il a été remplacé ou modifié.
    HashMismatch,
    NotFound(QuarantineId),
    /// La restauration écraserait un fichier existant.
    RestoreTargetExists,
    Corrupt(String),
    Io(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Access(e) => write!(f, "accès impossible : {e}"),
            Self::HashMismatch => write!(f, "le fichier a changé depuis l'analyse : refus"),
            Self::NotFound(id) => write!(f, "élément de quarantaine introuvable : {id}"),
            Self::RestoreTargetExists => {
                write!(f, "un fichier existe déjà à l'emplacement d'origine")
            }
            Self::Corrupt(msg) => write!(f, "quarantaine corrompue : {msg}"),
            Self::Io(msg) => write!(f, "erreur d'entrée/sortie : {msg}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Port : stockage isolé des fichiers détectés.
pub trait QuarantineStore: Send + Sync {
    fn quarantine(&self, request: &QuarantineRequest<'_>) -> Result<QuarantineEntry, StoreError>;
    fn list(&self) -> Result<Vec<QuarantineEntry>, StoreError>;
    /// Remet le fichier à son emplacement d'origine, sans jamais écraser.
    fn restore(&self, id: QuarantineId) -> Result<FilePath, StoreError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuarantineError {
    Analysis(AnalysisError),
    /// Aucune détection : on ne met pas en quarantaine un fichier sans raison.
    NotDetected,
    /// Détection de niveau « suspect » : confirmation explicite requise.
    NeedsConfirmation,
    Store(StoreError),
}

impl fmt::Display for QuarantineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Analysis(e) => write!(f, "{e}"),
            Self::NotDetected => write!(
                f,
                "aucune détection : le fichier n'est pas mis en quarantaine"
            ),
            Self::NeedsConfirmation => {
                write!(
                    f,
                    "simple suspicion, pas une menace confirmée : confirmation explicite requise"
                )
            }
            Self::Store(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for QuarantineError {}

impl From<AnalysisError> for QuarantineError {
    fn from(e: AnalysisError) -> Self {
        Self::Analysis(e)
    }
}

impl From<StoreError> for QuarantineError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

pub struct QuarantineFileUseCase<A: FileAnalyzer, S: QuarantineStore> {
    analyzer: A,
    store: S,
}

impl<A: FileAnalyzer, S: QuarantineStore> QuarantineFileUseCase<A, S> {
    pub fn new(analyzer: A, store: S) -> Self {
        Self { analyzer, store }
    }

    /// Ré-analyse le fichier, puis le met en quarantaine seulement s'il est détecté.
    /// `allow_suspicious` = l'utilisateur a confirmé explicitement un simple suspect.
    pub fn execute(
        &self,
        path: PathBuf,
        allow_suspicious: bool,
    ) -> Result<QuarantineEntry, QuarantineError> {
        let analysis = self.analyzer.analyze(AnalyzeFileCommand { path })?;
        let DetectionVerdict::Detected { threat_name, score } = &analysis.verdict else {
            return Err(QuarantineError::NotDetected);
        };
        if Severity::from_score(*score) == Severity::Suspicious && !allow_suspicious {
            return Err(QuarantineError::NeedsConfirmation);
        }
        let request = QuarantineRequest {
            path: &analysis.path,
            expected_sha256: &analysis.digests.sha256,
            threat_name,
            score: *score,
        };
        Ok(self.store.quarantine(&request)?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use antivirus_domain::file::{FileDigests, FileSize, FileType, HashAlgorithm};

    use super::*;
    use crate::use_cases::{ContentAnalysis, FileAnalysis};

    struct FakeAnalyzer(Result<FileAnalysis, AnalysisError>);

    impl FileAnalyzer for FakeAnalyzer {
        fn analyze(&self, _command: AnalyzeFileCommand) -> Result<FileAnalysis, AnalysisError> {
            self.0.clone()
        }
    }

    #[derive(Clone)]
    struct FakeStore {
        outcome: Result<(), StoreError>,
        calls: Arc<Mutex<Vec<(String, FileHash)>>>,
    }

    impl FakeStore {
        fn ok() -> Self {
            Self {
                outcome: Ok(()),
                calls: Arc::default(),
            }
        }
    }

    impl QuarantineStore for FakeStore {
        fn quarantine(&self, r: &QuarantineRequest<'_>) -> Result<QuarantineEntry, StoreError> {
            self.calls
                .lock()
                .unwrap()
                .push((r.path.to_string(), r.expected_sha256.clone()));
            self.outcome.clone()?;
            Ok(QuarantineEntry::new(
                QuarantineId::from_u128(1),
                r.path.clone(),
                r.expected_sha256.clone(),
                r.threat_name,
                r.score,
                0,
            )
            .unwrap())
        }

        fn list(&self) -> Result<Vec<QuarantineEntry>, StoreError> {
            Ok(Vec::new())
        }

        fn restore(&self, id: QuarantineId) -> Result<FilePath, StoreError> {
            Err(StoreError::NotFound(id))
        }
    }

    fn analysis(verdict: DetectionVerdict) -> FileAnalysis {
        FileAnalysis {
            path: FilePath::new("/f").unwrap(),
            size: FileSize::new(1),
            file_type: FileType::Unknown,
            digests: FileDigests::from_raw([3; 32], [4; 32]),
            verdict,
            content_analysis: ContentAnalysis::Performed,
        }
    }

    fn detected(score: u8) -> DetectionVerdict {
        DetectionVerdict::Detected {
            threat_name: "T".into(),
            score: ThreatScore::new(score).unwrap(),
        }
    }

    fn run(
        result: Result<FileAnalysis, AnalysisError>,
        store: &FakeStore,
        allow: bool,
    ) -> Result<QuarantineEntry, QuarantineError> {
        QuarantineFileUseCase::new(FakeAnalyzer(result), store.clone()).execute("/f".into(), allow)
    }

    #[test]
    fn a_threat_is_quarantined_with_the_scan_hash() {
        let store = FakeStore::ok();
        let entry = run(Ok(analysis(detected(100))), &store, false).unwrap();
        assert_eq!(entry.threat_name(), "T");
        assert_eq!(
            *store.calls.lock().unwrap(),
            vec![(
                "/f".to_string(),
                FileHash::from_digest(HashAlgorithm::Sha256, [3; 32])
            )]
        );
    }

    #[test]
    fn nothing_is_quarantined_without_a_detection() {
        let store = FakeStore::ok();
        let result = run(Ok(analysis(DetectionVerdict::NotDetected)), &store, true);
        assert_eq!(result, Err(QuarantineError::NotDetected));
        assert!(store.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn a_mere_suspect_needs_an_explicit_confirmation() {
        let store = FakeStore::ok();
        assert_eq!(
            run(Ok(analysis(detected(40))), &store, false),
            Err(QuarantineError::NeedsConfirmation)
        );
        assert!(store.calls.lock().unwrap().is_empty());
        assert!(run(Ok(analysis(detected(40))), &store, true).is_ok());
        assert_eq!(store.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_threshold_is_the_severity_one() {
        let store = FakeStore::ok();
        assert!(run(Ok(analysis(detected(70))), &store, false).is_ok());
        assert_eq!(
            run(Ok(analysis(detected(69))), &store, false),
            Err(QuarantineError::NeedsConfirmation)
        );
    }

    #[test]
    fn an_analysis_failure_stops_before_the_store() {
        let store = FakeStore::ok();
        let failure = AnalysisError::Access(FileAccessError::NotFound);
        assert_eq!(
            run(Err(failure.clone()), &store, true),
            Err(QuarantineError::Analysis(failure))
        );
        assert!(store.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn a_store_refusal_is_propagated() {
        let store = FakeStore {
            outcome: Err(StoreError::HashMismatch),
            calls: Arc::default(),
        };
        assert_eq!(
            run(Ok(analysis(detected(100))), &store, false),
            Err(QuarantineError::Store(StoreError::HashMismatch))
        );
    }
}
