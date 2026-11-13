use antivirus_domain::detection::DetectionVerdict;
use antivirus_domain::file::{FileDigests, FilePath, FileSize, FileType};

use crate::error::DetectionError;

/// Ce qu'une stratégie de détection peut examiner (voir ADR-018).
#[derive(Debug, Clone, Copy)]
pub struct DetectionSubject<'a> {
    pub path: &'a FilePath,
    pub size: FileSize,
    pub file_type: FileType,
    pub digests: &'a FileDigests,
    /// Contenu complet du fichier, ou `None` s'il dépasse la limite d'analyse de contenu (ADR-019).
    pub content: Option<&'a [u8]>,
}

/// Port (Strategy) : une façon de détecter une menace (signatures, YARA, heuristiques…).
///
/// - `Ok(Detected)`    : menace trouvée ;
/// - `Ok(NotDetected)` : rien trouvé (cela ne prouve PAS que le fichier est sûr) ;
/// - `Err(_)`          : la stratégie n'a pas pu s'exécuter.
pub trait DetectionStrategy: Send + Sync {
    fn name(&self) -> &'static str;
    fn inspect(&self, subject: &DetectionSubject<'_>) -> Result<DetectionVerdict, DetectionError>;
}

/// Permet de composer et de choisir les stratégies à l'exécution.
impl DetectionStrategy for Box<dyn DetectionStrategy> {
    fn name(&self) -> &'static str {
        (**self).name()
    }

    fn inspect(&self, subject: &DetectionSubject<'_>) -> Result<DetectionVerdict, DetectionError> {
        (**self).inspect(subject)
    }
}
