use antivirus_domain::detection::DetectionVerdict;
use antivirus_domain::file::{FileDigests, FilePath, FileSize, FileType};

use super::ParseError;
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

/// Information annexe produite pendant une analyse : ce n'est PAS une détection (ADR-023).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectionNote {
    /// Le parseur du format a échoué : l'analyse structurelle n'a pas pu être faite.
    UnparseableExecutable(ParseError),
    /// Le budget de recherche des règles est épuisé : certaines règles n'ont pas été évaluées (ADR-031).
    RulesIncomplete,
}

/// Verdict d'une stratégie, accompagné des notes qu'elle a produites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionAssessment {
    pub verdict: DetectionVerdict,
    pub notes: Vec<DetectionNote>,
}

impl DetectionAssessment {
    pub fn new(verdict: DetectionVerdict) -> Self {
        Self {
            verdict,
            notes: Vec::new(),
        }
    }
}

/// Port (Strategy) : une façon de détecter une menace (signatures, YARA, heuristiques…).
///
/// - `Ok(Detected)`    : menace trouvée ;
/// - `Ok(NotDetected)` : rien trouvé (cela ne prouve PAS que le fichier est sûr) ;
/// - `Err(_)`          : la stratégie n'a pas pu s'exécuter.
pub trait DetectionStrategy: Send + Sync {
    fn name(&self) -> &'static str;
    fn inspect(&self, subject: &DetectionSubject<'_>) -> Result<DetectionVerdict, DetectionError>;

    /// Verdict et notes. Par défaut : le verdict de `inspect`, sans note.
    fn assess(
        &self,
        subject: &DetectionSubject<'_>,
    ) -> Result<DetectionAssessment, DetectionError> {
        Ok(DetectionAssessment::new(self.inspect(subject)?))
    }
}

/// Permet de composer et de choisir les stratégies à l'exécution.
/// `assess` DOIT être transmis, sinon les notes seraient perdues (ADR-023).
impl DetectionStrategy for Box<dyn DetectionStrategy> {
    fn name(&self) -> &'static str {
        (**self).name()
    }

    fn inspect(&self, subject: &DetectionSubject<'_>) -> Result<DetectionVerdict, DetectionError> {
        (**self).inspect(subject)
    }

    fn assess(
        &self,
        subject: &DetectionSubject<'_>,
    ) -> Result<DetectionAssessment, DetectionError> {
        (**self).assess(subject)
    }
}
