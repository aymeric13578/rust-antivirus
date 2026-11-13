use std::fmt;

use antivirus_domain::file::{FilePathError, FileSize};

/// Échec d'accès à un fichier, indépendant de l'OS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileAccessError {
    NotFound,
    PermissionDenied,
    NotARegularFile,
    SymbolicLink,
    NotADirectory,
    Io(String),
}

impl fmt::Display for FileAccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "fichier introuvable"),
            Self::PermissionDenied => write!(f, "accès refusé"),
            Self::NotARegularFile => write!(f, "ce n'est pas un fichier régulier"),
            Self::SymbolicLink => write!(f, "lien symbolique refusé"),
            Self::NotADirectory => write!(f, "ce n'est pas un dossier"),
            Self::Io(msg) => write!(f, "erreur d'entrée/sortie : {msg}"),
        }
    }
}

impl std::error::Error for FileAccessError {}

/// Échec de consultation des signatures (base absente, corrompue…).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureRepositoryError {
    Unavailable(String),
    /// Liste ou base non authentique (signature absente, invalide, contenu altéré).
    Untrusted(String),
}

impl fmt::Display for SignatureRepositoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "base de signatures indisponible : {msg}"),
            Self::Untrusted(msg) => write!(f, "base de signatures non fiable : {msg}"),
        }
    }
}

impl std::error::Error for SignatureRepositoryError {}

/// Échec d'une stratégie de détection : l'analyse est incomplète.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectionError {
    Failed {
        strategy: &'static str,
        reason: String,
    },
}

impl fmt::Display for DetectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed { strategy, reason } => {
                write!(f, "stratégie « {strategy} » en échec : {reason}")
            }
        }
    }
}

impl std::error::Error for DetectionError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalysisError {
    InvalidPath(FilePathError),
    Access(FileAccessError),
    FileTooLarge { size: FileSize, limit: FileSize },
    Detection(DetectionError),
}

impl fmt::Display for AnalysisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(e) => write!(f, "chemin invalide : {e}"),
            Self::Access(e) => write!(f, "accès au fichier impossible : {e}"),
            Self::FileTooLarge { size, limit } => {
                write!(f, "fichier trop volumineux : {size} (limite {limit})")
            }
            Self::Detection(e) => write!(f, "analyse incomplète : {e}"),
        }
    }
}

impl std::error::Error for AnalysisError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPath(e) => Some(e),
            Self::Access(e) => Some(e),
            Self::Detection(e) => Some(e),
            Self::FileTooLarge { .. } => None,
        }
    }
}

impl From<FilePathError> for AnalysisError {
    fn from(e: FilePathError) -> Self {
        Self::InvalidPath(e)
    }
}

impl From<FileAccessError> for AnalysisError {
    fn from(e: FileAccessError) -> Self {
        Self::Access(e)
    }
}

impl From<DetectionError> for AnalysisError {
    fn from(e: DetectionError) -> Self {
        Self::Detection(e)
    }
}

/// Échec qui empêche tout le scan (les échecs par fichier sont comptés, pas fatals).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    InvalidPath(FilePathError),
    Walk(FileAccessError),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(e) => write!(f, "dossier invalide : {e}"),
            Self::Walk(e) => write!(f, "parcours impossible : {e}"),
        }
    }
}

impl std::error::Error for ScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPath(e) => Some(e),
            Self::Walk(e) => Some(e),
        }
    }
}

impl From<FilePathError> for ScanError {
    fn from(e: FilePathError) -> Self {
        Self::InvalidPath(e)
    }
}

impl From<FileAccessError> for ScanError {
    fn from(e: FileAccessError) -> Self {
        Self::Walk(e)
    }
}
