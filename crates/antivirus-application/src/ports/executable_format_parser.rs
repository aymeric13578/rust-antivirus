use std::fmt;

use antivirus_domain::executable::ExecutableInfo;
use antivirus_domain::file::FileType;

/// Échec d'analyse d'un exécutable. Les messages ne recopient jamais le contenu du fichier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Les premiers octets ne sont pas ceux de ce format.
    NotThisFormat,
    /// Le fichier est plus court que ce qu'il annonce.
    Truncated,
    Invalid(&'static str),
    TooLarge(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotThisFormat => write!(f, "ce n'est pas le format attendu"),
            Self::Truncated => write!(f, "fichier tronqué ou offsets hors du fichier"),
            Self::Invalid(why) => write!(f, "en-tête invalide : {why}"),
            Self::TooLarge(what) => write!(f, "valeur excessive : {what}"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Port (Strategy par format) : décrit un exécutable à partir de son contenu complet.
/// Ne produit aucun verdict de détection.
pub trait ExecutableFormatParser: Send + Sync {
    fn format(&self) -> FileType;
    fn parse(&self, content: &[u8]) -> Result<ExecutableInfo, ParseError>;
}
