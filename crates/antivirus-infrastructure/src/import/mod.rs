mod signature_import;
mod signature_list;

use std::fmt;

use antivirus_application::error::SignatureRepositoryError;

pub use signature_import::{ImportReport, import_signature_file};
pub use signature_list::RejectedLine;

/// Échec qui empêche tout l'import (les lignes invalides sont comptées, pas fatales).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportError {
    Io(String),
    InputTooLarge { limit: u64 },
    Database(SignatureRepositoryError),
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "lecture impossible : {msg}"),
            Self::InputTooLarge { limit } => {
                write!(
                    f,
                    "fichier de signatures trop volumineux (limite {limit} octets)"
                )
            }
            Self::Database(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ImportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(e) => Some(e),
            Self::Io(_) | Self::InputTooLarge { .. } => None,
        }
    }
}

impl From<SignatureRepositoryError> for ImportError {
    fn from(e: SignatureRepositoryError) -> Self {
        Self::Database(e)
    }
}
