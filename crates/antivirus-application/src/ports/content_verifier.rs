use std::fmt;

/// Résultat d'une vérification réussie : l'identité de la clé qui a signé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationError {
    /// Fichier de signature illisible ou mal formé.
    Malformed(String),
    UnsupportedAlgorithm(String),
    UnknownKey(String),
    /// La signature ne correspond pas au contenu (contenu ou signature altéré).
    InvalidSignature,
}

impl fmt::Display for VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(msg) => write!(f, "signature mal formée : {msg}"),
            Self::UnsupportedAlgorithm(a) => {
                write!(f, "algorithme de signature non pris en charge : {a}")
            }
            Self::UnknownKey(k) => write!(f, "clé de signature inconnue : {k}"),
            Self::InvalidSignature => write!(f, "signature invalide"),
        }
    }
}

impl std::error::Error for VerificationError {}

/// Port : vérifie qu'un contenu a été signé par une clé de confiance.
/// `signature_file` est le contenu brut du fichier `.sig`.
pub trait ContentVerifier: Send + Sync {
    fn verify(
        &self,
        content: &[u8],
        signature_file: &[u8],
    ) -> Result<VerifiedSignature, VerificationError>;
}
