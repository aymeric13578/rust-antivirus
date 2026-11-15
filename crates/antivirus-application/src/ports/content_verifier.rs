use std::fmt;

/// À quoi sert le contenu signé. Fait partie du message signé : une signature d'un domaine
/// n'est jamais valide pour un autre (voir ADR-032).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureDomain {
    SignatureList,
    RuleSet,
}

impl SignatureDomain {
    pub const fn label(self) -> &'static str {
        match self {
            Self::SignatureList => "signature-list",
            Self::RuleSet => "rules",
        }
    }
}

/// Résultat d'une vérification réussie : la clé qui a signé et la version signée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub key_id: String,
    pub version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationError {
    /// Fichier de signature illisible ou mal formé.
    Malformed(String),
    UnsupportedAlgorithm(String),
    UnknownKey(String),
    /// La signature ne correspond pas au contenu, à la version ou au domaine.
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

/// Port : vérifie qu'un contenu a été signé, pour ce domaine, par une clé de confiance.
/// `signature_file` est le contenu brut du fichier `.sig`.
pub trait ContentVerifier: Send + Sync {
    fn verify(
        &self,
        domain: SignatureDomain,
        content: &[u8],
        signature_file: &[u8],
    ) -> Result<VerifiedSignature, VerificationError>;
}
