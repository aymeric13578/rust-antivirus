//! Outils de test : un FAUX vérifieur (aucune cryptographie ici, voir antivirus-security).
use std::path::Path;

use antivirus_application::error::SignatureRepositoryError;
use antivirus_application::ports::{ContentVerifier, VerificationError, VerifiedSignature};
use antivirus_domain::file::{FileHash, HashAlgorithm};

use crate::import::ImportReport;
use crate::repositories::SqliteSignatureRepository;

/// « Signature » = somme des octets en décimal.
pub struct SumVerifier;

impl SumVerifier {
    pub fn sign(content: &[u8]) -> Vec<u8> {
        content
            .iter()
            .map(|&b| u64::from(b))
            .sum::<u64>()
            .to_string()
            .into_bytes()
    }
}

impl ContentVerifier for SumVerifier {
    fn verify(
        &self,
        content: &[u8],
        signature_file: &[u8],
    ) -> Result<VerifiedSignature, VerificationError> {
        if signature_file == Self::sign(content).as_slice() {
            Ok(VerifiedSignature {
                key_id: "test-key".into(),
            })
        } else {
            Err(VerificationError::InvalidSignature)
        }
    }
}

pub fn line(i: u32) -> String {
    format!("sha256 {i:064x} 80 Test.Threat{i}\n")
}

pub fn hash(i: u32) -> FileHash {
    FileHash::from_hex(HashAlgorithm::Sha256, &format!("{i:064x}")).unwrap()
}

/// Importe un texte de liste, signé avec le faux vérifieur.
pub fn import_text(db: &Path, text: &str) -> Result<ImportReport, SignatureRepositoryError> {
    SqliteSignatureRepository::import_signed(
        db,
        text.as_bytes(),
        &SumVerifier::sign(text.as_bytes()),
        &SumVerifier,
    )
}
