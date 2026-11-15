//! Outils de test : un FAUX vérifieur (aucune cryptographie ici, voir antivirus-security).
use std::path::Path;

use antivirus_application::error::SignatureRepositoryError;
use antivirus_application::ports::{
    ContentVerifier, SignatureDomain, VerificationError, VerifiedSignature,
};
use antivirus_domain::file::{FileHash, HashAlgorithm};

use crate::import::ImportReport;
use crate::repositories::SqliteSignatureRepository;

fn sum_of(content: &[u8]) -> u64 {
    content.iter().map(|&b| u64::from(b)).sum()
}

/// « Signature » = `<version>:<somme des octets>`.
pub struct SumVerifier;

impl SumVerifier {
    pub fn sign(version: u64, content: &[u8]) -> Vec<u8> {
        format!("{version}:{}", sum_of(content)).into_bytes()
    }
}

impl ContentVerifier for SumVerifier {
    fn verify(
        &self,
        _domain: SignatureDomain,
        content: &[u8],
        signature_file: &[u8],
    ) -> Result<VerifiedSignature, VerificationError> {
        let invalid = || VerificationError::InvalidSignature;
        let text = std::str::from_utf8(signature_file).map_err(|_| invalid())?;
        let (version, sum) = text.split_once(':').ok_or_else(invalid)?;
        let version: u64 = version.parse().map_err(|_| invalid())?;
        if version == 0 || sum != sum_of(content).to_string() {
            return Err(invalid());
        }
        Ok(VerifiedSignature {
            key_id: "test-key".into(),
            version,
        })
    }
}

pub fn line(i: u32) -> String {
    format!("sha256 {i:064x} 80 Test.Threat{i}\n")
}

pub fn hash(i: u32) -> FileHash {
    FileHash::from_hex(HashAlgorithm::Sha256, &format!("{i:064x}")).unwrap()
}

/// Importe un texte de liste, signé (version 1) avec le faux vérifieur.
pub fn import_text(db: &Path, text: &str) -> Result<ImportReport, SignatureRepositoryError> {
    import_text_v(db, text, 1)
}

pub fn import_text_v(
    db: &Path,
    text: &str,
    version: u64,
) -> Result<ImportReport, SignatureRepositoryError> {
    SqliteSignatureRepository::import_signed(
        db,
        text.as_bytes(),
        &SumVerifier::sign(version, text.as_bytes()),
        &SumVerifier,
    )
}
