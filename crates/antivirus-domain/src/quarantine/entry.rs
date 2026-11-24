use std::fmt;

use crate::detection::ThreatScore;
use crate::file::{FileHash, FilePath, HashAlgorithm};

/// Identifiant d'un élément en quarantaine : 32 chiffres hexadécimaux minuscules.
/// Il sert de nom de fichier : tout autre texte est refusé (pas de traversée de chemin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuarantineId(u128);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineIdError;

impl fmt::Display for QuarantineIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "identifiant de quarantaine invalide (32 hexadécimaux minuscules attendus)"
        )
    }
}

impl std::error::Error for QuarantineIdError {}

impl QuarantineId {
    pub const fn from_u128(value: u128) -> Self {
        Self(value)
    }

    pub const fn as_u128(self) -> u128 {
        self.0
    }

    pub fn parse(text: &str) -> Result<Self, QuarantineIdError> {
        if text.len() != 32 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(QuarantineIdError);
        }
        u128::from_str_radix(text, 16)
            .map(Self)
            .map_err(|_| QuarantineIdError)
    }
}

impl fmt::Display for QuarantineId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineEntryError {
    NotSha256,
    EmptyThreatName,
}

impl fmt::Display for QuarantineEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSha256 => write!(f, "l'empreinte de quarantaine doit être un SHA-256"),
            Self::EmptyThreatName => write!(f, "le nom de la menace est vide"),
        }
    }
}

impl std::error::Error for QuarantineEntryError {}

/// Fichier mis en quarantaine : de quoi le reconnaître et le restaurer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineEntry {
    id: QuarantineId,
    original_path: FilePath,
    sha256: FileHash,
    threat_name: String,
    score: ThreatScore,
    quarantined_at: u64,
}

impl QuarantineEntry {
    pub fn new(
        id: QuarantineId,
        original_path: FilePath,
        sha256: FileHash,
        threat_name: impl Into<String>,
        score: ThreatScore,
        quarantined_at: u64,
    ) -> Result<Self, QuarantineEntryError> {
        if sha256.algorithm() != HashAlgorithm::Sha256 {
            return Err(QuarantineEntryError::NotSha256);
        }
        let threat_name = threat_name.into();
        if threat_name.trim().is_empty() {
            return Err(QuarantineEntryError::EmptyThreatName);
        }
        Ok(Self {
            id,
            original_path,
            sha256,
            threat_name,
            score,
            quarantined_at,
        })
    }

    pub const fn id(&self) -> QuarantineId {
        self.id
    }

    pub fn original_path(&self) -> &FilePath {
        &self.original_path
    }

    pub fn sha256(&self) -> &FileHash {
        &self.sha256
    }

    pub fn threat_name(&self) -> &str {
        &self.threat_name
    }

    pub const fn score(&self) -> ThreatScore {
        self.score
    }

    /// Secondes depuis l'époque Unix.
    pub const fn quarantined_at(&self) -> u64 {
        self.quarantined_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha(algorithm: HashAlgorithm) -> FileHash {
        FileHash::from_digest(algorithm, [5; 32])
    }

    fn entry(
        algorithm: HashAlgorithm,
        name: &str,
    ) -> Result<QuarantineEntry, QuarantineEntryError> {
        QuarantineEntry::new(
            QuarantineId::from_u128(1),
            FilePath::new("/a/b").unwrap(),
            sha(algorithm),
            name,
            ThreatScore::new(90).unwrap(),
            1_700_000_000,
        )
    }

    #[test]
    fn an_identifier_roundtrips_through_text() {
        let id = QuarantineId::from_u128(0xabc);
        let text = id.to_string();
        assert_eq!(text.len(), 32);
        assert_eq!(QuarantineId::parse(&text), Ok(id));
        assert_eq!(
            QuarantineId::parse(&QuarantineId::from_u128(u128::MAX).to_string())
                .unwrap()
                .as_u128(),
            u128::MAX
        );
    }

    #[test]
    fn only_canonical_identifiers_are_accepted() {
        let valid = "0".repeat(32);
        assert!(QuarantineId::parse(&valid).is_ok());
        for bad in [
            "",
            "abc",
            &"0".repeat(31),
            &"0".repeat(33),
            &"A".repeat(32),
            &"g".repeat(32),
            "../../etc/passwd",
            &format!("+{}", "0".repeat(31)),
            &format!("{}\n", "0".repeat(31)),
            &format!("{}/", "0".repeat(31)),
        ] {
            assert_eq!(QuarantineId::parse(bad), Err(QuarantineIdError), "{bad:?}");
        }
    }

    #[test]
    fn an_entry_exposes_its_fields() {
        let e = entry(HashAlgorithm::Sha256, "Test.Threat").unwrap();
        assert_eq!(e.id(), QuarantineId::from_u128(1));
        assert_eq!(e.original_path().as_path(), std::path::Path::new("/a/b"));
        assert_eq!(
            (e.threat_name(), e.score().value(), e.quarantined_at()),
            ("Test.Threat", 90, 1_700_000_000)
        );
        assert_eq!(e.sha256(), &sha(HashAlgorithm::Sha256));
    }

    #[test]
    fn an_entry_needs_a_sha256_and_a_threat_name() {
        assert_eq!(
            entry(HashAlgorithm::Blake3, "X"),
            Err(QuarantineEntryError::NotSha256)
        );
        assert_eq!(
            entry(HashAlgorithm::Sha256, "  "),
            Err(QuarantineEntryError::EmptyThreatName)
        );
    }
}
