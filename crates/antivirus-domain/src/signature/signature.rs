use std::fmt;

use crate::detection::{DetectionVerdict, ThreatScore};
use crate::file::FileHash;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureError {
    EmptyThreatName,
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyThreatName => write!(f, "le nom de la menace est vide"),
        }
    }
}

impl std::error::Error for SignatureError {}

/// Règle de détection : « ce condensat correspond à cette menace ».
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    hash: FileHash,
    threat_name: String,
    score: ThreatScore,
}

impl Signature {
    pub fn new(
        hash: FileHash,
        threat_name: impl Into<String>,
        score: ThreatScore,
    ) -> Result<Self, SignatureError> {
        let threat_name = threat_name.into();
        if threat_name.trim().is_empty() {
            return Err(SignatureError::EmptyThreatName);
        }
        Ok(Self {
            hash,
            threat_name,
            score,
        })
    }

    pub fn hash(&self) -> &FileHash {
        &self.hash
    }

    pub fn threat_name(&self) -> &str {
        &self.threat_name
    }

    pub const fn score(&self) -> ThreatScore {
        self.score
    }

    /// Verdict produit quand cette signature correspond.
    pub fn verdict(&self) -> DetectionVerdict {
        DetectionVerdict::Detected {
            threat_name: self.threat_name.clone(),
            score: self.score,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::HashAlgorithm;

    fn hash() -> FileHash {
        FileHash::from_digest(HashAlgorithm::Sha256, [9; 32])
    }

    #[test]
    fn rejects_empty_threat_name() {
        assert_eq!(
            Signature::new(hash(), "", ThreatScore::new(50).unwrap()),
            Err(SignatureError::EmptyThreatName)
        );
    }

    #[test]
    fn rejects_blank_threat_name() {
        assert_eq!(
            Signature::new(hash(), "   ", ThreatScore::new(50).unwrap()),
            Err(SignatureError::EmptyThreatName)
        );
    }

    #[test]
    fn keeps_its_hash() {
        let s = Signature::new(hash(), "Test.A", ThreatScore::new(50).unwrap()).unwrap();
        assert_eq!(s.hash(), &hash());
    }

    #[test]
    fn verdict_carries_name_and_score() {
        let s = Signature::new(hash(), "Test.A", ThreatScore::new(70).unwrap()).unwrap();
        assert_eq!(
            s.verdict(),
            DetectionVerdict::Detected {
                threat_name: "Test.A".into(),
                score: ThreatScore::new(70).unwrap()
            }
        );
    }
}
