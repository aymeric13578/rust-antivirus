use super::ThreatScore;

/// Résultat d'une détection. Il n'existe volontairement PAS de variante `Clean` :
/// l'absence de correspondance ne prouve pas qu'un fichier est sûr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectionVerdict {
    Detected {
        threat_name: String,
        score: ThreatScore,
    },
    NotDetected,
}

impl DetectionVerdict {
    pub const fn is_detected(&self) -> bool {
        matches!(self, Self::Detected { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detected_reports_detection() {
        let v = DetectionVerdict::Detected {
            threat_name: "Test.EICAR".into(),
            score: ThreatScore::new(100).unwrap(),
        };
        assert!(v.is_detected());
    }

    #[test]
    fn not_detected_is_not_a_safety_claim() {
        assert!(!DetectionVerdict::NotDetected.is_detected());
    }
}
