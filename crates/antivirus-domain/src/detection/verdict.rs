use super::{Severity, ThreatScore};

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

    /// Sévérité de la détection ; `None` s'il n'y a pas de détection.
    pub fn severity(&self) -> Option<Severity> {
        match self {
            Self::Detected { score, .. } => Some(Severity::from_score(*score)),
            Self::NotDetected => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detected(score: u8) -> DetectionVerdict {
        DetectionVerdict::Detected {
            threat_name: "Test".into(),
            score: ThreatScore::new(score).unwrap(),
        }
    }

    #[test]
    fn detected_reports_detection() {
        assert!(detected(100).is_detected());
    }

    #[test]
    fn not_detected_is_not_a_safety_claim() {
        assert!(!DetectionVerdict::NotDetected.is_detected());
    }

    #[test]
    fn severity_follows_the_score() {
        assert_eq!(detected(40).severity(), Some(Severity::Suspicious));
        assert_eq!(detected(90).severity(), Some(Severity::Malicious));
        assert_eq!(DetectionVerdict::NotDetected.severity(), None);
    }
}
