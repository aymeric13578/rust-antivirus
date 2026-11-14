use super::ThreatScore;

/// Score à partir duquel une détection est une menace plutôt qu'un simple soupçon.
pub const MALICIOUS_THRESHOLD: u8 = 70;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Indice de comportement suspect, pas une menace confirmée.
    Suspicious,
    Malicious,
}

impl Severity {
    pub const fn from_score(score: ThreatScore) -> Self {
        if score.value() >= MALICIOUS_THRESHOLD {
            Self::Malicious
        } else {
            Self::Suspicious
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn severity(score: u8) -> Severity {
        Severity::from_score(ThreatScore::new(score).unwrap())
    }

    #[test]
    fn the_threshold_is_exact() {
        assert_eq!(severity(0), Severity::Suspicious);
        assert_eq!(severity(MALICIOUS_THRESHOLD - 1), Severity::Suspicious);
        assert_eq!(severity(MALICIOUS_THRESHOLD), Severity::Malicious);
        assert_eq!(severity(100), Severity::Malicious);
    }

    #[test]
    fn malicious_ranks_above_suspicious() {
        assert!(Severity::Malicious > Severity::Suspicious);
    }
}
