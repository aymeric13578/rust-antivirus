use std::fmt;

/// Score de menace entre 0 et 100 inclus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ThreatScore(u8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreatScoreError(pub u8);

impl fmt::Display for ThreatScoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "score {} hors de l'intervalle 0..=100", self.0)
    }
}

impl std::error::Error for ThreatScoreError {}

impl ThreatScore {
    pub const MAX: u8 = 100;

    pub const fn new(value: u8) -> Result<Self, ThreatScoreError> {
        if value > Self::MAX {
            Err(ThreatScoreError(value))
        } else {
            Ok(Self(value))
        }
    }

    pub const fn value(self) -> u8 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds() {
        assert!(ThreatScore::new(0).is_ok());
        assert!(ThreatScore::new(100).is_ok());
        assert_eq!(ThreatScore::new(101), Err(ThreatScoreError(101)));
    }
}
