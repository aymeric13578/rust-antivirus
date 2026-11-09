use std::fmt;

/// Identité d'une analyse. La génération (UUID, aléatoire…) est un détail
/// d'infrastructure : le domaine ne fait que porter la valeur.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScanId(u128);

impl ScanId {
    pub const fn from_u128(value: u128) -> Self {
        Self(value)
    }
    pub const fn as_u128(self) -> u128 {
        self.0
    }
}

impl fmt::Display for ScanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "scan-{:032x}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_is_fixed_width() {
        assert_eq!(
            ScanId::from_u128(255).to_string(),
            "scan-000000000000000000000000000000ff"
        );
    }

    #[test]
    fn roundtrip() {
        assert_eq!(ScanId::from_u128(42).as_u128(), 42);
    }
}
