use std::fmt;

/// Taille d'un fichier en octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileSize(u64);

impl FileSize {
    pub const fn new(bytes: u64) -> Self {
        Self(bytes)
    }
    pub const fn bytes(self) -> u64 {
        self.0
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for FileSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} B", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_is_detected() {
        assert!(FileSize::new(0).is_empty());
        assert!(!FileSize::new(1).is_empty());
    }

    #[test]
    fn sizes_are_ordered() {
        assert!(FileSize::new(1) < FileSize::new(2));
    }
}
