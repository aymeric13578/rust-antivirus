use std::fmt;
use std::path::{Path, PathBuf};

/// Emplacement d'un fichier. Ce n'est PAS l'identité du fichier :
/// un fichier peut être déplacé ou remplacé (voir FileHash).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FilePath(PathBuf);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePathError {
    Empty,
    ContainsNul,
}

impl fmt::Display for FilePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "le chemin est vide"),
            Self::ContainsNul => write!(f, "le chemin contient un octet NUL"),
        }
    }
}

impl std::error::Error for FilePathError {}

impl FilePath {
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, FilePathError> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(FilePathError::Empty);
        }
        if path.to_string_lossy().contains('\0') {
            return Err(FilePathError::ContainsNul);
        }
        Ok(Self(path))
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

impl fmt::Display for FilePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.display())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_path() {
        assert_eq!(FilePath::new(""), Err(FilePathError::Empty));
    }

    #[test]
    fn rejects_nul_byte() {
        assert_eq!(FilePath::new("a\0b"), Err(FilePathError::ContainsNul));
    }

    #[test]
    fn accepts_regular_path() {
        let p = FilePath::new("/tmp/sample.bin").unwrap();
        assert_eq!(p.as_path(), Path::new("/tmp/sample.bin"));
    }
}
