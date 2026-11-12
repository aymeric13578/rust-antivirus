use std::io::Read;

use antivirus_domain::file::{FilePath, FileSize};

use crate::error::FileAccessError;

/// Fichier ouvert : sa taille provient du descripteur déjà ouvert.
pub struct OpenedFile {
    size: FileSize,
    content: Box<dyn Read + Send>,
}

impl OpenedFile {
    pub fn new(size: FileSize, content: Box<dyn Read + Send>) -> Self {
        Self { size, content }
    }

    pub fn size(&self) -> FileSize {
        self.size
    }

    pub fn into_content(self) -> Box<dyn Read + Send> {
        self.content
    }
}

/// Port : ouverture sécurisée d'un fichier.
///
/// Contrat imposé aux adaptateurs :
/// - la taille doit venir du fichier ouvert (fstat), jamais d'un stat séparé sur le chemin ;
/// - seuls les fichiers réguliers sont acceptés (`NotARegularFile` sinon) ;
/// - la politique sur les liens symboliques est décidée par l'adaptateur et documentée.
pub trait FileContentReader: Send + Sync {
    fn open(&self, path: &FilePath) -> Result<OpenedFile, FileAccessError>;
}

/// Permet de choisir l'implémentation à l'exécution (fournie par `PlatformFactory`).
impl FileContentReader for Box<dyn FileContentReader> {
    fn open(&self, path: &FilePath) -> Result<OpenedFile, FileAccessError> {
        (**self).open(path)
    }
}
