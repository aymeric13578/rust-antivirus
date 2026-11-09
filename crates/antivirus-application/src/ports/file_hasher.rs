use std::io::Read;

use antivirus_domain::file::FileDigests;

use crate::error::FileAccessError;

/// Résultat du hachage : empreintes et nombre d'octets réellement lus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashedContent {
    pub digests: FileDigests,
    pub bytes_read: u64,
}

/// Port : calcule toutes les empreintes en UNE seule passe sur le flux.
pub trait FileHasher: Send + Sync {
    fn hash(&self, content: &mut dyn Read) -> Result<HashedContent, FileAccessError>;
}
