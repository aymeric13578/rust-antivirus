use antivirus_domain::file::FileType;

/// Nombre maximal d'octets de début de fichier fournis au détecteur.
pub const HEADER_LEN: usize = 512;

/// Port : identifie un format à partir des premiers octets du contenu.
/// Le détecteur ne reçoit jamais le nom du fichier.
pub trait FileTypeDetector: Send + Sync {
    fn detect(&self, header: &[u8]) -> FileType;
}
