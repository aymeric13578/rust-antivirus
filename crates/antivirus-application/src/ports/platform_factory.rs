use super::{DirectoryWalker, FileContentReader, SecureRandom};

/// Port (Abstract Factory) : les adaptateurs propres à un système d'exploitation.
/// Chaque plateforme (Linux, plus tard Windows et macOS) en fournit une implémentation.
pub trait PlatformFactory: Send + Sync {
    fn name(&self) -> &'static str;
    fn file_reader(&self) -> Box<dyn FileContentReader>;
    fn directory_walker(&self) -> Box<dyn DirectoryWalker>;
    fn secure_random(&self) -> Box<dyn SecureRandom>;
}
