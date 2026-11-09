//! Adaptateurs techniques : hachage, dépôts de signatures, (plus tard) SQLite et système de fichiers.
mod hashing;
mod repositories;

pub use hashing::StreamingHasher;
pub use repositories::InMemorySignatureRepository;
