//! Adaptateurs techniques : hachage, dépôts de signatures (mémoire, SQLite).
mod hashing;
mod repositories;

pub use hashing::StreamingHasher;
pub use repositories::{InMemorySignatureRepository, SqliteSignatureRepository};
