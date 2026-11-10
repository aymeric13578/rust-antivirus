//! Adaptateurs techniques : hachage, dépôts de signatures (mémoire, SQLite), import.
mod hashing;
mod import;
mod repositories;

pub use hashing::StreamingHasher;
pub use import::{ImportError, ImportReport, RejectedLine, import_signature_file};
pub use repositories::{InMemorySignatureRepository, SqliteSignatureRepository, write_exposure};
