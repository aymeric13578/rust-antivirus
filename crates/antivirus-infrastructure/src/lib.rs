//! Adaptateurs techniques : hachage, dépôts de signatures (mémoire, SQLite), import.
mod hashing;
mod import;
mod repositories;
#[cfg(test)]
mod test_support;

pub use hashing::StreamingHasher;
pub use import::{ImportError, ImportReport, MAX_INPUT_BYTES, RejectedLine, import_signature_file};
pub use repositories::{InMemorySignatureRepository, SqliteSignatureRepository, write_exposure};
