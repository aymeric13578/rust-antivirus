//! Sécurité : vérification de l'authenticité des données qui pilotent la détection.
mod ed25519;
mod envelope;
mod key_file;
mod trust_file;

pub use ed25519::{Ed25519Signer, Ed25519Verifier, TrustedKey};
pub use key_file::{parse_private_key, render_private_key};
pub use trust_file::{parse_trust_file, render_public_key};
