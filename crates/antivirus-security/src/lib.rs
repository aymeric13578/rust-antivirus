//! Sécurité : vérification de l'authenticité des données qui pilotent la détection.
mod ed25519;
mod envelope;

pub use ed25519::{Ed25519Signer, Ed25519Verifier, TrustedKey};
