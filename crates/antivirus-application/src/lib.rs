//! Couche application : cas d'usage, commandes et ports.
//! Le domaine est ré-exporté pour `core` (voir ADR-008).
pub use antivirus_domain as domain;

pub mod commands;
pub mod error;
pub mod ports;
pub mod quarantine;
pub mod use_cases;
