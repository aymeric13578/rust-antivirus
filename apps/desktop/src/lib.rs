//! Application de bureau : état et contrôleur, indépendants de l'interface graphique (ADR-033).
pub mod config;
pub mod controller;
pub mod state;

#[cfg(test)]
mod test_support;
