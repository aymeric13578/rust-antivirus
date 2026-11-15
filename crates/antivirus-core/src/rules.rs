//! Chargement des règles signées (voir ADR-031).
use std::fmt;
use std::path::Path;

use antivirus_application::ports::ContentVerifier;
use antivirus_detection::RuleSet;

use crate::signing::read_limited;

const MAX_RULES_FILE_BYTES: u64 = 1024 * 1024;
const MAX_SIGNATURE_FILE_BYTES: u64 = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesError(String);

impl fmt::Display for RulesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for RulesError {}

fn fail(msg: impl fmt::Display) -> RulesError {
    RulesError(msg.to_string())
}

/// Lit, VÉRIFIE la signature, puis seulement analyse les règles. Jamais de règle non signée.
pub fn load_signed_rules(
    rules: &Path,
    signature: &Path,
    verifier: &dyn ContentVerifier,
) -> Result<RuleSet, RulesError> {
    let bytes = read_limited(rules, MAX_RULES_FILE_BYTES).map_err(fail)?;
    let signature_bytes = read_limited(signature, MAX_SIGNATURE_FILE_BYTES).map_err(fail)?;
    verifier
        .verify(&bytes, &signature_bytes)
        .map_err(|e| fail(format!("règles non fiables : {e}")))?;
    let text = String::from_utf8(bytes).map_err(|_| fail("règles : UTF-8 invalide"))?;
    RuleSet::parse(&text).map_err(fail)
}
