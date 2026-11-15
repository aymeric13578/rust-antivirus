//! Chargement des règles signées, avec anti-rollback (voir ADR-031, ADR-032).
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use antivirus_application::ports::{ContentVerifier, SignatureDomain};
use antivirus_detection::RuleSet;

use crate::signing::{read_limited, write_new};

const MAX_RULES_FILE_BYTES: u64 = 1024 * 1024;
const MAX_SIGNATURE_FILE_BYTES: u64 = 1024;
const STATE_FORMAT: &str = "antivirus-state-v1";
const MAX_STATE_BYTES: u64 = 256;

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

/// Lit, VÉRIFIE la signature (domaine « règles »), puis seulement analyse les règles.
fn load_verified(
    rules: &Path,
    signature: &Path,
    verifier: &dyn ContentVerifier,
) -> Result<(RuleSet, u64), RulesError> {
    let bytes = read_limited(rules, MAX_RULES_FILE_BYTES).map_err(fail)?;
    let signature_bytes = read_limited(signature, MAX_SIGNATURE_FILE_BYTES).map_err(fail)?;
    let verified = verifier
        .verify(SignatureDomain::RuleSet, &bytes, &signature_bytes)
        .map_err(|e| fail(format!("règles non fiables : {e}")))?;
    let text = String::from_utf8(bytes).map_err(|_| fail("règles : UTF-8 invalide"))?;
    Ok((RuleSet::parse(&text).map_err(fail)?, verified.version))
}

/// Règles signées, sans mémoire de version (pas d'anti-rollback).
pub fn load_signed_rules(
    rules: &Path,
    signature: &Path,
    verifier: &dyn ContentVerifier,
) -> Result<RuleSet, RulesError> {
    load_verified(rules, signature, verifier).map(|(set, _)| set)
}

/// Règles signées avec anti-rollback : une version inférieure à la dernière vue est refusée.
/// L'état n'est écrit qu'après vérification complète.
pub fn load_signed_rules_with_state(
    rules: &Path,
    signature: &Path,
    state: &Path,
    verifier: &dyn ContentVerifier,
) -> Result<RuleSet, RulesError> {
    let (set, version) = load_verified(rules, signature, verifier)?;
    let last = read_state(state)?;
    if let Some(last) = last
        && version < last
    {
        return Err(fail(format!(
            "règles : version {version} inférieure à la dernière version vue ({last}) : \
             retour en arrière refusé"
        )));
    }
    if last != Some(version) {
        write_state(state, version)?;
    }
    Ok(set)
}

fn read_state(path: &Path) -> Result<Option<u64>, RulesError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(fail(format!("état des règles illisible : {e}"))),
        Ok(meta) if !meta.is_file() => {
            return Err(fail("l'état des règles doit être un fichier régulier"));
        }
        Ok(_) => {}
    }
    let bytes = read_limited(path, MAX_STATE_BYTES).map_err(fail)?;
    let text = String::from_utf8(bytes).map_err(|_| fail("état des règles : UTF-8 invalide"))?;
    let mut tokens = text.split_whitespace();
    let (Some(format), Some(version), None) = (tokens.next(), tokens.next(), tokens.next()) else {
        return Err(fail("état des règles mal formé"));
    };
    if format != STATE_FORMAT || version.len() > 20 || !version.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(fail("état des règles mal formé"));
    }
    version
        .parse::<u64>()
        .ok()
        .filter(|v| *v >= 1)
        .map(Some)
        .ok_or_else(|| fail("état des règles : version invalide"))
}

/// Fichier temporaire (0600, O_EXCL) puis `rename` : jamais d'état à moitié écrit.
fn write_state(path: &Path, version: u64) -> Result<(), RulesError> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(fail(format!("état des règles : {e}"))),
    }
    write_new(
        &tmp,
        format!("{STATE_FORMAT} {version}\n").as_bytes(),
        0o600,
    )
    .map_err(fail)?;
    fs::rename(&tmp, path).map_err(|e| fail(format!("état des règles : {e}")))
}
