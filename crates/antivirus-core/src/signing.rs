//! Outils de clés et de signature, et construction du TrustStore (voir ADR-015, ADR-032).
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use antivirus_application::ports::{ContentVerifier, SecureRandom, SignatureDomain};
use antivirus_infrastructure::MAX_INPUT_BYTES;
use antivirus_platform::current_platform;
use antivirus_security::{
    Ed25519Signer, Ed25519Verifier, TrustedKey, parse_private_key, parse_trust_file,
    render_private_key, render_public_key,
};

/// Clés de confiance embarquées dans le binaire.
/// VIDE tant qu'aucune clé de production n'existe : la confiance vient alors de `--trust`.
const EMBEDDED_KEYS: &[(&str, [u8; 32])] = &[];

const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyToolError(String);

impl fmt::Display for KeyToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for KeyToolError {}

fn fail(msg: impl fmt::Display) -> KeyToolError {
    KeyToolError(msg.to_string())
}

pub(crate) fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>, KeyToolError> {
    let io = |e: std::io::Error| fail(format!("{} : {e}", path.display()));
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(io)?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() as u64 > limit {
        return Err(fail(format!(
            "{} : fichier trop volumineux",
            path.display()
        )));
    }
    Ok(bytes)
}

fn read_text(path: &Path, limit: u64) -> Result<String, KeyToolError> {
    String::from_utf8(read_limited(path, limit)?)
        .map_err(|_| fail(format!("{} : UTF-8 invalide", path.display())))
}

/// Crée un fichier qui ne doit pas exister (O_EXCL : jamais d'écrasement, ni via un lien).
pub(crate) fn write_new(path: &Path, data: &[u8], mode: u32) -> Result<(), KeyToolError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let io = |e: std::io::Error| fail(format!("{} : {e}", path.display()));
    options.open(path).map_err(io)?.write_all(data).map_err(io)
}

/// Construit le vérifieur : clés embarquées + fichier de confiance éventuel.
/// Refuse de fonctionner sans aucune clé.
pub fn build_verifier(trust_file: Option<&Path>) -> Result<Box<dyn ContentVerifier>, KeyToolError> {
    let mut keys = Vec::new();
    for (id, key) in EMBEDDED_KEYS {
        keys.push(TrustedKey::new(*id, *key).map_err(fail)?);
    }
    if let Some(path) = trust_file {
        keys.extend(parse_trust_file(&read_text(path, MAX_KEY_FILE_BYTES)?).map_err(fail)?);
    }
    if keys.is_empty() {
        return Err(fail(
            "aucune clé de confiance : indiquez un fichier avec --trust",
        ));
    }
    Ok(Box::new(Ed25519Verifier::new(keys).map_err(fail)?))
}

fn generate_with(
    random: &dyn SecureRandom,
    key_id: &str,
    private_path: &Path,
    public_path: &Path,
) -> Result<(), KeyToolError> {
    let mut seed = [0u8; 32];
    random
        .fill(&mut seed)
        .map_err(|e| fail(format!("aléa indisponible : {e}")))?;
    let signer = Ed25519Signer::from_seed(key_id, seed).map_err(fail)?;
    write_new(
        private_path,
        render_private_key(key_id, &seed).as_bytes(),
        0o600,
    )?;
    write_new(
        public_path,
        render_public_key(key_id, &signer.public_key()).as_bytes(),
        0o644,
    )
}

/// Génère une paire de clés. La clé privée est créée en 0600 ; aucun fichier existant n'est écrasé.
pub fn generate_key_pair(
    key_id: &str,
    private_path: &Path,
    public_path: &Path,
) -> Result<(), KeyToolError> {
    generate_with(
        &*current_platform().secure_random(),
        key_id,
        private_path,
        public_path,
    )
}

fn sign_file(
    domain: SignatureDomain,
    private_path: &Path,
    content_path: &Path,
    signature_path: &Path,
    version: u64,
) -> Result<String, KeyToolError> {
    if version == 0 {
        return Err(fail("la version doit être >= 1"));
    }
    let signer = parse_private_key(&read_text(private_path, MAX_KEY_FILE_BYTES)?).map_err(fail)?;
    let content = read_limited(content_path, MAX_INPUT_BYTES)?;
    write_new(
        signature_path,
        signer.sign(domain, version, &content).as_bytes(),
        0o644,
    )?;
    Ok(signer.key_id().to_string())
}

/// Signe une liste de signatures (jamais d'écrasement). Rend l'identifiant de la clé.
pub fn sign_list_file(
    private_path: &Path,
    list_path: &Path,
    signature_path: &Path,
    version: u64,
) -> Result<String, KeyToolError> {
    sign_file(
        SignatureDomain::SignatureList,
        private_path,
        list_path,
        signature_path,
        version,
    )
}

/// Signe un fichier de règles (domaine distinct de celui des listes).
pub fn sign_rules_file(
    private_path: &Path,
    rules_path: &Path,
    signature_path: &Path,
    version: u64,
) -> Result<String, KeyToolError> {
    sign_file(
        SignatureDomain::RuleSet,
        private_path,
        rules_path,
        signature_path,
        version,
    )
}
