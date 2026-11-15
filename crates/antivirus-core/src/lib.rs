//! Composition root : assemble les implémentations concrètes (voir ADR-008).
//! Les applications (cli, desktop) ne dépendent que de cette crate.
pub use antivirus_application as application;
pub use antivirus_detection::RuleSet;
pub use antivirus_infrastructure::{
    ImportError, ImportReport, RejectedLine, import_signature_file, write_exposure,
};

mod rules;
mod signing;
pub use rules::{RulesError, load_signed_rules, load_signed_rules_with_state};
pub use signing::{
    KeyToolError, build_verifier, generate_key_pair, sign_list_file, sign_rules_file,
};

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use antivirus_application::domain::detection::ThreatScore;
use antivirus_application::domain::file::{FileHash, FileSize, HashAlgorithm};
use antivirus_application::domain::scanning::ScanId;
use antivirus_application::domain::signature::Signature;
use antivirus_application::error::SignatureRepositoryError;
use antivirus_application::ports::{
    ContentVerifier, DetectionStrategy, DirectoryWalker, EventPublisher, FileContentReader,
    SignatureRepository,
};
use antivirus_application::use_cases::{AnalyzeFileUseCase, ScanDirectoryUseCase};
use antivirus_detection::{DetectionEngine, MagicBytesDetector, SignatureStrategy};
use antivirus_infrastructure::{
    InMemorySignatureRepository, SqliteSignatureRepository, StreamingHasher,
};
use antivirus_platform::current_platform;

/// Taille maximale analysée par défaut : 256 Mio.
pub const DEFAULT_MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;

/// SHA-256 du fichier de test EICAR (68 octets, sans retour à la ligne).
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

pub type DefaultAnalyzer = AnalyzeFileUseCase<
    Box<dyn FileContentReader>,
    MagicBytesDetector,
    StreamingHasher,
    Box<dyn DetectionStrategy>,
>;

/// Signatures de test embarquées (jamais écrites en base : le code est la source de confiance).
fn builtin_signatures() -> Vec<Signature> {
    let hash =
        FileHash::from_hex(HashAlgorithm::Sha256, EICAR_SHA256).expect("constante EICAR valide");
    let score = ThreatScore::new(100).expect("score valide");
    vec![Signature::new(hash, "Test.EICAR", score).expect("signature valide")]
}

/// Dépôt en mémoire : seulement la signature de test EICAR.
pub fn builtin_repository() -> Box<dyn SignatureRepository> {
    Box::new(InMemorySignatureRepository::new(builtin_signatures()))
}

/// Base authentifiée, et identifiant de la clé qui a signé sa liste.
pub struct OpenedDatabase {
    pub repository: Box<dyn SignatureRepository>,
    pub signed_by: String,
}

/// Ouvre une base de signatures SQLite en lecture seule et vérifie son authenticité.
pub fn open_signature_database(
    path: &Path,
    verifier: &dyn ContentVerifier,
) -> Result<OpenedDatabase, SignatureRepositoryError> {
    let database = SqliteSignatureRepository::open(path, verifier)?;
    let signed_by = database.signed_by().to_string();
    Ok(OpenedDatabase {
        repository: Box::new(database),
        signed_by,
    })
}

/// Le moteur de détection : c'est ici qu'on déclare les stratégies actives (ADR-018).
fn detection_engine(
    signatures: Box<dyn SignatureRepository>,
    rules: Option<RuleSet>,
) -> Box<dyn DetectionStrategy> {
    let mut strategies: Vec<Box<dyn DetectionStrategy>> = vec![
        Box::new(SignatureStrategy::new(signatures)),
        Box::new(
            antivirus_detection::ExecutableHeuristicStrategy::with_default_rules(
                antivirus_detection::ParserRegistry::standard(),
            ),
        ),
    ];
    if let Some(rules) = rules {
        strategies.push(Box::new(antivirus_detection::RuleStrategy::new(rules)));
    }
    Box::new(DetectionEngine::new(strategies).expect("au moins une stratégie est déclarée"))
}

pub fn analyzer_with(signatures: Box<dyn SignatureRepository>) -> DefaultAnalyzer {
    analyzer_with_rules(signatures, None)
}

/// Analyseur avec, en plus, des règles déjà authentifiées (voir `load_signed_rules`).
pub fn analyzer_with_rules(
    signatures: Box<dyn SignatureRepository>,
    rules: Option<RuleSet>,
) -> DefaultAnalyzer {
    AnalyzeFileUseCase::new(
        current_platform().file_reader(),
        MagicBytesDetector,
        StreamingHasher,
        detection_engine(signatures, rules),
        FileSize::new(DEFAULT_MAX_FILE_SIZE),
    )
}

pub fn default_analyzer() -> DefaultAnalyzer {
    analyzer_with(builtin_repository())
}

pub fn scanner_with<P: EventPublisher>(
    signatures: Box<dyn SignatureRepository>,
    publisher: P,
) -> ScanDirectoryUseCase<Box<dyn DirectoryWalker>, DefaultAnalyzer, P> {
    scanner_with_rules(signatures, None, publisher)
}

pub fn scanner_with_rules<P: EventPublisher>(
    signatures: Box<dyn SignatureRepository>,
    rules: Option<RuleSet>,
    publisher: P,
) -> ScanDirectoryUseCase<Box<dyn DirectoryWalker>, DefaultAnalyzer, P> {
    ScanDirectoryUseCase::new(
        current_platform().directory_walker(),
        analyzer_with_rules(signatures, rules),
        publisher,
    )
}

pub fn default_scanner<P: EventPublisher>(
    publisher: P,
) -> ScanDirectoryUseCase<Box<dyn DirectoryWalker>, DefaultAnalyzer, P> {
    scanner_with(builtin_repository(), publisher)
}

/// Identifiant de scan : horloge (ns) et PID. Unique en pratique, PAS un secret.
pub fn new_scan_id() -> ScanId {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    ScanId::from_u128((nanos << 32) | u128::from(std::process::id()))
}
