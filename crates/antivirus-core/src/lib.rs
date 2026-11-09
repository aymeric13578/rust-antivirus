//! Composition root : assemble les implémentations concrètes (voir ADR-008).
//! Les applications (cli, desktop) ne dépendent que de cette crate.
pub use antivirus_application as application;

use std::time::{SystemTime, UNIX_EPOCH};

use antivirus_application::domain::detection::ThreatScore;
use antivirus_application::domain::file::{FileHash, FileSize, HashAlgorithm};
use antivirus_application::domain::scanning::ScanId;
use antivirus_application::domain::signature::Signature;
use antivirus_application::ports::EventPublisher;
use antivirus_application::use_cases::{AnalyzeFileUseCase, ScanDirectoryUseCase};
use antivirus_detection::MagicBytesDetector;
use antivirus_infrastructure::{InMemorySignatureRepository, StreamingHasher};
use antivirus_platform::{LinuxDirectoryWalker, LinuxFileReader};

/// Taille maximale analysée par défaut : 256 Mio.
pub const DEFAULT_MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;

/// SHA-256 du fichier de test EICAR (68 octets, sans retour à la ligne).
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

pub type DefaultAnalyzer = AnalyzeFileUseCase<
    LinuxFileReader,
    MagicBytesDetector,
    StreamingHasher,
    InMemorySignatureRepository,
>;

/// Signatures de test embarquées pour le premier jalon.
fn builtin_signatures() -> Vec<Signature> {
    let hash =
        FileHash::from_hex(HashAlgorithm::Sha256, EICAR_SHA256).expect("constante EICAR valide");
    let score = ThreatScore::new(100).expect("score valide");
    vec![Signature::new(hash, "Test.EICAR", score).expect("signature valide")]
}

pub fn default_analyzer() -> DefaultAnalyzer {
    AnalyzeFileUseCase::new(
        LinuxFileReader,
        MagicBytesDetector,
        StreamingHasher,
        InMemorySignatureRepository::new(builtin_signatures()),
        FileSize::new(DEFAULT_MAX_FILE_SIZE),
    )
}

pub fn default_scanner<P: EventPublisher>(
    publisher: P,
) -> ScanDirectoryUseCase<LinuxDirectoryWalker, DefaultAnalyzer, P> {
    ScanDirectoryUseCase::new(LinuxDirectoryWalker, default_analyzer(), publisher)
}

/// Identifiant de scan : horloge (ns) et PID. Unique en pratique, PAS un secret.
pub fn new_scan_id() -> ScanId {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    ScanId::from_u128((nanos << 32) | u128::from(std::process::id()))
}
