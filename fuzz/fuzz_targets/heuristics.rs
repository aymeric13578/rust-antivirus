#![no_main]
use antivirus_application::ports::{DetectionStrategy, FileTypeDetector, DetectionSubject};
use antivirus_detection::{ExecutableHeuristicStrategy, MagicBytesDetector, ParserRegistry};
use antivirus_domain::file::{FileDigests, FilePath, FileSize};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let strategy = ExecutableHeuristicStrategy::with_default_rules(ParserRegistry::standard());
    let path = FilePath::new("/fuzz").unwrap();
    let digests = FileDigests::from_raw([0; 32], [0; 32]);
    let subject = DetectionSubject {
        path: &path,
        size: FileSize::new(data.len() as u64),
        file_type: MagicBytesDetector.detect(&data[..data.len().min(512)]),
        digests: &digests,
        content: Some(data),
    };
    // Un fichier hostile n'est jamais une panne de la stratégie (ADR-023).
    assert!(strategy.assess(&subject).is_ok());
});
