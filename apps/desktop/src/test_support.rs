use antivirus_core::application::domain::detection::DetectionVerdict;
use antivirus_core::application::domain::file::FilePath;
use antivirus_core::application::domain::scanning::{Scan, ScanId};
use antivirus_core::application::use_cases::{ScanCoverage, ScanReport};

/// Rapport final fabriqué pour les tests.
pub fn report(analyzed: u64, failed: u64, coverage: ScanCoverage) -> ScanReport {
    let mut scan = Scan::start(ScanId::from_u128(1), FilePath::new("/r").unwrap());
    for _ in 0..analyzed {
        scan.record_analysis(&DetectionVerdict::NotDetected);
    }
    for _ in 0..failed {
        scan.record_failure();
    }
    ScanReport {
        scan: scan.complete(),
        failures: Vec::new(),
        coverage,
    }
}
