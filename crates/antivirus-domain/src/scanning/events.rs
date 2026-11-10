use crate::detection::{DetectionVerdict, ThreatScore};
use crate::file::FilePath;

use super::{ScanCounters, ScanId};

/// Événements du contexte Scanning.
/// Tout `ScanStarted` est suivi d'un `ScanCompleted` ou d'un `ScanFailed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanEvent {
    ScanStarted {
        scan_id: ScanId,
        root: FilePath,
    },
    FileAnalyzed {
        scan_id: ScanId,
        path: FilePath,
        verdict: DetectionVerdict,
    },
    ThreatDetected {
        scan_id: ScanId,
        path: FilePath,
        threat_name: String,
        score: ThreatScore,
    },
    FileFailed {
        scan_id: ScanId,
        path: FilePath,
        reason: String,
    },
    ScanCompleted {
        scan_id: ScanId,
        counters: ScanCounters,
    },
    ScanFailed {
        scan_id: ScanId,
        reason: String,
    },
}
