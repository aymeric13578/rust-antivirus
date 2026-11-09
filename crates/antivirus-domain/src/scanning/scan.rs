use crate::detection::DetectionVerdict;
use crate::file::FilePath;

use super::ScanId;

/// Compteurs d'un scan. `failed` = fichiers qui n'ont pas pu être analysés.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanCounters {
    pub analyzed: u64,
    pub detected: u64,
    pub failed: u64,
}

/// Scan en cours. Il ne peut être modifié que tant qu'il tourne :
/// `complete` le consomme et produit un `CompletedScan` immuable.
#[derive(Debug)]
pub struct Scan {
    id: ScanId,
    root: FilePath,
    counters: ScanCounters,
}

impl Scan {
    pub fn start(id: ScanId, root: FilePath) -> Self {
        Self {
            id,
            root,
            counters: ScanCounters::default(),
        }
    }

    pub const fn id(&self) -> ScanId {
        self.id
    }

    pub const fn counters(&self) -> ScanCounters {
        self.counters
    }

    pub fn record_analysis(&mut self, verdict: &DetectionVerdict) {
        self.counters.analyzed = self.counters.analyzed.saturating_add(1);
        if verdict.is_detected() {
            self.counters.detected = self.counters.detected.saturating_add(1);
        }
    }

    pub fn record_failure(&mut self) {
        self.counters.failed = self.counters.failed.saturating_add(1);
    }

    pub fn complete(self) -> CompletedScan {
        CompletedScan {
            id: self.id,
            root: self.root,
            counters: self.counters,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedScan {
    id: ScanId,
    root: FilePath,
    counters: ScanCounters,
}

impl CompletedScan {
    pub const fn id(&self) -> ScanId {
        self.id
    }

    pub fn root(&self) -> &FilePath {
        &self.root
    }

    pub const fn counters(&self) -> ScanCounters {
        self.counters
    }

    /// Vrai seulement si aucun fichier n'a échoué. Même alors,
    /// cela ne signifie pas que les fichiers sont sûrs.
    pub const fn fully_analyzed(&self) -> bool {
        self.counters.failed == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::ThreatScore;

    fn scan() -> Scan {
        Scan::start(ScanId::from_u128(1), FilePath::new("/root").unwrap())
    }

    fn detected() -> DetectionVerdict {
        DetectionVerdict::Detected {
            threat_name: "T".into(),
            score: ThreatScore::new(50).unwrap(),
        }
    }

    #[test]
    fn starts_with_zero_counters() {
        assert_eq!(scan().counters(), ScanCounters::default());
    }

    #[test]
    fn records_analysis_and_detection() {
        let mut s = scan();
        s.record_analysis(&DetectionVerdict::NotDetected);
        s.record_analysis(&detected());
        assert_eq!(
            s.counters(),
            ScanCounters {
                analyzed: 2,
                detected: 1,
                failed: 0
            }
        );
    }

    #[test]
    fn failures_are_counted_separately() {
        let mut s = scan();
        s.record_failure();
        assert_eq!(
            s.counters(),
            ScanCounters {
                analyzed: 0,
                detected: 0,
                failed: 1
            }
        );
    }

    #[test]
    fn completed_scan_reports_coverage() {
        let clean = scan().complete();
        assert!(clean.fully_analyzed());

        let mut s = scan();
        s.record_failure();
        let partial = s.complete();
        assert!(!partial.fully_analyzed());
        assert_eq!(partial.id(), ScanId::from_u128(1));
        assert_eq!(partial.root().as_path(), std::path::Path::new("/root"));
    }
}
