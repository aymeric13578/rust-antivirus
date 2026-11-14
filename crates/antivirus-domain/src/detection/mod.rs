mod severity;
mod threat_score;
mod verdict;

pub use severity::{MALICIOUS_THRESHOLD, Severity};
pub use threat_score::{ThreatScore, ThreatScoreError};
pub use verdict::DetectionVerdict;
