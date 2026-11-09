use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};

use antivirus_core::application::commands::{AnalyzeFileCommand, ScanDirectoryCommand};
use antivirus_core::application::domain::detection::{DetectionVerdict, ThreatScore};
use antivirus_core::application::domain::file::FilePath;
use antivirus_core::application::domain::scanning::{ScanCounters, ScanEvent};
use antivirus_core::application::ports::EventPublisher;
use antivirus_core::application::use_cases::{FileAnalysis, ScanReport};
use antivirus_core::{default_analyzer, default_scanner, new_scan_id};

const USAGE: &str = "usage : antivirus-cli analyze <fichier> | scan <dossier>";

fn main() -> ExitCode {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let mut args = std::env::args_os().skip(1);
    let (Some(command), Some(target), None) = (args.next(), args.next(), args.next()) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match command.to_str() {
        Some("analyze") => analyze(target.into()),
        Some("scan") => scan(target.into()),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn analyze(path: PathBuf) -> ExitCode {
    match default_analyzer().execute(AnalyzeFileCommand { path }) {
        Ok(analysis) => {
            println!("{}", render(&analysis));
            if analysis.verdict.is_detected() {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("erreur : {e}");
            ExitCode::from(2)
        }
    }
}

fn scan(root: PathBuf) -> ExitCode {
    let publisher = CliPublisher::default();
    let scanner = default_scanner(publisher.clone());
    match scanner.execute(ScanDirectoryCommand {
        scan_id: new_scan_id(),
        root,
    }) {
        Ok(report) => {
            println!("{}", render_scan(&report, &publisher.take_threats()));
            ExitCode::from(exit_status(report.scan.counters()))
        }
        Err(e) => {
            eprintln!("erreur : {e}");
            ExitCode::from(2)
        }
    }
}

/// 1 : menace ; 3 : aucune détection mais analyse incomplète ; 0 : aucune détection.
fn exit_status(counters: ScanCounters) -> u8 {
    if counters.detected > 0 {
        1
    } else if counters.failed > 0 {
        3
    } else {
        0
    }
}

struct Threat {
    path: FilePath,
    name: String,
    score: ThreatScore,
}

/// Reçoit les événements : journalise la progression et retient les menaces.
#[derive(Clone, Default)]
struct CliPublisher {
    threats: Arc<Mutex<Vec<Threat>>>,
}

impl CliPublisher {
    fn take_threats(&self) -> Vec<Threat> {
        std::mem::take(&mut *self.threats.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl EventPublisher for CliPublisher {
    fn publish(&self, event: ScanEvent) {
        match event {
            ScanEvent::ScanStarted { scan_id, root } => {
                tracing::info!(%scan_id, %root, "scan démarré");
            }
            ScanEvent::FileAnalyzed { path, .. } => tracing::debug!(%path, "fichier analysé"),
            // La menace est déjà journalisée par l'analyseur : on la retient pour le rapport.
            ScanEvent::ThreatDetected {
                path,
                threat_name,
                score,
                ..
            } => self
                .threats
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Threat {
                    path,
                    name: threat_name,
                    score,
                }),
            ScanEvent::FileFailed { path, reason, .. } => {
                tracing::warn!(%path, %reason, "fichier non analysé");
            }
            ScanEvent::ScanCompleted { scan_id, counters } => {
                tracing::info!(%scan_id, analyzed = counters.analyzed, detected = counters.detected, failed = counters.failed, "scan terminé");
            }
        }
    }
}

fn render(a: &FileAnalysis) -> String {
    let verdict = match &a.verdict {
        DetectionVerdict::Detected { threat_name, score } => {
            format!(
                "MENACE DÉTECTÉE : {threat_name} (score {}/100)",
                score.value()
            )
        }
        DetectionVerdict::NotDetected => {
            "Aucune détection (cela ne garantit pas que le fichier soit sûr)".to_string()
        }
    };
    format!(
        "Fichier : {}\nTaille  : {}\nFormat  : {}\nSHA-256 : {}\nBLAKE3  : {}\nVerdict : {verdict}",
        a.path,
        a.size,
        a.file_type.name(),
        a.digests.sha256.to_hex(),
        a.digests.blake3.to_hex(),
    )
}

fn render_scan(report: &ScanReport, threats: &[Threat]) -> String {
    let c = report.scan.counters();
    let mut lines = vec![
        format!("Dossier           : {}", report.scan.root()),
        format!("Fichiers analysés : {}", c.analyzed),
        format!("Détections        : {}", c.detected),
        format!("Non analysés      : {}", c.failed),
    ];
    for t in threats {
        lines.push(format!(
            "  MENACE : {} -> {} (score {}/100)",
            t.path,
            t.name,
            t.score.value()
        ));
    }
    for f in &report.failures {
        lines.push(format!("  non analysé : {} ({})", f.path, f.reason));
    }
    let hidden = c.failed.saturating_sub(report.failures.len() as u64);
    if hidden > 0 {
        lines.push(format!("  … et {hidden} autres non analysés"));
    }
    lines.push(if c.detected > 0 {
        format!("Bilan : {} menace(s) détectée(s)", c.detected)
    } else if c.failed > 0 {
        format!(
            "Bilan : aucune détection, mais analyse incomplète ({} non analysé(s))",
            c.failed
        )
    } else {
        "Bilan : aucune détection (cela ne garantit pas que les fichiers soient sûrs)".to_string()
    });
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use antivirus_core::application::domain::file::{FileDigests, FilePath, FileSize, FileType};
    use antivirus_core::application::domain::scanning::{Scan, ScanId};
    use antivirus_core::application::use_cases::FileFailure;

    use super::*;

    fn analysis(verdict: DetectionVerdict) -> FileAnalysis {
        FileAnalysis {
            path: FilePath::new("/tmp/x").unwrap(),
            size: FileSize::new(3),
            file_type: FileType::Unknown,
            digests: FileDigests::from_raw([0; 32], [0; 32]),
            verdict,
        }
    }

    fn report(analyzed: u64, failed: u64, failures: usize) -> ScanReport {
        let mut scan = Scan::start(ScanId::from_u128(1), FilePath::new("/r").unwrap());
        for _ in 0..analyzed {
            scan.record_analysis(&DetectionVerdict::NotDetected);
        }
        for _ in 0..failed {
            scan.record_failure();
        }
        let failures = (0..failures)
            .map(|i| FileFailure {
                path: FilePath::new(format!("/f{i}")).unwrap(),
                reason: "accès refusé".into(),
            })
            .collect();
        ScanReport {
            scan: scan.complete(),
            failures,
        }
    }

    #[test]
    fn not_detected_never_claims_the_file_is_safe() {
        let text = render(&analysis(DetectionVerdict::NotDetected));
        assert!(text.contains("Aucune détection"));
        assert!(text.contains("ne garantit pas"));
        assert!(!text.to_lowercase().contains("sain"));
    }

    #[test]
    fn scan_without_detection_never_claims_safety() {
        let text = render_scan(&report(3, 0, 0), &[]);
        assert!(text.contains("ne garantit pas"));
        assert!(!text.to_lowercase().contains("sain"));
    }

    #[test]
    fn incomplete_scan_is_flagged() {
        let text = render_scan(&report(3, 1, 1), &[]);
        assert!(text.contains("incomplète"));
        assert!(!text.contains("ne garantit pas"));
    }

    #[test]
    fn more_failures_than_listed_are_summarized() {
        let text = render_scan(&report(0, 150, 100), &[]);
        assert!(text.contains("50 autres"));
    }

    #[test]
    fn exit_status_priorities() {
        let c = |detected, failed| ScanCounters {
            analyzed: 1,
            detected,
            failed,
        };
        assert_eq!(exit_status(c(0, 0)), 0);
        assert_eq!(exit_status(c(0, 2)), 3);
        assert_eq!(exit_status(c(1, 0)), 1);
        assert_eq!(exit_status(c(1, 5)), 1);
    }
}
