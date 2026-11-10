use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};

use antivirus_core::application::commands::{AnalyzeFileCommand, ScanDirectoryCommand};
use antivirus_core::application::domain::detection::{DetectionVerdict, ThreatScore};
use antivirus_core::application::domain::file::FilePath;
use antivirus_core::application::domain::scanning::{ScanCounters, ScanEvent};
use antivirus_core::application::error::SignatureRepositoryError;
use antivirus_core::application::ports::{EventPublisher, SignatureRepository};
use antivirus_core::application::use_cases::{FileAnalysis, ScanReport};
use antivirus_core::{
    ImportReport, analyzer_with, builtin_repository, import_signature_file,
    init_signature_database, new_scan_id, open_signature_database, scanner_with,
};

const USAGE: &str = "usage : antivirus-cli analyze [--db <base>] <fichier>\n\
                     \x20       antivirus-cli scan [--db <base>] <dossier>\n\
                     \x20       antivirus-cli init-db <base>\n\
                     \x20       antivirus-cli import-db <base> <fichier-de-signatures>";

#[derive(Debug, PartialEq, Eq)]
enum Cli {
    Analyze { db: Option<PathBuf>, path: PathBuf },
    Scan { db: Option<PathBuf>, root: PathBuf },
    InitDb { path: PathBuf },
    ImportDb { database: PathBuf, list: PathBuf },
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Option<Cli> {
    let mut args = args.into_iter();
    let command = args.next()?;
    let mut db = None;
    let mut positionals: Vec<PathBuf> = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--db" {
            if db.is_some() {
                return None;
            }
            db = Some(PathBuf::from(args.next()?));
        } else if positionals.len() < 2 {
            positionals.push(PathBuf::from(arg));
        } else {
            return None;
        }
    }
    let mut positionals = positionals.into_iter();
    match (command.to_str()?, positionals.next(), positionals.next()) {
        ("analyze", Some(path), None) => Some(Cli::Analyze { db, path }),
        ("scan", Some(root), None) => Some(Cli::Scan { db, root }),
        ("init-db", Some(path), None) if db.is_none() => Some(Cli::InitDb { path }),
        ("import-db", Some(database), Some(list)) if db.is_none() => {
            Some(Cli::ImportDb { database, list })
        }
        _ => None,
    }
}

fn main() -> ExitCode {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let Some(cli) = parse_args(std::env::args_os().skip(1)) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match cli {
        Cli::Analyze { db, path } => analyze(db, path),
        Cli::Scan { db, root } => scan(db, root),
        Cli::InitDb { path } => init_db(path),
        Cli::ImportDb { database, list } => import_db(&database, &list),
    }
}

fn repository(
    db: Option<PathBuf>,
) -> Result<Box<dyn SignatureRepository>, SignatureRepositoryError> {
    if let Some(path) = db {
        if let Some(warning) = antivirus_core::write_exposure(&path) {
            tracing::warn!(base = %path.display(), "{warning}");
        }
        return open_signature_database(&path);
    }
    tracing::warn!(
        "aucune base de signatures indiquée (--db) : seule la signature de test EICAR est active"
    );
    Ok(builtin_repository())
}

fn analyze(db: Option<PathBuf>, path: PathBuf) -> ExitCode {
    let signatures = match repository(db) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("erreur : {e}");
            return ExitCode::from(2);
        }
    };
    match analyzer_with(signatures).execute(AnalyzeFileCommand { path }) {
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

fn scan(db: Option<PathBuf>, root: PathBuf) -> ExitCode {
    let signatures = match repository(db) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("erreur : {e}");
            return ExitCode::from(2);
        }
    };
    let publisher = CliPublisher::default();
    let scanner = scanner_with(signatures, publisher.clone());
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

fn init_db(path: PathBuf) -> ExitCode {
    match init_signature_database(&path) {
        Ok(n) => {
            println!("{n} signature(s) écrite(s) dans {}", path.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("erreur : {e}");
            ExitCode::from(2)
        }
    }
}

fn import_db(database: &Path, list: &Path) -> ExitCode {
    match import_signature_file(database, list) {
        Ok(report) => {
            println!("{}", render_import(&report, database));
            ExitCode::from(import_exit_status(&report))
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

/// 3 : import partiel (des lignes ont été rejetées) ; 0 : tout accepté.
fn import_exit_status(report: &ImportReport) -> u8 {
    if report.rejected_count > 0 { 3 } else { 0 }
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
                tracing::warn!(%path, %reason, "élément non analysé");
            }
            ScanEvent::ScanCompleted { scan_id, counters } => {
                tracing::info!(
                    %scan_id,
                    analyzed = counters.analyzed,
                    detected = counters.detected,
                    failed = counters.failed,
                    "scan terminé"
                );
            }
            ScanEvent::ScanFailed { scan_id, reason } => {
                tracing::error!(%scan_id, %reason, "scan échoué");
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
        format!("Dossier               : {}", report.scan.root()),
        format!("Fichiers analysés     : {}", c.analyzed),
        format!("Détections            : {}", c.detected),
        format!("Éléments non analysés : {}", c.failed),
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

fn render_import(report: &ImportReport, database: &Path) -> String {
    let mut lines = vec![
        format!("Base             : {}", database.display()),
        format!("Lignes importées : {}", report.imported),
        format!("Lignes rejetées  : {}", report.rejected_count),
    ];
    for r in &report.rejected {
        lines.push(format!("  ligne {} : {}", r.line, r.reason));
    }
    let hidden = report
        .rejected_count
        .saturating_sub(report.rejected.len() as u64);
    if hidden > 0 {
        lines.push(format!("  … et {hidden} autres rejetées"));
    }
    lines.push(if report.rejected_count > 0 {
        format!(
            "Bilan : import partiel, {} ligne(s) rejetée(s)",
            report.rejected_count
        )
    } else if report.imported == 0 {
        "Bilan : aucune signature dans le fichier".to_string()
    } else {
        format!("Bilan : {} signature(s) importée(s)", report.imported)
    });
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use antivirus_core::RejectedLine;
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

    fn import_report(imported: usize, rejected_count: u64, listed: u64) -> ImportReport {
        ImportReport {
            imported,
            rejected_count,
            rejected: (1..=listed)
                .map(|line| RejectedLine {
                    line,
                    reason: "score invalide".into(),
                })
                .collect(),
        }
    }

    fn parse(v: &[&str]) -> Option<Cli> {
        parse_args(v.iter().map(|s| OsString::from(*s)))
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
        assert!(text.contains("Éléments non analysés"));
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

    #[test]
    fn parses_simple_commands() {
        assert_eq!(
            parse(&["analyze", "/f"]),
            Some(Cli::Analyze {
                db: None,
                path: PathBuf::from("/f")
            })
        );
        assert_eq!(
            parse(&["init-db", "/s.db"]),
            Some(Cli::InitDb {
                path: PathBuf::from("/s.db")
            })
        );
    }

    #[test]
    fn db_option_is_accepted_before_or_after_the_target() {
        let expected = Some(Cli::Scan {
            db: Some(PathBuf::from("/s.db")),
            root: PathBuf::from("/d"),
        });
        assert_eq!(parse(&["scan", "--db", "/s.db", "/d"]), expected);
        assert_eq!(parse(&["scan", "/d", "--db", "/s.db"]), expected);
    }

    #[test]
    fn rejects_missing_target() {
        assert_eq!(parse(&["scan"]), None);
        assert_eq!(parse(&["scan", "--db", "/s.db"]), None);
    }

    #[test]
    fn rejects_unknown_command_and_extra_arguments() {
        assert_eq!(parse(&["delete", "/f"]), None);
        assert_eq!(parse(&["scan", "/a", "/b"]), None);
        assert_eq!(parse(&[]), None);
    }

    #[test]
    fn rejects_duplicate_or_dangling_db_option() {
        assert_eq!(parse(&["scan", "--db", "/a", "--db", "/b", "/d"]), None);
        assert_eq!(parse(&["scan", "/d", "--db"]), None);
    }

    #[test]
    fn init_db_does_not_take_a_db_option() {
        assert_eq!(parse(&["init-db", "--db", "/a", "/b"]), None);
    }

    #[test]
    fn parses_import_db() {
        assert_eq!(
            parse(&["import-db", "/s.db", "/liste.txt"]),
            Some(Cli::ImportDb {
                database: PathBuf::from("/s.db"),
                list: PathBuf::from("/liste.txt")
            })
        );
    }

    #[test]
    fn import_db_requires_two_paths_and_no_db_option() {
        assert_eq!(parse(&["import-db", "/s.db"]), None);
        assert_eq!(parse(&["import-db", "/a", "/b", "/c"]), None);
        assert_eq!(parse(&["import-db", "--db", "/x", "/a", "/b"]), None);
    }

    #[test]
    fn import_report_lists_rejected_lines() {
        let text = render_import(&import_report(10, 2, 2), Path::new("/s.db"));
        assert!(text.contains("ligne 1 : score invalide"));
        assert!(text.contains("ligne 2 : score invalide"));
        assert!(text.contains("Lignes importées : 10"));
    }

    #[test]
    fn import_report_summarizes_hidden_rejections() {
        let text = render_import(&import_report(0, 150, 100), Path::new("/s.db"));
        assert!(text.contains("50 autres rejetées"));
    }

    #[test]
    fn import_with_rejections_is_not_a_clean_success() {
        let partial = import_report(10, 1, 1);
        assert_eq!(import_exit_status(&partial), 3);
        assert!(render_import(&partial, Path::new("/s.db")).contains("partiel"));
        assert_eq!(import_exit_status(&import_report(10, 0, 0)), 0);
    }
}
