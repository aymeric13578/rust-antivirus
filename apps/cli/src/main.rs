use std::ffi::OsString;
use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};

use antivirus_core::application::commands::{AnalyzeFileCommand, ScanDirectoryCommand};
use antivirus_core::application::domain::detection::{DetectionVerdict, Severity, ThreatScore};
use antivirus_core::application::domain::file::FilePath;
use antivirus_core::application::domain::scanning::{ScanCounters, ScanEvent};
use antivirus_core::application::ports::{EventPublisher, SignatureRepository};
use antivirus_core::application::use_cases::{ContentAnalysis, FileAnalysis, ScanReport};
use antivirus_core::{
    ImportReport, RuleSet, analyzer_with_rules, build_verifier, builtin_repository,
    generate_key_pair, import_signature_file, load_signed_rules_with_state, new_scan_id,
    open_signature_database, scanner_with_rules, sign_list_file, sign_rules_file, write_exposure,
};

const USAGE: &str = "usage : antivirus-cli analyze [--db <base>] [--trust <confiance>] <fichier>\n\
                     \x20       antivirus-cli scan [--db <base>] [--trust <confiance>] <dossier>\n\
                     \x20       antivirus-cli import-db [--trust <confiance>] <base> <liste> <liste.sig>\n\
                     \x20       antivirus-cli gen-key <id> <clé-privée> <clé-publique>\n\
                     \x20       antivirus-cli sign-list <clé-privée> <liste> <liste.sig> <version>\n\
                     \x20       antivirus-cli sign-rules <clé-privée> <règles> <règles.sig> <version>\n\
                     options (analyze, scan) : --rules <règles> (signature dans <règles>.sig, clé via --trust)\n\
                     codes de sortie : 0 rien détecté, 1 menace, 2 erreur, 3 analyse incomplète, 4 suspect";

#[derive(Debug, PartialEq, Eq)]
enum Cli {
    Analyze {
        db: Option<PathBuf>,
        trust: Option<PathBuf>,
        path: PathBuf,
    },
    Scan {
        db: Option<PathBuf>,
        trust: Option<PathBuf>,
        root: PathBuf,
    },
    ImportDb {
        trust: Option<PathBuf>,
        database: PathBuf,
        list: PathBuf,
        signature: PathBuf,
    },
    GenKey {
        key_id: String,
        private: PathBuf,
        public: PathBuf,
    },
    SignList {
        private: PathBuf,
        list: PathBuf,
        signature: PathBuf,
        version: u64,
    },
    SignRules {
        private: PathBuf,
        rules: PathBuf,
        signature: PathBuf,
        version: u64,
    },
}

/// Version de signature : entier décimal >= 1.
fn parse_version(arg: &Path) -> Option<u64> {
    let text = arg.to_str()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|v| *v >= 1)
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Option<Cli> {
    let mut args = args.into_iter();
    let command = args.next()?;
    let mut db = None;
    let mut trust = None;
    let mut positionals: Vec<PathBuf> = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--db" {
            if db.is_some() {
                return None;
            }
            db = Some(PathBuf::from(args.next()?));
        } else if arg == "--trust" {
            if trust.is_some() {
                return None;
            }
            trust = Some(PathBuf::from(args.next()?));
        } else if positionals.len() < 4 {
            positionals.push(PathBuf::from(arg));
        } else {
            return None;
        }
    }
    let no_options = db.is_none() && trust.is_none();
    let mut p = positionals.into_iter();
    match (command.to_str()?, p.next(), p.next(), p.next(), p.next()) {
        ("analyze", Some(path), None, None, None) => Some(Cli::Analyze { db, trust, path }),
        ("scan", Some(root), None, None, None) => Some(Cli::Scan { db, trust, root }),
        ("import-db", Some(database), Some(list), Some(signature), None) if db.is_none() => {
            Some(Cli::ImportDb {
                trust,
                database,
                list,
                signature,
            })
        }
        ("gen-key", Some(id), Some(private), Some(public), None) if no_options => {
            Some(Cli::GenKey {
                key_id: id.to_str()?.to_owned(),
                private,
                public,
            })
        }
        ("sign-list", Some(private), Some(list), Some(signature), Some(version)) if no_options => {
            Some(Cli::SignList {
                private,
                list,
                signature,
                version: parse_version(&version)?,
            })
        }
        ("sign-rules", Some(private), Some(rules), Some(signature), Some(version))
            if no_options =>
        {
            Some(Cli::SignRules {
                private,
                rules,
                signature,
                version: parse_version(&version)?,
            })
        }
        _ => None,
    }
}

/// Extrait `--rules <chemin>` des arguments (n'importe où). `None` : option en double ou sans valeur.
fn take_option(args: Vec<OsString>, name: &str) -> Option<(Option<PathBuf>, Vec<OsString>)> {
    let mut rest = Vec::new();
    let mut value = None;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        if arg == name {
            if value.is_some() {
                return None;
            }
            value = Some(PathBuf::from(it.next()?));
        } else {
            rest.push(arg);
        }
    }
    Some((value, rest))
}

/// Règles signées (--rules) : jamais de règle non vérifiée.
fn load_rules(rules: Option<PathBuf>, trust: Option<&Path>) -> Result<Option<RuleSet>, String> {
    let Some(path) = rules else { return Ok(None) };
    warn_if_exposed(&path, "fichier de règles");
    let mut signature = path.clone().into_os_string();
    signature.push(".sig");
    let mut state = path.clone().into_os_string();
    state.push(".state");
    let verifier = build_verifier(trust).map_err(|e| e.to_string())?;
    let set =
        load_signed_rules_with_state(&path, Path::new(&signature), Path::new(&state), &*verifier)
            .map_err(|e| e.to_string())?;
    tracing::info!(fichier = %path.display(), regles = set.len(), "règles authentifiées");
    Ok(Some(set))
}

fn main() -> ExitCode {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let parsed = take_option(std::env::args_os().skip(1).collect(), "--rules")
        .and_then(|(rules, rest)| parse_args(rest).map(|cli| (rules, cli)));
    let Some((rules, cli)) = parsed else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match cli {
        Cli::Analyze { db, trust, path } => analyze(db, trust, rules, path),
        Cli::Scan { db, trust, root } => scan(db, trust, rules, root),
        _ if rules.is_some() => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Cli::ImportDb {
            trust,
            database,
            list,
            signature,
        } => import_db(trust, &database, &list, &signature),
        Cli::GenKey {
            key_id,
            private,
            public,
        } => gen_key(&key_id, &private, &public),
        Cli::SignList {
            private,
            list,
            signature,
            version,
        } => sign_list(&private, &list, &signature, version),
        Cli::SignRules {
            private,
            rules,
            signature,
            version,
        } => sign_rules(&private, &rules, &signature, version),
    }
}

fn fail(e: impl Display) -> ExitCode {
    eprintln!("erreur : {e}");
    ExitCode::from(2)
}

fn warn_if_exposed(path: &Path, what: &str) {
    if let Some(warning) = write_exposure(path) {
        tracing::warn!(file = %path.display(), "{what} : {warning}");
    }
}

/// Dépôt de signatures : base authentifiée (--db) ou signature de test EICAR seule.
fn repository(
    db: Option<PathBuf>,
    trust: Option<PathBuf>,
) -> Result<Box<dyn SignatureRepository>, String> {
    let Some(path) = db else {
        if trust.is_some() {
            tracing::warn!("--trust ignoré : aucune base indiquée (--db)");
        }
        tracing::warn!(
            "aucune base de signatures indiquée (--db) : seule la signature de test EICAR est active"
        );
        return Ok(builtin_repository());
    };
    warn_if_exposed(&path, "base de signatures");
    if let Some(trust) = &trust {
        warn_if_exposed(trust, "fichier de confiance");
    }
    let verifier = build_verifier(trust.as_deref()).map_err(|e| e.to_string())?;
    let opened = open_signature_database(&path, &*verifier).map_err(|e| e.to_string())?;
    tracing::info!(base = %path.display(), signed_by = %opened.signed_by, "base de signatures authentifiée");
    Ok(opened.repository)
}

fn analyze(
    db: Option<PathBuf>,
    trust: Option<PathBuf>,
    rules: Option<PathBuf>,
    path: PathBuf,
) -> ExitCode {
    let loaded = match load_rules(rules, trust.as_deref()) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    let signatures = match repository(db, trust) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    match analyzer_with_rules(signatures, loaded).execute(AnalyzeFileCommand { path }) {
        Ok(analysis) => {
            println!("{}", render(&analysis));
            ExitCode::from(analyze_exit_status(&analysis.verdict))
        }
        Err(e) => fail(e),
    }
}

fn scan(
    db: Option<PathBuf>,
    trust: Option<PathBuf>,
    rules: Option<PathBuf>,
    root: PathBuf,
) -> ExitCode {
    let loaded = match load_rules(rules, trust.as_deref()) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    let signatures = match repository(db, trust) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let publisher = CliPublisher::default();
    let scanner = scanner_with_rules(signatures, loaded, publisher.clone());
    match scanner.execute(ScanDirectoryCommand {
        scan_id: new_scan_id(),
        root,
    }) {
        Ok(report) => {
            let threats = publisher.take_threats();
            println!("{}", render_scan(&report, &threats));
            ExitCode::from(scan_exit_status(report.scan.counters(), &threats))
        }
        Err(e) => fail(e),
    }
}

fn import_db(trust: Option<PathBuf>, database: &Path, list: &Path, signature: &Path) -> ExitCode {
    if let Some(trust) = &trust {
        warn_if_exposed(trust, "fichier de confiance");
    }
    let verifier = match build_verifier(trust.as_deref()) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    match import_signature_file(database, list, signature, &*verifier) {
        Ok(report) => {
            println!("{}", render_import(&report, database));
            ExitCode::from(import_exit_status(&report))
        }
        Err(e) => fail(e),
    }
}

fn gen_key(key_id: &str, private: &Path, public: &Path) -> ExitCode {
    match generate_key_pair(key_id, private, public) {
        Ok(()) => {
            println!("Clé « {key_id} » créée.");
            println!(
                "  clé privée   : {} (secrète : ne la copiez nulle part)",
                private.display()
            );
            println!(
                "  clé publique : {} (à ajouter au fichier de confiance, --trust)",
                public.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn sign_list(private: &Path, list: &Path, signature: &Path, version: u64) -> ExitCode {
    match sign_list_file(private, list, signature, version) {
        Ok(key_id) => {
            println!(
                "Liste signée (version {version}) avec la clé « {key_id} » : {}",
                signature.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn sign_rules(private: &Path, rules: &Path, signature: &Path, version: u64) -> ExitCode {
    match sign_rules_file(private, rules, signature, version) {
        Ok(key_id) => {
            println!(
                "Règles signées (version {version}) avec la clé « {key_id} » : {}",
                signature.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// 1 : menace ; 4 : suspect ; 0 : aucune détection.
fn analyze_exit_status(verdict: &DetectionVerdict) -> u8 {
    match verdict.severity() {
        Some(Severity::Malicious) => 1,
        Some(Severity::Suspicious) => 4,
        None => 0,
    }
}

/// 1 : menace ; 4 : suspects seulement ; 3 : aucune détection mais analyse incomplète ; 0 : rien.
fn scan_exit_status(counters: ScanCounters, threats: &[Threat]) -> u8 {
    if threats.iter().any(|t| t.severity() == Severity::Malicious) {
        1
    } else if !threats.is_empty() {
        4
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

impl Threat {
    fn severity(&self) -> Severity {
        Severity::from_score(self.score)
    }
}

/// Reçoit les événements : journalise la progression et retient les détections.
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
            // La détection est déjà journalisée par l'analyseur : on la retient pour le rapport.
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

fn render_verdict(verdict: &DetectionVerdict) -> String {
    match verdict {
        DetectionVerdict::Detected { threat_name, score } => match Severity::from_score(*score) {
            Severity::Malicious => {
                format!(
                    "MENACE DÉTECTÉE : {threat_name} (score {}/100)",
                    score.value()
                )
            }
            Severity::Suspicious => format!(
                "SUSPECT : {threat_name} (score {}/100) ; indice de comportement suspect, \
                 pas une menace confirmée",
                score.value()
            ),
        },
        DetectionVerdict::NotDetected => {
            "Aucune détection (cela ne garantit pas que le fichier soit sûr)".to_string()
        }
    }
}

fn render(a: &FileAnalysis) -> String {
    let mut text = render_base(a);
    match a.content_analysis {
        ContentAnalysis::Performed => {}
        ContentAnalysis::SkippedTooLarge => text.push_str(
            "\nAvertissement : analyse de contenu non effectuée (fichier trop gros) ; \
             seules les empreintes ont été examinées",
        ),
        ContentAnalysis::Unparseable(reason) => text.push_str(&format!(
            "\nAvertissement : exécutable illisible ({reason}) ; l'analyse structurelle n'a pas \
             pu être faite. Un fichier corrompu n'est pas une preuve de malveillance, mais cela \
             ne garantit pas non plus qu'il soit sûr"
        )),
        ContentAnalysis::RulesIncomplete => text.push_str(
            "\nAvertissement : recherche par règles incomplète (budget épuisé) ; certaines règles \
             n'ont pas été évaluées sur ce fichier, ce qui ne garantit pas qu'il soit sûr",
        ),
    }
    text
}

fn render_base(a: &FileAnalysis) -> String {
    format!(
        "Fichier : {}\nTaille  : {}\nFormat  : {}\nSHA-256 : {}\nBLAKE3  : {}\nVerdict : {}",
        a.path,
        a.size,
        a.file_type.name(),
        a.digests.sha256.to_hex(),
        a.digests.blake3.to_hex(),
        render_verdict(&a.verdict),
    )
}

fn render_scan(report: &ScanReport, threats: &[Threat]) -> String {
    let c = report.scan.counters();
    let malicious = threats
        .iter()
        .filter(|t| t.severity() == Severity::Malicious)
        .count();
    let suspicious = threats.len() - malicious;
    let mut lines = vec![
        format!("Dossier               : {}", report.scan.root()),
        format!("Fichiers analysés     : {}", c.analyzed),
        format!("Détections            : {}", c.detected),
        format!("Éléments non analysés : {}", c.failed),
    ];
    for t in threats {
        let label = match t.severity() {
            Severity::Malicious => "MENACE",
            Severity::Suspicious => "SUSPECT",
        };
        lines.push(format!(
            "  {label} : {} -> {} (score {}/100)",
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

    let mut bilan = if malicious > 0 && suspicious > 0 {
        format!("Bilan : {malicious} menace(s) détectée(s) et {suspicious} élément(s) suspect(s)")
    } else if malicious > 0 {
        format!("Bilan : {malicious} menace(s) détectée(s)")
    } else if suspicious > 0 {
        format!("Bilan : aucune menace confirmée, {suspicious} élément(s) suspect(s) à examiner")
    } else if c.failed > 0 {
        format!(
            "Bilan : aucune détection, mais analyse incomplète ({} non analysé(s))",
            c.failed
        )
    } else {
        "Bilan : aucune détection (cela ne garantit pas que les fichiers soient sûrs)".to_string()
    };
    if !threats.is_empty() && c.failed > 0 {
        bilan.push_str(&format!(
            " ; analyse incomplète ({} non analysé(s))",
            c.failed
        ));
    }
    lines.push(bilan);

    let cov = report.coverage;
    if !cov.is_complete() {
        let partial = cov.content_skipped + cov.unparseable + cov.rules_incomplete;
        let deep = c.analyzed.saturating_sub(partial);
        lines.push(format!(
            "Couverture : {deep} fichier(s) examiné(s) en profondeur sur {} analysé(s) ; \
             {} trop gros (empreintes seules), {} exécutable(s) illisible(s), \
             {} avec règles incomplètes (budget épuisé)",
            c.analyzed, cov.content_skipped, cov.unparseable, cov.rules_incomplete
        ));
    }
    lines.join("\n")
}

fn render_import(report: &ImportReport, database: &Path) -> String {
    let mut lines = vec![
        format!("{:<18} : {}", "Base", database.display()),
        format!("{:<18} : {}", "Signée par", report.key_id),
        format!("{:<18} : {}", "Signatures en base", report.signatures),
        format!("{:<18} : {}", "Lignes rejetées", report.rejected_count),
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
    } else {
        format!(
            "Bilan : liste authentifiée, {} signature(s) en base",
            report.signatures
        )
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
            content_analysis: ContentAnalysis::Performed,
        }
    }

    fn detected(score: u8) -> DetectionVerdict {
        DetectionVerdict::Detected {
            threat_name: "Test.Name".into(),
            score: ThreatScore::new(score).unwrap(),
        }
    }

    fn threat(score: u8) -> Threat {
        Threat {
            path: FilePath::new("/a").unwrap(),
            name: "Test.Name".into(),
            score: ThreatScore::new(score).unwrap(),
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
            coverage: antivirus_core::application::use_cases::ScanCoverage::default(),
        }
    }

    fn import_report(signatures: usize, rejected_count: u64, listed: u64) -> ImportReport {
        ImportReport {
            signatures,
            key_id: "prod-2026".into(),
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

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn not_detected_never_claims_the_file_is_safe() {
        let text = render(&analysis(DetectionVerdict::NotDetected));
        assert!(text.contains("Aucune détection"));
        assert!(text.contains("ne garantit pas"));
        assert!(!text.to_lowercase().contains("sain"));
    }

    #[test]
    fn a_suspicious_verdict_is_never_called_a_threat() {
        let text = render(&analysis(detected(40)));
        assert!(text.contains("SUSPECT"));
        assert!(text.contains("pas une menace confirmée"));
        assert!(!text.contains("MENACE DÉTECTÉE"));
    }

    #[test]
    fn a_malicious_verdict_is_called_a_threat() {
        let text = render(&analysis(detected(100)));
        assert!(text.contains("MENACE DÉTECTÉE"));
        assert!(!text.contains("SUSPECT"));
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
    fn scan_report_separates_threats_from_suspects() {
        let text = render_scan(&report(3, 0, 0), &[threat(100), threat(40)]);
        assert!(text.contains("MENACE : /a"));
        assert!(text.contains("SUSPECT : /a"));
        assert!(text.contains("1 menace(s) détectée(s) et 1 élément(s) suspect(s)"));
    }

    #[test]
    fn suspects_only_do_not_claim_a_confirmed_threat_nor_safety() {
        let text = render_scan(&report(3, 0, 0), &[threat(40)]);
        assert!(text.contains("aucune menace confirmée"));
        assert!(!text.contains("menace(s) détectée(s)"));
        assert!(!text.contains("ne garantit pas"));
    }

    #[test]
    fn a_detection_does_not_hide_an_incomplete_scan() {
        let text = render_scan(&report(3, 2, 2), &[threat(40)]);
        assert!(text.contains("suspect"));
        assert!(text.contains("analyse incomplète (2 non analysé(s))"));
    }

    #[test]
    fn analyze_exit_status_follows_the_severity() {
        assert_eq!(analyze_exit_status(&DetectionVerdict::NotDetected), 0);
        assert_eq!(analyze_exit_status(&detected(40)), 4);
        assert_eq!(analyze_exit_status(&detected(100)), 1);
    }

    #[test]
    fn scan_exit_status_priorities() {
        let c = |detected, failed| ScanCounters {
            analyzed: 1,
            detected,
            failed,
        };
        assert_eq!(scan_exit_status(c(0, 0), &[]), 0);
        assert_eq!(scan_exit_status(c(0, 2), &[]), 3);
        assert_eq!(scan_exit_status(c(1, 0), &[threat(40)]), 4);
        assert_eq!(scan_exit_status(c(1, 5), &[threat(40)]), 4);
        assert_eq!(scan_exit_status(c(2, 0), &[threat(40), threat(100)]), 1);
        assert_eq!(scan_exit_status(c(1, 5), &[threat(100)]), 1);
    }

    #[test]
    fn parses_analyze_and_scan() {
        assert_eq!(
            parse(&["analyze", "/f"]),
            Some(Cli::Analyze {
                db: None,
                trust: None,
                path: p("/f")
            })
        );
        assert_eq!(
            parse(&["scan", "/d"]),
            Some(Cli::Scan {
                db: None,
                trust: None,
                root: p("/d")
            })
        );
    }

    #[test]
    fn options_are_accepted_before_or_after_the_target() {
        let expected = Some(Cli::Scan {
            db: Some(p("/s.db")),
            trust: Some(p("/t")),
            root: p("/d"),
        });
        assert_eq!(
            parse(&["scan", "--db", "/s.db", "--trust", "/t", "/d"]),
            expected
        );
        assert_eq!(
            parse(&["scan", "/d", "--trust", "/t", "--db", "/s.db"]),
            expected
        );
    }

    #[test]
    fn rejects_missing_target() {
        assert_eq!(parse(&["scan"]), None);
        assert_eq!(parse(&["scan", "--db", "/s.db"]), None);
    }

    #[test]
    fn rejects_unknown_command_and_extra_arguments() {
        assert_eq!(parse(&["delete", "/f"]), None);
        assert_eq!(parse(&["init-db", "/s.db"]), None);
        assert_eq!(parse(&["scan", "/a", "/b"]), None);
        assert_eq!(parse(&[]), None);
    }

    #[test]
    fn rejects_duplicate_or_dangling_options() {
        assert_eq!(parse(&["scan", "--db", "/a", "--db", "/b", "/d"]), None);
        assert_eq!(
            parse(&["scan", "--trust", "/a", "--trust", "/b", "/d"]),
            None
        );
        assert_eq!(parse(&["scan", "/d", "--db"]), None);
        assert_eq!(parse(&["scan", "/d", "--trust"]), None);
    }

    #[test]
    fn parses_import_db() {
        assert_eq!(
            parse(&["import-db", "--trust", "/t", "/s.db", "/l.txt", "/l.sig"]),
            Some(Cli::ImportDb {
                trust: Some(p("/t")),
                database: p("/s.db"),
                list: p("/l.txt"),
                signature: p("/l.sig")
            })
        );
    }

    #[test]
    fn import_db_requires_three_paths_and_no_db_option() {
        assert_eq!(parse(&["import-db", "/s.db", "/l.txt"]), None);
        assert_eq!(parse(&["import-db", "/a", "/b", "/c", "/d"]), None);
        assert_eq!(parse(&["import-db", "--db", "/x", "/a", "/b", "/c"]), None);
    }

    #[test]
    fn parses_key_commands() {
        assert_eq!(
            parse(&["gen-key", "prod-2026", "/k", "/k.pub"]),
            Some(Cli::GenKey {
                key_id: "prod-2026".into(),
                private: p("/k"),
                public: p("/k.pub")
            })
        );
        assert_eq!(
            parse(&["sign-list", "/k", "/l.txt", "/l.sig", "3"]),
            Some(Cli::SignList {
                private: p("/k"),
                list: p("/l.txt"),
                signature: p("/l.sig"),
                version: 3
            })
        );
        assert_eq!(
            parse(&["sign-rules", "/k", "/r.txt", "/r.sig", "12"]),
            Some(Cli::SignRules {
                private: p("/k"),
                rules: p("/r.txt"),
                signature: p("/r.sig"),
                version: 12
            })
        );
    }

    #[test]
    fn key_commands_take_no_options_and_exact_arguments() {
        assert_eq!(parse(&["gen-key", "--trust", "/t", "id", "/k", "/p"]), None);
        assert_eq!(
            parse(&["sign-list", "--db", "/d", "/k", "/l", "/s", "1"]),
            None
        );
        assert_eq!(parse(&["gen-key", "id", "/k"]), None);
        assert_eq!(parse(&["gen-key", "id", "/k", "/p", "/x"]), None);
        assert_eq!(parse(&["sign-list", "/k", "/l", "/s"]), None);
        assert_eq!(parse(&["import-db", "/a", "/b", "/c", "/d"]), None);
    }

    #[test]
    fn signature_versions_must_be_positive_decimal_integers() {
        for version in ["0", "-1", "+1", "abc", "1.5", "", "99999999999999999999999"] {
            assert_eq!(
                parse(&["sign-list", "/k", "/l", "/s", version]),
                None,
                "{version:?}"
            );
            assert_eq!(
                parse(&["sign-rules", "/k", "/r", "/s", version]),
                None,
                "{version:?}"
            );
        }
    }

    #[test]
    fn import_report_lists_rejected_lines_and_the_signer() {
        let text = render_import(&import_report(10, 2, 2), Path::new("/s.db"));
        assert!(text.contains("ligne 1 : score invalide"));
        assert!(text.contains("ligne 2 : score invalide"));
        assert!(text.contains("Signatures en base : 10"));
        assert!(text.contains("prod-2026"));
    }

    #[test]
    fn import_report_summarizes_hidden_rejections() {
        let text = render_import(&import_report(1, 150, 100), Path::new("/s.db"));
        assert!(text.contains("50 autres rejetées"));
    }

    #[test]
    fn import_with_rejections_is_not_a_clean_success() {
        let partial = import_report(10, 1, 1);
        assert_eq!(import_exit_status(&partial), 3);
        assert!(render_import(&partial, Path::new("/s.db")).contains("partiel"));
        assert_eq!(import_exit_status(&import_report(10, 0, 0)), 0);
    }

    #[test]
    fn skipped_content_analysis_is_reported() {
        let skipped = FileAnalysis {
            content_analysis: ContentAnalysis::SkippedTooLarge,
            ..analysis(DetectionVerdict::NotDetected)
        };
        assert!(render(&skipped).contains("analyse de contenu non effectuée"));
        assert!(!render(&analysis(DetectionVerdict::NotDetected)).contains("Avertissement"));
    }

    #[test]
    fn an_unreadable_executable_is_reported_without_being_called_suspect() {
        let unreadable = FileAnalysis {
            content_analysis: ContentAnalysis::Unparseable(
                antivirus_core::application::ports::ParseError::Truncated,
            ),
            ..analysis(DetectionVerdict::NotDetected)
        };
        let text = render(&unreadable);
        assert!(text.contains("exécutable illisible"));
        assert!(text.contains("pas une preuve de malveillance"));
        assert!(!text.contains("SUSPECT") && !text.contains("MENACE"));
        assert_eq!(analyze_exit_status(&unreadable.verdict), 0);
    }

    fn with_coverage(skipped: u64, unparseable: u64) -> ScanReport {
        ScanReport {
            coverage: antivirus_core::application::use_cases::ScanCoverage {
                content_skipped: skipped,
                unparseable,
                rules_incomplete: 0,
            },
            ..report(10, 0, 0)
        }
    }

    #[test]
    fn an_incomplete_coverage_is_stated_with_the_numbers() {
        let text = render_scan(&with_coverage(1, 2), &[]);
        assert!(text.contains("Couverture : 7 fichier(s) examiné(s) en profondeur sur 10"));
        assert!(text.contains("1 trop gros"));
        assert!(text.contains("2 exécutable(s) illisible(s)"));
    }

    #[test]
    fn a_complete_coverage_adds_no_line() {
        assert!(!render_scan(&report(10, 0, 0), &[]).contains("Couverture"));
    }

    #[test]
    fn the_coverage_line_does_not_hide_a_detection_nor_claim_safety() {
        let text = render_scan(&with_coverage(1, 0), &[threat(100)]);
        assert!(text.contains("MENACE : /a"));
        assert!(text.contains("Couverture"));
        assert!(!text.to_lowercase().contains("sain"));
    }

    #[test]
    fn the_rules_option_is_extracted_wherever_it_appears() {
        let args = |v: &[&str]| v.iter().map(|s| OsString::from(*s)).collect::<Vec<_>>();
        let (rules, rest) = take_option(args(&["scan", "--rules", "/r", "/d"]), "--rules").unwrap();
        assert_eq!(rules, Some(p("/r")));
        assert_eq!(rest, args(&["scan", "/d"]));
        let (none, rest) = take_option(args(&["scan", "/d"]), "--rules").unwrap();
        assert_eq!((none, rest), (None, args(&["scan", "/d"])));
        assert!(take_option(args(&["scan", "--rules"]), "--rules").is_none());
        assert!(take_option(args(&["--rules", "a", "--rules", "b"]), "--rules").is_none());
    }

    #[test]
    fn incomplete_rules_are_reported_without_a_verdict_or_a_safety_claim() {
        let incomplete = FileAnalysis {
            content_analysis: ContentAnalysis::RulesIncomplete,
            ..analysis(DetectionVerdict::NotDetected)
        };
        let text = render(&incomplete);
        assert!(text.contains("recherche par règles incomplète"));
        assert!(!text.contains("SUSPECT") && !text.contains("MENACE"));
        assert_eq!(analyze_exit_status(&incomplete.verdict), 0);
    }
}
