pub use antivirus_core::application::domain::detection::Severity;
use antivirus_core::application::domain::scanning::ScanEvent;
use antivirus_core::application::use_cases::{ScanCoverage, ScanReport};

/// Nombre maximal de détections conservées pour l'affichage (les compteurs restent exacts).
pub const MAX_FINDINGS: usize = 1000;

/// Message envoyé du fil de travail au fil d'affichage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiEvent {
    Scan(ScanEvent),
    /// Dernier message d'un scan : rapport final ou raison de l'échec.
    Finished(Result<ScanReport, String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub path: String,
    pub name: String,
    pub score: u8,
    pub severity: Severity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Running,
    Finished,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppState {
    pub phase: Phase,
    pub root: Option<String>,
    pub analyzed: u64,
    pub failed: u64,
    pub malicious: u64,
    pub suspicious: u64,
    pub findings: Vec<Finding>,
    pub coverage: Option<ScanCoverage>,
}

/// Remplace les caractères de contrôle (un nom de fichier hostile ne doit pas piloter l'affichage).
pub fn display_safe(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

impl AppState {
    pub fn new() -> Self {
        Self {
            phase: Phase::Idle,
            root: None,
            analyzed: 0,
            failed: 0,
            malicious: 0,
            suspicious: 0,
            findings: Vec::new(),
            coverage: None,
        }
    }

    /// Démarre un nouveau scan : l'état précédent est effacé.
    pub fn begin(&mut self, root: &str) {
        *self = Self::new();
        self.phase = Phase::Running;
        self.root = Some(display_safe(root));
    }

    /// Le canal s'est fermé : si aucun message final n'est arrivé, le scan s'est interrompu.
    pub fn interrupted(&mut self) {
        if self.phase == Phase::Running {
            self.phase = Phase::Failed("le scan s'est interrompu de façon inattendue".to_string());
        }
    }

    pub fn apply(&mut self, event: UiEvent) {
        if self.phase != Phase::Running {
            return; // message tardif d'un scan déjà terminé ou échoué
        }
        match event {
            UiEvent::Scan(ScanEvent::FileAnalyzed { .. }) => {
                self.analyzed = self.analyzed.saturating_add(1);
            }
            UiEvent::Scan(ScanEvent::FileFailed { .. }) => {
                self.failed = self.failed.saturating_add(1);
            }
            UiEvent::Scan(ScanEvent::ThreatDetected {
                path,
                threat_name,
                score,
                ..
            }) => {
                let severity = Severity::from_score(score);
                match severity {
                    Severity::Malicious => self.malicious = self.malicious.saturating_add(1),
                    Severity::Suspicious => self.suspicious = self.suspicious.saturating_add(1),
                }
                if self.findings.len() < MAX_FINDINGS {
                    self.findings.push(Finding {
                        path: display_safe(&path.to_string()),
                        name: display_safe(&threat_name),
                        score: score.value(),
                        severity,
                    });
                }
            }
            UiEvent::Scan(ScanEvent::ScanFailed { reason, .. }) => {
                self.phase = Phase::Failed(display_safe(&reason));
            }
            UiEvent::Scan(ScanEvent::ScanStarted { .. } | ScanEvent::ScanCompleted { .. }) => {}
            UiEvent::Finished(Ok(report)) => {
                let counters = report.scan.counters();
                self.analyzed = counters.analyzed;
                self.failed = counters.failed;
                self.coverage = Some(report.coverage);
                self.phase = Phase::Finished;
            }
            UiEvent::Finished(Err(reason)) => self.phase = Phase::Failed(display_safe(&reason)),
        }
    }

    fn incomplete(&self) -> bool {
        self.failed > 0 || self.coverage.is_some_and(|c| !c.is_complete())
    }

    /// Phrase de synthèse. Jamais « protégé » ni « sécurisé » (ADR-006).
    pub fn headline(&self) -> String {
        match &self.phase {
            Phase::Idle => {
                "Aucun scan lancé. Seule la signature de test EICAR est active.".to_string()
            }
            Phase::Running => format!(
                "Analyse en cours : {} fichier(s) analysé(s), {} menace(s), {} suspect(s)",
                self.analyzed, self.malicious, self.suspicious
            ),
            Phase::Failed(reason) => format!("Scan échoué : {reason}"),
            Phase::Finished => {
                let (m, s) = (self.malicious, self.suspicious);
                let mut text = if m > 0 && s > 0 {
                    format!("{m} menace(s) détectée(s) et {s} élément(s) suspect(s)")
                } else if m > 0 {
                    format!("{m} menace(s) détectée(s)")
                } else if s > 0 {
                    format!("Aucune menace confirmée, {s} élément(s) suspect(s) à examiner")
                } else if self.incomplete() {
                    "Aucune détection, mais analyse incomplète".to_string()
                } else {
                    "Aucune détection (cela ne garantit pas que les fichiers soient sûrs)"
                        .to_string()
                };
                if (m > 0 || s > 0) && self.incomplete() {
                    text.push_str(" ; analyse incomplète");
                }
                text
            }
        }
    }

    /// Ligne de couverture, seulement si l'analyse n'a pas été complète.
    pub fn coverage_line(&self) -> Option<String> {
        if !self.incomplete() {
            return None;
        }
        let c = self.coverage.unwrap_or_default();
        Some(format!(
            "{} non analysé(s) ; {} trop gros (empreintes seules), {} exécutable(s) illisible(s), \
             {} avec règles incomplètes",
            self.failed, c.content_skipped, c.unparseable, c.rules_incomplete
        ))
    }
}

#[cfg(test)]
mod tests {
    use antivirus_core::application::domain::detection::{DetectionVerdict, ThreatScore};
    use antivirus_core::application::domain::file::FilePath;
    use antivirus_core::application::domain::scanning::{ScanCounters, ScanId};

    use super::*;
    use crate::test_support::report;

    fn id() -> ScanId {
        ScanId::from_u128(1)
    }

    fn analyzed() -> UiEvent {
        UiEvent::Scan(ScanEvent::FileAnalyzed {
            scan_id: id(),
            path: FilePath::new("/a").unwrap(),
            verdict: DetectionVerdict::NotDetected,
        })
    }

    fn threat(path: &str, score: u8) -> UiEvent {
        UiEvent::Scan(ScanEvent::ThreatDetected {
            scan_id: id(),
            path: FilePath::new(path).unwrap(),
            threat_name: "T".into(),
            score: ThreatScore::new(score).unwrap(),
        })
    }

    fn running() -> AppState {
        let mut s = AppState::new();
        s.begin("/root");
        s
    }

    #[test]
    fn a_new_state_is_idle_and_honest() {
        let s = AppState::new();
        assert_eq!(s.phase, Phase::Idle);
        assert!(s.headline().contains("EICAR"));
    }

    #[test]
    fn events_update_the_counters() {
        let mut s = running();
        s.apply(analyzed());
        s.apply(analyzed());
        s.apply(UiEvent::Scan(ScanEvent::FileFailed {
            scan_id: id(),
            path: FilePath::new("/x").unwrap(),
            reason: "r".into(),
        }));
        s.apply(threat("/m", 100));
        s.apply(threat("/s", 40));
        assert_eq!(
            (s.analyzed, s.failed, s.malicious, s.suspicious),
            (2, 1, 1, 1)
        );
        assert_eq!(s.findings.len(), 2);
        assert_eq!(s.findings[0].severity, Severity::Malicious);
        assert_eq!(s.findings[1].severity, Severity::Suspicious);
    }

    #[test]
    fn the_findings_list_is_capped_but_the_counters_are_exact() {
        let mut s = running();
        for _ in 0..MAX_FINDINGS + 50 {
            s.apply(threat("/m", 90));
        }
        assert_eq!(s.findings.len(), MAX_FINDINGS);
        assert_eq!(s.malicious, (MAX_FINDINGS + 50) as u64);
    }

    #[test]
    fn the_final_report_overrides_the_running_counters() {
        let mut s = running();
        s.apply(analyzed());
        s.apply(UiEvent::Finished(Ok(report(7, 0, ScanCoverage::default()))));
        assert_eq!(s.phase, Phase::Finished);
        assert_eq!(s.analyzed, 7);
    }

    #[test]
    fn late_events_after_the_end_are_ignored() {
        let mut s = running();
        s.apply(UiEvent::Finished(Err("boom".into())));
        s.apply(analyzed());
        s.apply(threat("/m", 100));
        assert_eq!(s.phase, Phase::Failed("boom".into()));
        assert_eq!((s.analyzed, s.malicious), (0, 0));
    }

    #[test]
    fn a_scan_failed_event_fails_the_state() {
        let mut s = running();
        s.apply(UiEvent::Scan(ScanEvent::ScanFailed {
            scan_id: id(),
            reason: "racine".into(),
        }));
        assert_eq!(s.phase, Phase::Failed("racine".into()));
    }

    #[test]
    fn begin_clears_the_previous_scan() {
        let mut s = running();
        s.apply(threat("/m", 100));
        s.apply(UiEvent::Finished(Ok(report(3, 0, ScanCoverage::default()))));
        s.begin("/autre");
        assert_eq!(
            (s.phase.clone(), s.analyzed, s.malicious),
            (Phase::Running, 0, 0)
        );
        assert!(s.findings.is_empty() && s.coverage.is_none());
    }

    #[test]
    fn interruption_only_fails_a_running_scan() {
        let mut s = running();
        s.interrupted();
        assert!(matches!(s.phase, Phase::Failed(_)));

        let mut done = running();
        done.apply(UiEvent::Finished(Ok(report(1, 0, ScanCoverage::default()))));
        done.interrupted();
        assert_eq!(done.phase, Phase::Finished);
    }

    #[test]
    fn file_names_are_sanitized_for_display() {
        assert_eq!(display_safe("a\u{1b}[31mb\n"), "a?[31mb?");
        let mut s = AppState::new();
        s.begin("/r\u{1b}oot");
        s.apply(threat("/x\u{1b}y", 90));
        assert_eq!(s.root.as_deref(), Some("/r?oot"));
        assert_eq!(s.findings[0].path, "/x?y");
    }

    fn finished(malicious: u64, suspicious: u64, failed: u64, coverage: ScanCoverage) -> AppState {
        let mut s = running();
        for _ in 0..malicious {
            s.apply(threat("/m", 100));
        }
        for _ in 0..suspicious {
            s.apply(threat("/s", 40));
        }
        s.apply(UiEvent::Finished(Ok(report(10, failed, coverage))));
        s
    }

    #[test]
    fn the_headline_separates_threats_suspects_and_incomplete_scans() {
        let ok = ScanCoverage::default();
        assert!(
            finished(1, 0, 0, ok)
                .headline()
                .contains("1 menace(s) détectée(s)")
        );
        assert!(
            finished(1, 2, 0, ok)
                .headline()
                .contains("et 2 élément(s) suspect(s)")
        );
        let suspects = finished(0, 2, 0, ok).headline();
        assert!(suspects.contains("Aucune menace confirmée") && !suspects.contains("détectée(s)"));
        assert!(
            finished(0, 0, 3, ok)
                .headline()
                .contains("analyse incomplète")
        );
        assert!(
            finished(1, 0, 3, ok)
                .headline()
                .contains("analyse incomplète")
        );
        let partial = ScanCoverage {
            content_skipped: 1,
            ..ScanCoverage::default()
        };
        assert!(
            finished(0, 0, 0, partial)
                .headline()
                .contains("analyse incomplète")
        );
    }

    #[test]
    fn no_phase_ever_claims_protection_or_safety() {
        let mut states = vec![
            AppState::new(),
            running(),
            finished(0, 0, 0, ScanCoverage::default()),
            finished(0, 0, 2, ScanCoverage::default()),
            finished(2, 1, 0, ScanCoverage::default()),
        ];
        let mut failed = running();
        failed.apply(UiEvent::Finished(Err("x".into())));
        states.push(failed);
        for state in states {
            let text = state.headline().to_lowercase();
            for forbidden in [
                "protégé",
                "sécurisé",
                "100 %",
                "tout va bien",
                "aucun risque",
            ] {
                assert!(!text.contains(forbidden), "{text}");
            }
        }
        assert!(
            finished(0, 0, 0, ScanCoverage::default())
                .headline()
                .contains("ne garantit pas")
        );
    }

    #[test]
    fn the_coverage_line_only_appears_for_incomplete_scans() {
        assert_eq!(
            finished(0, 0, 0, ScanCoverage::default()).coverage_line(),
            None
        );
        let line = finished(0, 0, 2, ScanCoverage::default())
            .coverage_line()
            .unwrap();
        assert!(line.contains("2 non analysé(s)"));
    }

    #[test]
    fn unused_counters_type_is_reachable() {
        // Garde le type ScanCounters accessible depuis l'interface (utilisé par le futur écran).
        assert_eq!(ScanCounters::default().analyzed, 0);
    }
}
