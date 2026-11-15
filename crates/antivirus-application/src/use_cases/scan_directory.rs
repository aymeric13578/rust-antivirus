use antivirus_domain::detection::DetectionVerdict;
use antivirus_domain::file::FilePath;
use antivirus_domain::scanning::{CompletedScan, Scan, ScanEvent};

use crate::commands::{AnalyzeFileCommand, ScanDirectoryCommand};
use crate::error::ScanError;
use crate::ports::{DirectoryWalker, EventPublisher, FileAnalyzer, WalkItem};
use crate::use_cases::ContentAnalysis;

/// Nombre maximal d'échecs détaillés dans le rapport (le compteur reste exact).
pub const MAX_REPORTED_FAILURES: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFailure {
    pub path: FilePath,
    pub reason: String,
}

/// Fichiers analysés mais pas examinés en profondeur (voir ADR-024).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanCoverage {
    /// Contenu non examiné : fichier trop gros, seules les empreintes ont été vérifiées.
    pub content_skipped: u64,
    /// Exécutable dont la structure n'a pas pu être lue.
    pub unparseable: u64,
    /// Recherche par règles interrompue (budget épuisé) : certaines règles n'ont pas été évaluées.
    pub rules_incomplete: u64,
}

impl ScanCoverage {
    fn record(&mut self, content_analysis: ContentAnalysis) {
        match content_analysis {
            ContentAnalysis::Performed => {}
            ContentAnalysis::SkippedTooLarge => {
                self.content_skipped = self.content_skipped.saturating_add(1);
            }
            ContentAnalysis::RulesIncomplete => {
                self.rules_incomplete = self.rules_incomplete.saturating_add(1);
            }
            ContentAnalysis::Unparseable(_) => {
                self.unparseable = self.unparseable.saturating_add(1);
            }
        }
    }

    /// Vrai si tous les fichiers analysés l'ont été en profondeur.
    pub const fn is_complete(&self) -> bool {
        self.content_skipped == 0 && self.unparseable == 0 && self.rules_incomplete == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    pub scan: CompletedScan,
    /// Au plus `MAX_REPORTED_FAILURES` entrées ; voir `scan.counters().failed` pour le total.
    pub failures: Vec<FileFailure>,
    pub coverage: ScanCoverage,
}

pub struct ScanDirectoryUseCase<W: DirectoryWalker, A: FileAnalyzer, P: EventPublisher> {
    walker: W,
    analyzer: A,
    publisher: P,
}

impl<W: DirectoryWalker, A: FileAnalyzer, P: EventPublisher> ScanDirectoryUseCase<W, A, P> {
    pub fn new(walker: W, analyzer: A, publisher: P) -> Self {
        Self {
            walker,
            analyzer,
            publisher,
        }
    }

    pub fn execute(&self, command: ScanDirectoryCommand) -> Result<ScanReport, ScanError> {
        let root = FilePath::new(command.root)?;
        let id = command.scan_id;
        let mut scan = Scan::start(id, root.clone());
        let mut failures = Vec::new();
        let mut coverage = ScanCoverage::default();

        self.publisher.publish(ScanEvent::ScanStarted {
            scan_id: id,
            root: root.clone(),
        });

        let walked = self.walker.walk(&root, &mut |item| match item {
            WalkItem::File(path) => {
                self.analyze_one(&mut scan, &mut failures, &mut coverage, path);
            }
            WalkItem::Unreadable { path, error } => {
                self.fail(&mut scan, &mut failures, path, error.to_string());
            }
        });
        if let Err(e) = walked {
            self.publisher.publish(ScanEvent::ScanFailed {
                scan_id: id,
                reason: e.to_string(),
            });
            return Err(e.into());
        }

        let completed = scan.complete();
        self.publisher.publish(ScanEvent::ScanCompleted {
            scan_id: id,
            counters: completed.counters(),
        });
        Ok(ScanReport {
            scan: completed,
            failures,
            coverage,
        })
    }

    fn analyze_one(
        &self,
        scan: &mut Scan,
        failures: &mut Vec<FileFailure>,
        coverage: &mut ScanCoverage,
        path: FilePath,
    ) {
        let id = scan.id();
        let command = AnalyzeFileCommand {
            path: path.as_path().to_path_buf(),
        };
        match self.analyzer.analyze(command) {
            Ok(analysis) => {
                scan.record_analysis(&analysis.verdict);
                coverage.record(analysis.content_analysis);
                self.publisher.publish(ScanEvent::FileAnalyzed {
                    scan_id: id,
                    path: path.clone(),
                    verdict: analysis.verdict.clone(),
                });
                if let DetectionVerdict::Detected { threat_name, score } = analysis.verdict {
                    self.publisher.publish(ScanEvent::ThreatDetected {
                        scan_id: id,
                        path,
                        threat_name,
                        score,
                    });
                }
            }
            Err(e) => self.fail(scan, failures, path, e.to_string()),
        }
    }

    fn fail(
        &self,
        scan: &mut Scan,
        failures: &mut Vec<FileFailure>,
        path: FilePath,
        reason: String,
    ) {
        scan.record_failure();
        self.publisher.publish(ScanEvent::FileFailed {
            scan_id: scan.id(),
            path: path.clone(),
            reason: reason.clone(),
        });
        if failures.len() < MAX_REPORTED_FAILURES {
            failures.push(FileFailure { path, reason });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use antivirus_domain::detection::ThreatScore;
    use antivirus_domain::file::{FileDigests, FilePathError, FileSize, FileType};
    use antivirus_domain::scanning::{ScanCounters, ScanId};

    use super::*;
    use crate::error::{AnalysisError, FileAccessError};
    use crate::ports::ParseError;
    use crate::use_cases::FileAnalysis;

    fn fp(p: &str) -> FilePath {
        FilePath::new(p).unwrap()
    }

    fn threat() -> DetectionVerdict {
        DetectionVerdict::Detected {
            threat_name: "T".into(),
            score: ThreatScore::new(90).unwrap(),
        }
    }

    fn analysis_with(
        path: &str,
        verdict: DetectionVerdict,
        content_analysis: ContentAnalysis,
    ) -> FileAnalysis {
        FileAnalysis {
            path: fp(path),
            size: FileSize::new(1),
            file_type: FileType::Unknown,
            digests: FileDigests::from_raw([0; 32], [0; 32]),
            verdict,
            content_analysis,
        }
    }

    fn analysis(path: &str, verdict: DetectionVerdict) -> FileAnalysis {
        analysis_with(path, verdict, ContentAnalysis::Performed)
    }

    struct FakeWalker {
        items: Vec<WalkItem>,
        root_error: Option<FileAccessError>,
    }

    impl DirectoryWalker for FakeWalker {
        fn walk(
            &self,
            _root: &FilePath,
            visit: &mut dyn FnMut(WalkItem),
        ) -> Result<(), FileAccessError> {
            if let Some(e) = &self.root_error {
                return Err(e.clone());
            }
            self.items.iter().cloned().for_each(visit);
            Ok(())
        }
    }

    struct FakeAnalyzer {
        results: HashMap<PathBuf, Result<FileAnalysis, AnalysisError>>,
    }

    impl FileAnalyzer for FakeAnalyzer {
        fn analyze(&self, command: AnalyzeFileCommand) -> Result<FileAnalysis, AnalysisError> {
            self.results
                .get(&command.path)
                .cloned()
                .unwrap_or(Err(AnalysisError::Access(FileAccessError::NotFound)))
        }
    }

    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<ScanEvent>>>);

    impl EventPublisher for Recorder {
        fn publish(&self, event: ScanEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    fn command() -> ScanDirectoryCommand {
        ScanDirectoryCommand {
            scan_id: ScanId::from_u128(7),
            root: PathBuf::from("/root"),
        }
    }

    fn build(
        items: Vec<WalkItem>,
        results: Vec<(&str, Result<FileAnalysis, AnalysisError>)>,
    ) -> (
        ScanDirectoryUseCase<FakeWalker, FakeAnalyzer, Recorder>,
        Recorder,
    ) {
        let recorder = Recorder::default();
        let analyzer = FakeAnalyzer {
            results: results
                .into_iter()
                .map(|(p, r)| (PathBuf::from(p), r))
                .collect(),
        };
        let uc = ScanDirectoryUseCase::new(
            FakeWalker {
                items,
                root_error: None,
            },
            analyzer,
            recorder.clone(),
        );
        (uc, recorder)
    }

    #[test]
    fn counts_analyzed_and_detected() {
        let (uc, _) = build(
            vec![WalkItem::File(fp("/a")), WalkItem::File(fp("/b"))],
            vec![
                ("/a", Ok(analysis("/a", DetectionVerdict::NotDetected))),
                ("/b", Ok(analysis("/b", threat()))),
            ],
        );
        let report = uc.execute(command()).unwrap();
        assert_eq!(
            report.scan.counters(),
            ScanCounters {
                analyzed: 2,
                detected: 1,
                failed: 0
            }
        );
        assert!(report.scan.fully_analyzed());
    }

    #[test]
    fn a_failing_file_does_not_stop_the_scan() {
        let (uc, _) = build(
            vec![WalkItem::File(fp("/denied")), WalkItem::File(fp("/ok"))],
            vec![
                (
                    "/denied",
                    Err(AnalysisError::Access(FileAccessError::PermissionDenied)),
                ),
                ("/ok", Ok(analysis("/ok", DetectionVerdict::NotDetected))),
            ],
        );
        let report = uc.execute(command()).unwrap();
        assert_eq!(
            report.scan.counters(),
            ScanCounters {
                analyzed: 1,
                detected: 0,
                failed: 1
            }
        );
        assert!(!report.scan.fully_analyzed());
        assert_eq!(report.failures.len(), 1);
        assert_eq!(report.failures[0].path, fp("/denied"));
    }

    #[test]
    fn unreadable_walk_items_are_counted_as_failures() {
        let (uc, _) = build(
            vec![WalkItem::Unreadable {
                path: fp("/locked"),
                error: FileAccessError::PermissionDenied,
            }],
            vec![],
        );
        let report = uc.execute(command()).unwrap();
        assert_eq!(report.scan.counters().failed, 1);
        assert_eq!(report.failures[0].path, fp("/locked"));
    }

    #[test]
    fn events_are_published_in_order() {
        let (uc, recorder) = build(
            vec![WalkItem::File(fp("/a")), WalkItem::File(fp("/b"))],
            vec![
                ("/a", Ok(analysis("/a", DetectionVerdict::NotDetected))),
                ("/b", Ok(analysis("/b", threat()))),
            ],
        );
        uc.execute(command()).unwrap();
        let id = ScanId::from_u128(7);
        assert_eq!(
            *recorder.0.lock().unwrap(),
            vec![
                ScanEvent::ScanStarted {
                    scan_id: id,
                    root: fp("/root")
                },
                ScanEvent::FileAnalyzed {
                    scan_id: id,
                    path: fp("/a"),
                    verdict: DetectionVerdict::NotDetected
                },
                ScanEvent::FileAnalyzed {
                    scan_id: id,
                    path: fp("/b"),
                    verdict: threat()
                },
                ScanEvent::ThreatDetected {
                    scan_id: id,
                    path: fp("/b"),
                    threat_name: "T".into(),
                    score: ThreatScore::new(90).unwrap()
                },
                ScanEvent::ScanCompleted {
                    scan_id: id,
                    counters: ScanCounters {
                        analyzed: 2,
                        detected: 1,
                        failed: 0
                    }
                },
            ]
        );
    }

    #[test]
    fn empty_directory_gives_started_and_completed() {
        let (uc, recorder) = build(vec![], vec![]);
        let report = uc.execute(command()).unwrap();
        assert_eq!(report.scan.counters(), ScanCounters::default());
        assert_eq!(recorder.0.lock().unwrap().len(), 2);
    }

    #[test]
    fn unusable_root_fails_without_completed_event() {
        let recorder = Recorder::default();
        let uc = ScanDirectoryUseCase::new(
            FakeWalker {
                items: vec![],
                root_error: Some(FileAccessError::NotFound),
            },
            FakeAnalyzer {
                results: HashMap::new(),
            },
            recorder.clone(),
        );
        assert_eq!(
            uc.execute(command()),
            Err(ScanError::Walk(FileAccessError::NotFound))
        );
        let events = recorder.0.lock().unwrap();
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, ScanEvent::ScanCompleted { .. }))
        );
    }

    #[test]
    fn unusable_root_publishes_scan_failed_after_started() {
        let recorder = Recorder::default();
        let uc = ScanDirectoryUseCase::new(
            FakeWalker {
                items: vec![],
                root_error: Some(FileAccessError::NotFound),
            },
            FakeAnalyzer {
                results: HashMap::new(),
            },
            recorder.clone(),
        );
        let _ = uc.execute(command());
        let events = recorder.0.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0], ScanEvent::ScanStarted { .. }));
        assert!(matches!(events[1], ScanEvent::ScanFailed { .. }));
    }

    #[test]
    fn empty_root_path_is_rejected() {
        let (uc, _) = build(vec![], vec![]);
        let cmd = ScanDirectoryCommand {
            scan_id: ScanId::from_u128(1),
            root: PathBuf::new(),
        };
        assert_eq!(
            uc.execute(cmd),
            Err(ScanError::InvalidPath(FilePathError::Empty))
        );
    }

    #[test]
    fn failure_list_is_capped_but_counter_is_exact() {
        let items = (0..150)
            .map(|i| WalkItem::Unreadable {
                path: fp(&format!("/f{i}")),
                error: FileAccessError::PermissionDenied,
            })
            .collect();
        let (uc, _) = build(items, vec![]);
        let report = uc.execute(command()).unwrap();
        assert_eq!(report.scan.counters().failed, 150);
        assert_eq!(report.failures.len(), MAX_REPORTED_FAILURES);
    }

    #[test]
    fn coverage_counts_skipped_and_unparseable_files() {
        let clean = DetectionVerdict::NotDetected;
        let (uc, _) = build(
            vec![
                WalkItem::File(fp("/ok")),
                WalkItem::File(fp("/big1")),
                WalkItem::File(fp("/big2")),
                WalkItem::File(fp("/broken")),
            ],
            vec![
                ("/ok", Ok(analysis("/ok", clean.clone()))),
                (
                    "/big1",
                    Ok(analysis_with(
                        "/big1",
                        clean.clone(),
                        ContentAnalysis::SkippedTooLarge,
                    )),
                ),
                (
                    "/big2",
                    Ok(analysis_with(
                        "/big2",
                        clean.clone(),
                        ContentAnalysis::SkippedTooLarge,
                    )),
                ),
                (
                    "/broken",
                    Ok(analysis_with(
                        "/broken",
                        clean,
                        ContentAnalysis::Unparseable(ParseError::Truncated),
                    )),
                ),
            ],
        );
        let report = uc.execute(command()).unwrap();
        assert_eq!(
            report.coverage,
            ScanCoverage {
                content_skipped: 2,
                unparseable: 1,
                rules_incomplete: 0
            }
        );
        assert!(!report.coverage.is_complete());
        assert_eq!(report.scan.counters().analyzed, 4);
    }

    #[test]
    fn failures_are_not_counted_in_the_coverage() {
        let (uc, _) = build(
            vec![
                WalkItem::File(fp("/denied")),
                WalkItem::Unreadable {
                    path: fp("/locked"),
                    error: FileAccessError::PermissionDenied,
                },
            ],
            vec![(
                "/denied",
                Err(AnalysisError::Access(FileAccessError::PermissionDenied)),
            )],
        );
        let report = uc.execute(command()).unwrap();
        assert_eq!(report.scan.counters().failed, 2);
        assert_eq!(report.coverage, ScanCoverage::default());
        assert!(report.coverage.is_complete());
    }

    #[test]
    fn fully_analyzed_files_leave_the_coverage_complete() {
        let (uc, _) = build(
            vec![WalkItem::File(fp("/a"))],
            vec![("/a", Ok(analysis("/a", DetectionVerdict::NotDetected)))],
        );
        assert!(uc.execute(command()).unwrap().coverage.is_complete());
    }

    #[test]
    fn coverage_counts_files_with_incomplete_rules() {
        let (uc, _) = build(
            vec![WalkItem::File(fp("/a")), WalkItem::File(fp("/b"))],
            vec![
                (
                    "/a",
                    Ok(analysis_with(
                        "/a",
                        DetectionVerdict::NotDetected,
                        ContentAnalysis::RulesIncomplete,
                    )),
                ),
                ("/b", Ok(analysis("/b", DetectionVerdict::NotDetected))),
            ],
        );
        let report = uc.execute(command()).unwrap();
        assert_eq!(report.coverage.rules_incomplete, 1);
        assert!(!report.coverage.is_complete());
    }
}
