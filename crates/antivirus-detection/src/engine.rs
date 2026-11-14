use antivirus_application::error::DetectionError;
use antivirus_application::ports::{DetectionAssessment, DetectionStrategy, DetectionSubject};
use antivirus_domain::detection::DetectionVerdict;

const NAME: &str = "engine";

/// Moteur de détection (Composite, voir ADR-018) : il combine plusieurs stratégies
/// et est lui-même une stratégie, donc composable.
pub struct DetectionEngine {
    strategies: Vec<Box<dyn DetectionStrategy>>,
}

impl DetectionEngine {
    /// Refuse un moteur sans stratégie : il répondrait toujours « non détecté ».
    pub fn new(strategies: Vec<Box<dyn DetectionStrategy>>) -> Result<Self, DetectionError> {
        if strategies.is_empty() {
            return Err(DetectionError::Failed {
                strategy: NAME,
                reason: "aucune stratégie de détection configurée".to_string(),
            });
        }
        Ok(Self { strategies })
    }
}

/// Règle de combinaison : une détection l'emporte sur l'absence de détection ;
/// entre deux détections, le score strictement le plus élevé l'emporte (à égalité,
/// la première déclarée est conservée).
fn outranks(candidate: &DetectionVerdict, current: &DetectionVerdict) -> bool {
    match (candidate, current) {
        (
            DetectionVerdict::Detected { score: new, .. },
            DetectionVerdict::Detected { score: old, .. },
        ) => new > old,
        (DetectionVerdict::Detected { .. }, DetectionVerdict::NotDetected) => true,
        (DetectionVerdict::NotDetected, _) => false,
    }
}

impl DetectionStrategy for DetectionEngine {
    fn name(&self) -> &'static str {
        NAME
    }

    fn inspect(&self, subject: &DetectionSubject<'_>) -> Result<DetectionVerdict, DetectionError> {
        Ok(self.assess(subject)?.verdict)
    }

    fn assess(
        &self,
        subject: &DetectionSubject<'_>,
    ) -> Result<DetectionAssessment, DetectionError> {
        let mut best = DetectionVerdict::NotDetected;
        let mut notes = Vec::new();
        for strategy in &self.strategies {
            let assessment = strategy.assess(subject)?;
            notes.extend(assessment.notes);
            if outranks(&assessment.verdict, &best) {
                best = assessment.verdict;
            }
        }
        Ok(DetectionAssessment {
            verdict: best,
            notes,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use antivirus_domain::detection::ThreatScore;
    use antivirus_domain::file::{FileDigests, FilePath, FileSize, FileType};

    use super::*;

    struct Fixed {
        answer: Result<DetectionVerdict, DetectionError>,
        calls: Arc<AtomicUsize>,
    }

    impl DetectionStrategy for Fixed {
        fn name(&self) -> &'static str {
            "fixed"
        }

        fn inspect(&self, _s: &DetectionSubject<'_>) -> Result<DetectionVerdict, DetectionError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.answer.clone()
        }
    }

    fn detected(name: &str, score: u8) -> DetectionVerdict {
        DetectionVerdict::Detected {
            threat_name: name.into(),
            score: ThreatScore::new(score).unwrap(),
        }
    }

    fn fixed(answer: Result<DetectionVerdict, DetectionError>) -> Box<dyn DetectionStrategy> {
        Box::new(Fixed {
            answer,
            calls: Arc::default(),
        })
    }

    fn counted(
        answer: Result<DetectionVerdict, DetectionError>,
    ) -> (Box<dyn DetectionStrategy>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Box::new(Fixed {
                answer,
                calls: Arc::clone(&calls),
            }),
            calls,
        )
    }

    fn engine(list: Vec<Box<dyn DetectionStrategy>>) -> DetectionEngine {
        DetectionEngine::new(list).unwrap()
    }

    fn inspect(e: &dyn DetectionStrategy) -> Result<DetectionVerdict, DetectionError> {
        let path = FilePath::new("/f").unwrap();
        let digests = FileDigests::from_raw([0; 32], [0; 32]);
        e.inspect(&DetectionSubject {
            path: &path,
            size: FileSize::new(1),
            file_type: FileType::Unknown,
            digests: &digests,
            content: None,
        })
    }

    fn failure() -> DetectionError {
        DetectionError::Failed {
            strategy: "fixed",
            reason: "panne".into(),
        }
    }

    #[test]
    fn an_engine_without_strategy_is_refused() {
        assert!(DetectionEngine::new(vec![]).is_err());
    }

    #[test]
    fn nothing_found_gives_not_detected() {
        let e = engine(vec![fixed(Ok(DetectionVerdict::NotDetected))]);
        assert_eq!(inspect(&e), Ok(DetectionVerdict::NotDetected));
    }

    #[test]
    fn a_detection_beats_not_detected_in_any_order() {
        let a = engine(vec![
            fixed(Ok(DetectionVerdict::NotDetected)),
            fixed(Ok(detected("A", 10))),
        ]);
        let b = engine(vec![
            fixed(Ok(detected("A", 10))),
            fixed(Ok(DetectionVerdict::NotDetected)),
        ]);
        assert_eq!(inspect(&a), Ok(detected("A", 10)));
        assert_eq!(inspect(&b), Ok(detected("A", 10)));
    }

    #[test]
    fn the_highest_score_wins_regardless_of_order() {
        let a = engine(vec![
            fixed(Ok(detected("Low", 30))),
            fixed(Ok(detected("High", 90))),
        ]);
        let b = engine(vec![
            fixed(Ok(detected("High", 90))),
            fixed(Ok(detected("Low", 30))),
        ]);
        assert_eq!(inspect(&a), Ok(detected("High", 90)));
        assert_eq!(inspect(&b), Ok(detected("High", 90)));
    }

    #[test]
    fn on_a_tie_the_first_declared_wins() {
        let e = engine(vec![
            fixed(Ok(detected("First", 50))),
            fixed(Ok(detected("Second", 50))),
        ]);
        assert_eq!(inspect(&e), Ok(detected("First", 50)));
    }

    #[test]
    fn a_failing_strategy_fails_the_whole_analysis_even_after_a_detection() {
        let e = engine(vec![fixed(Ok(detected("A", 100))), fixed(Err(failure()))]);
        assert_eq!(inspect(&e), Err(failure()));
    }

    #[test]
    fn every_strategy_is_consulted_even_after_a_maximum_score() {
        let (first, first_calls) = counted(Ok(detected("Max", 100)));
        let (second, second_calls) = counted(Ok(DetectionVerdict::NotDetected));
        inspect(&engine(vec![first, second])).unwrap();
        assert_eq!(
            (
                first_calls.load(Ordering::SeqCst),
                second_calls.load(Ordering::SeqCst)
            ),
            (1, 1)
        );
    }

    #[test]
    fn an_engine_can_be_nested_inside_another() {
        let inner = engine(vec![fixed(Ok(detected("Inner", 70)))]);
        let outer = engine(vec![Box::new(inner), fixed(Ok(detected("Other", 20)))]);
        assert_eq!(inspect(&outer), Ok(detected("Inner", 70)));
    }

    #[test]
    fn a_failure_inside_a_nested_engine_propagates() {
        let inner = engine(vec![fixed(Err(failure()))]);
        let outer = engine(vec![Box::new(inner), fixed(Ok(detected("A", 20)))]);
        assert_eq!(inspect(&outer), Err(failure()));
    }

    use antivirus_application::ports::{DetectionNote, ParseError};

    struct NoteStub(Option<ParseError>);

    impl DetectionStrategy for NoteStub {
        fn name(&self) -> &'static str {
            "note"
        }

        fn inspect(&self, _s: &DetectionSubject<'_>) -> Result<DetectionVerdict, DetectionError> {
            Ok(DetectionVerdict::NotDetected)
        }

        fn assess(&self, _s: &DetectionSubject<'_>) -> Result<DetectionAssessment, DetectionError> {
            Ok(DetectionAssessment {
                verdict: DetectionVerdict::NotDetected,
                notes: self
                    .0
                    .map(DetectionNote::UnparseableExecutable)
                    .into_iter()
                    .collect(),
            })
        }
    }

    fn assess(e: &dyn DetectionStrategy) -> Result<DetectionAssessment, DetectionError> {
        let path = FilePath::new("/f").unwrap();
        let digests = FileDigests::from_raw([0; 32], [0; 32]);
        e.assess(&DetectionSubject {
            path: &path,
            size: FileSize::new(1),
            file_type: FileType::Unknown,
            digests: &digests,
            content: None,
        })
    }

    #[test]
    fn notes_from_every_strategy_are_collected_alongside_the_verdict() {
        let e = engine(vec![
            Box::new(NoteStub(Some(ParseError::Truncated))),
            fixed(Ok(detected("A", 10))),
            Box::new(NoteStub(Some(ParseError::Invalid("x")))),
        ]);
        let result = assess(&e).unwrap();
        assert_eq!(result.verdict, detected("A", 10));
        assert_eq!(
            result.notes,
            vec![
                DetectionNote::UnparseableExecutable(ParseError::Truncated),
                DetectionNote::UnparseableExecutable(ParseError::Invalid("x")),
            ]
        );
    }

    #[test]
    fn notes_survive_nesting_through_boxed_strategies() {
        let inner = engine(vec![Box::new(NoteStub(Some(ParseError::Truncated)))]);
        let outer = engine(vec![
            Box::new(inner),
            fixed(Ok(DetectionVerdict::NotDetected)),
        ]);
        assert_eq!(
            assess(&outer).unwrap().notes,
            vec![DetectionNote::UnparseableExecutable(ParseError::Truncated)]
        );
    }

    #[test]
    fn a_strategy_without_notes_adds_none() {
        let e = engine(vec![fixed(Ok(detected("A", 10))), Box::new(NoteStub(None))]);
        assert!(assess(&e).unwrap().notes.is_empty());
    }
}
