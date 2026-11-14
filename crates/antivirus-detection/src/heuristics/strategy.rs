use antivirus_application::error::DetectionError;
use antivirus_application::ports::{
    DetectionAssessment, DetectionNote, DetectionStrategy, DetectionSubject,
};
use antivirus_domain::detection::DetectionVerdict;

use super::entropy::HighEntropyExecutableSection;
use super::rules::{Finding, HeuristicRule, WritableExecutableSection};
use crate::executable_formats::ParserRegistry;

const NAME: &str = "heuristic";

/// Heuristiques sur les exécutables : contenu, parseur du format, règles (voir ADR-021).
pub struct ExecutableHeuristicStrategy {
    registry: ParserRegistry,
    rules: Vec<Box<dyn HeuristicRule>>,
}

impl ExecutableHeuristicStrategy {
    /// Refuse une stratégie sans règle : elle répondrait toujours « non détecté ».
    pub fn new(
        registry: ParserRegistry,
        rules: Vec<Box<dyn HeuristicRule>>,
    ) -> Result<Self, DetectionError> {
        if rules.is_empty() {
            return Err(DetectionError::Failed {
                strategy: NAME,
                reason: "aucune règle heuristique configurée".to_string(),
            });
        }
        Ok(Self { registry, rules })
    }

    pub fn with_default_rules(registry: ParserRegistry) -> Self {
        Self {
            registry,
            rules: vec![
                Box::new(WritableExecutableSection),
                Box::new(HighEntropyExecutableSection::new()),
            ],
        }
    }
}

impl DetectionStrategy for ExecutableHeuristicStrategy {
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
        let none = DetectionAssessment::new(DetectionVerdict::NotDetected);
        let Some(content) = subject.content else {
            return Ok(none);
        };
        let Some(parser) = self.registry.parser_for(subject.file_type) else {
            return Ok(none);
        };
        // Un fichier malformé est attendu face à des fichiers hostiles : ce n'est pas une panne
        // de la stratégie, ni une détection, mais on le signale (ADR-023).
        let info = match parser.parse(content) {
            Ok(info) => info,
            Err(reason) => {
                return Ok(DetectionAssessment {
                    verdict: DetectionVerdict::NotDetected,
                    notes: vec![DetectionNote::UnparseableExecutable(reason)],
                });
            }
        };

        let mut best: Option<Finding> = None;
        for rule in &self.rules {
            if let Some(finding) = rule.evaluate_with_content(&info, content)
                && best.as_ref().is_none_or(|b| finding.score > b.score)
            {
                best = Some(finding);
            }
        }
        Ok(DetectionAssessment::new(best.map_or(
            DetectionVerdict::NotDetected,
            |f| DetectionVerdict::Detected {
                threat_name: f.threat_name.to_string(),
                score: f.score,
            },
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use antivirus_application::ports::{ExecutableFormatParser, ParseError};
    use antivirus_domain::detection::ThreatScore;
    use antivirus_domain::executable::{
        CpuArchitecture, Endianness, ExecutableInfo, ExecutableSection,
    };
    use antivirus_domain::file::{FileDigests, FilePath, FileSize, FileType};

    use super::*;

    struct StubParser {
        format: FileType,
        result: Result<ExecutableInfo, ParseError>,
        calls: Arc<AtomicUsize>,
    }

    impl ExecutableFormatParser for StubParser {
        fn format(&self) -> FileType {
            self.format
        }

        fn parse(&self, _content: &[u8]) -> Result<ExecutableInfo, ParseError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.result.clone()
        }
    }

    struct FixedRule(Option<(&'static str, u8)>);

    impl HeuristicRule for FixedRule {
        fn evaluate(&self, _info: &ExecutableInfo) -> Option<Finding> {
            self.0.map(|(threat_name, score)| Finding {
                threat_name,
                score: ThreatScore::new(score).unwrap(),
            })
        }
    }

    fn info(writable_executable: bool) -> ExecutableInfo {
        ExecutableInfo {
            format: FileType::Elf,
            architecture: CpuArchitecture::X86_64,
            endianness: Endianness::Little,
            bits: 64,
            entry_point: 0,
            sections: vec![ExecutableSection {
                name: ".x".into(),
                kind: 1,
                flags: 0,
                offset: 0,
                size: 0,
                writable: writable_executable,
                executable: true,
            }],
        }
    }

    fn registry(result: Result<ExecutableInfo, ParseError>) -> (ParserRegistry, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let parser = StubParser {
            format: FileType::Elf,
            result,
            calls: Arc::clone(&calls),
        };
        (ParserRegistry::new(vec![Box::new(parser)]).unwrap(), calls)
    }

    fn inspect(
        strategy: &ExecutableHeuristicStrategy,
        file_type: FileType,
        content: Option<&[u8]>,
    ) -> Result<DetectionVerdict, DetectionError> {
        let path = FilePath::new("/f").unwrap();
        let digests = FileDigests::from_raw([0; 32], [0; 32]);
        strategy.inspect(&DetectionSubject {
            path: &path,
            size: FileSize::new(1),
            file_type,
            digests: &digests,
            content,
        })
    }

    fn detected(name: &str, score: u8) -> DetectionVerdict {
        DetectionVerdict::Detected {
            threat_name: name.into(),
            score: ThreatScore::new(score).unwrap(),
        }
    }

    #[test]
    fn a_writable_executable_section_is_reported_by_the_default_rules() {
        let (registry, _) = registry(Ok(info(true)));
        let strategy = ExecutableHeuristicStrategy::with_default_rules(registry);
        assert_eq!(
            inspect(&strategy, FileType::Elf, Some(b"x")),
            Ok(detected("Heuristic.WritableExecutableSection", 40))
        );
    }

    #[test]
    fn a_normal_executable_is_not_detected() {
        let (registry, _) = registry(Ok(info(false)));
        let strategy = ExecutableHeuristicStrategy::with_default_rules(registry);
        assert_eq!(
            inspect(&strategy, FileType::Elf, Some(b"x")),
            Ok(DetectionVerdict::NotDetected)
        );
    }

    #[test]
    fn without_content_the_parser_is_not_even_called() {
        let (registry, calls) = registry(Ok(info(true)));
        let strategy = ExecutableHeuristicStrategy::with_default_rules(registry);
        assert_eq!(
            inspect(&strategy, FileType::Elf, None),
            Ok(DetectionVerdict::NotDetected)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_format_without_parser_is_not_detected() {
        let (registry, calls) = registry(Ok(info(true)));
        let strategy = ExecutableHeuristicStrategy::with_default_rules(registry);
        assert_eq!(
            inspect(&strategy, FileType::Pe, Some(b"x")),
            Ok(DetectionVerdict::NotDetected)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_malformed_file_is_not_a_strategy_failure() {
        for error in [
            ParseError::Truncated,
            ParseError::Invalid("x"),
            ParseError::TooLarge("x"),
        ] {
            let (registry, _) = registry(Err(error));
            let strategy = ExecutableHeuristicStrategy::with_default_rules(registry);
            assert_eq!(
                inspect(&strategy, FileType::Elf, Some(b"x")),
                Ok(DetectionVerdict::NotDetected)
            );
        }
    }

    #[test]
    fn the_highest_rule_score_wins_regardless_of_order() {
        for rules in [
            vec![Some(("Low", 20)), Some(("High", 70))],
            vec![Some(("High", 70)), Some(("Low", 20))],
        ] {
            let (registry, _) = registry(Ok(info(false)));
            let boxed: Vec<Box<dyn HeuristicRule>> = rules
                .into_iter()
                .map(|r| Box::new(FixedRule(r)) as Box<dyn HeuristicRule>)
                .collect();
            let strategy = ExecutableHeuristicStrategy::new(registry, boxed).unwrap();
            assert_eq!(
                inspect(&strategy, FileType::Elf, Some(b"x")),
                Ok(detected("High", 70))
            );
        }
    }

    #[test]
    fn on_a_tie_the_first_rule_wins() {
        let (registry, _) = registry(Ok(info(false)));
        let rules: Vec<Box<dyn HeuristicRule>> = vec![
            Box::new(FixedRule(Some(("First", 50)))),
            Box::new(FixedRule(Some(("Second", 50)))),
            Box::new(FixedRule(None)),
        ];
        let strategy = ExecutableHeuristicStrategy::new(registry, rules).unwrap();
        assert_eq!(
            inspect(&strategy, FileType::Elf, Some(b"x")),
            Ok(detected("First", 50))
        );
    }

    #[test]
    fn a_strategy_without_rule_is_refused() {
        let (registry, _) = registry(Ok(info(false)));
        assert!(ExecutableHeuristicStrategy::new(registry, vec![]).is_err());
    }

    fn assess(
        strategy: &ExecutableHeuristicStrategy,
        file_type: FileType,
        content: Option<&[u8]>,
    ) -> DetectionAssessment {
        let path = FilePath::new("/f").unwrap();
        let digests = FileDigests::from_raw([0; 32], [0; 32]);
        strategy
            .assess(&DetectionSubject {
                path: &path,
                size: FileSize::new(1),
                file_type,
                digests: &digests,
                content,
            })
            .unwrap()
    }

    #[test]
    fn a_malformed_executable_is_noted_but_never_detected() {
        for error in [
            ParseError::Truncated,
            ParseError::Invalid("x"),
            ParseError::TooLarge("x"),
        ] {
            let (registry, _) = registry(Err(error));
            let strategy = ExecutableHeuristicStrategy::with_default_rules(registry);
            let result = assess(&strategy, FileType::Elf, Some(b"x"));
            assert_eq!(result.verdict, DetectionVerdict::NotDetected);
            assert_eq!(
                result.notes,
                vec![DetectionNote::UnparseableExecutable(error)]
            );
        }
    }

    #[test]
    fn no_note_without_content_without_parser_or_for_a_valid_file() {
        let (registry, _) = registry(Ok(info(false)));
        let strategy = ExecutableHeuristicStrategy::with_default_rules(registry);
        assert!(assess(&strategy, FileType::Elf, None).notes.is_empty());
        assert!(assess(&strategy, FileType::Pe, Some(b"x")).notes.is_empty());
        assert!(
            assess(&strategy, FileType::Elf, Some(b"x"))
                .notes
                .is_empty()
        );
    }
}
