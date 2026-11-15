use antivirus_application::error::DetectionError;
use antivirus_application::ports::{
    DetectionAssessment, DetectionNote, DetectionStrategy, DetectionSubject,
};
use antivirus_domain::detection::DetectionVerdict;

use super::RuleSet;

const NAME: &str = "rules";

/// Détection par règles de type YARA (voir ADR-030, ADR-031).
pub struct RuleStrategy {
    rules: RuleSet,
}

impl RuleStrategy {
    pub fn new(rules: RuleSet) -> Self {
        Self { rules }
    }
}

impl DetectionStrategy for RuleStrategy {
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
        let Some(content) = subject.content else {
            return Ok(DetectionAssessment::new(DetectionVerdict::NotDetected));
        };
        let report = self.rules.scan_partial(content);
        let verdict = report.best.map_or(DetectionVerdict::NotDetected, |m| {
            DetectionVerdict::Detected {
                threat_name: format!("Rule.{}", m.rule),
                score: m.score,
            }
        });
        let notes = if report.complete {
            Vec::new()
        } else {
            vec![DetectionNote::RulesIncomplete]
        };
        Ok(DetectionAssessment { verdict, notes })
    }
}

#[cfg(test)]
mod tests {
    use antivirus_domain::detection::ThreatScore;
    use antivirus_domain::file::{FileDigests, FilePath, FileSize, FileType};

    use super::*;

    const RULE: &str = r#"rule R { meta: score = 80 strings: $a = "evil" condition: $a }"#;

    fn assess(rules: &str, budget: u64, content: Option<&[u8]>) -> DetectionAssessment {
        let strategy = RuleStrategy::new(RuleSet::parse(rules).unwrap().with_budget(budget));
        let path = FilePath::new("/f").unwrap();
        let digests = FileDigests::from_raw([0; 32], [0; 32]);
        strategy
            .assess(&DetectionSubject {
                path: &path,
                size: FileSize::new(1),
                file_type: FileType::Unknown,
                digests: &digests,
                content,
            })
            .unwrap()
    }

    fn detected(name: &str, score: u8) -> DetectionVerdict {
        DetectionVerdict::Detected {
            threat_name: name.into(),
            score: ThreatScore::new(score).unwrap(),
        }
    }

    #[test]
    fn a_matching_rule_is_reported_with_its_name_and_score() {
        let result = assess(RULE, 1_000_000, Some(b"xx evil xx"));
        assert_eq!(result.verdict, detected("Rule.R", 80));
        assert!(result.notes.is_empty());
    }

    #[test]
    fn no_match_is_not_detected_without_notes() {
        let result = assess(RULE, 1_000_000, Some(b"nothing"));
        assert_eq!(result.verdict, DetectionVerdict::NotDetected);
        assert!(result.notes.is_empty());
    }

    #[test]
    fn without_content_nothing_happens() {
        let result = assess(RULE, 1_000_000, None);
        assert_eq!(result.verdict, DetectionVerdict::NotDetected);
        assert!(result.notes.is_empty());
    }

    #[test]
    fn an_exhausted_budget_is_noted_not_failed() {
        let result = assess(
            r#"rule R { strings: $a = "zzz" condition: $a }"#,
            100,
            Some(&[0u8; 5000]),
        );
        assert_eq!(result.verdict, DetectionVerdict::NotDetected);
        assert_eq!(result.notes, vec![DetectionNote::RulesIncomplete]);
    }

    #[test]
    fn a_match_found_before_the_budget_ran_out_is_still_reported() {
        let rules = r#"
            rule A { strings: $a = "x" condition: $a }
            rule B { strings: $b = "zzz" condition: $b }
        "#;
        let mut content = vec![b'x'];
        content.extend(vec![0u8; 5000]);
        let result = assess(rules, 100, Some(&content));
        assert_eq!(result.verdict, detected("Rule.A", 50));
        assert_eq!(result.notes, vec![DetectionNote::RulesIncomplete]);
    }
}
