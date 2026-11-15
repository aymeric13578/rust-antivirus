mod common;

use antivirus_core::application::commands::AnalyzeFileCommand;
use antivirus_core::application::domain::detection::{DetectionVerdict, Severity};
use antivirus_core::application::use_cases::{ContentAnalysis, FileAnalysis};
use antivirus_core::{RuleSet, analyzer_with_rules, builtin_repository, load_signed_rules};
use common::Fixture;

const RULES: &str = r#"rule Evil { meta: score = 80 strings: $a = "EVIL-MARKER" condition: $a }"#;

fn load(f: &Fixture, text: &str) -> RuleSet {
    let (list, sig) = f.write_signed_rules("rules", text);
    load_signed_rules(&list, &sig, &*f.verifier()).unwrap()
}

fn analyze(f: &Fixture, rules: RuleSet, content: &[u8]) -> FileAnalysis {
    let file = f.dir.path().join("sample.bin");
    std::fs::write(&file, content).unwrap();
    analyzer_with_rules(builtin_repository(), Some(rules))
        .execute(AnalyzeFileCommand { path: file })
        .unwrap()
}

#[test]
fn a_signed_rule_detects_a_file_as_a_threat() {
    let f = Fixture::create();
    let analysis = analyze(&f, load(&f, RULES), b"abc EVIL-MARKER xyz");
    assert!(matches!(
        analysis.verdict,
        DetectionVerdict::Detected { ref threat_name, .. } if threat_name == "Rule.Evil"
    ));
    assert_eq!(analysis.verdict.severity(), Some(Severity::Malicious));
    assert_eq!(analysis.content_analysis, ContentAnalysis::Performed);
}

#[test]
fn a_file_without_the_marker_is_not_detected() {
    let f = Fixture::create();
    let analysis = analyze(&f, load(&f, RULES), b"harmless");
    assert_eq!(analysis.verdict, DetectionVerdict::NotDetected);
}

#[test]
fn modified_rules_are_refused() {
    let f = Fixture::create();
    let (list, sig) = f.write_signed_rules("rules", RULES);
    std::fs::write(&list, RULES.replace("80", "1")).unwrap();
    assert!(load_signed_rules(&list, &sig, &*f.verifier()).is_err());
}

#[test]
fn rules_without_a_signature_file_are_refused() {
    let f = Fixture::create();
    let (list, sig) = f.write_signed_rules("rules", RULES);
    std::fs::remove_file(&sig).unwrap();
    assert!(load_signed_rules(&list, &sig, &*f.verifier()).is_err());
}

#[test]
fn rules_signed_by_an_untrusted_key_are_refused() {
    let (signer, other) = (Fixture::with_id("key-a"), Fixture::with_id("key-b"));
    let (list, sig) = signer.write_signed_rules("rules", RULES);
    assert!(load_signed_rules(&list, &sig, &*other.verifier()).is_err());
}

#[test]
fn an_exhausted_budget_is_reported_as_incomplete_not_as_a_detection() {
    let f = Fixture::create();
    let rules = load(&f, r#"rule Z { strings: $a = "zzz" condition: $a }"#).with_budget(10);
    let analysis = analyze(&f, rules, &[0u8; 5000]);
    assert_eq!(analysis.verdict, DetectionVerdict::NotDetected);
    assert_eq!(analysis.content_analysis, ContentAnalysis::RulesIncomplete);
}
