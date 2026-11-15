#![no_main]
use antivirus_detection::RuleSet;
use libfuzzer_sys::fuzz_target;

const FIXED: &str = r#"rule R { strings: $a = { 41 ?? 43 } $b = "zz" condition: $a or ($b and filesize > 3) }"#;

fuzz_target!(|data: &[u8]| {
    // 1. Un texte de règles arbitraire ne doit jamais faire paniquer l'analyseur ni la recherche.
    if let Ok(set) = RuleSet::parse(&String::from_utf8_lossy(data)) {
        assert!(set.len() <= 1000);
        let _ = set.with_budget(1_000_000).scan(data);
    }
    // 2. Un contenu arbitraire ne doit jamais faire paniquer la recherche d'une règle valide.
    let fixed = RuleSet::parse(FIXED).unwrap().with_budget(1_000_000);
    let _ = fixed.scan_partial(data);
});
