//! Sous-ensemble de règles de type YARA, en Rust pur (voir ADR-030).
mod parser;
mod strategy;

use std::fmt;

use antivirus_domain::detection::ThreatScore;

pub use parser::RuleParseError;
pub use strategy::RuleStrategy;

pub const MAX_RULE_FILE_BYTES: usize = 1024 * 1024;
pub const MAX_RULES: usize = 1000;
pub const MAX_STRINGS_PER_RULE: usize = 64;
pub const MAX_PATTERN_LEN: usize = 256;
pub const DEFAULT_SCAN_BUDGET: u64 = 512 * 1024 * 1024;
pub(crate) const DEFAULT_SCORE: u8 = 50;

/// Octet exact (`Some`) ou joker (`None`).
pub(crate) type Pattern = Vec<Option<u8>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cmp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

impl Cmp {
    fn apply(self, left: u64, right: u64) -> bool {
        match self {
            Self::Lt => left < right,
            Self::Le => left <= right,
            Self::Gt => left > right,
            Self::Ge => left >= right,
            Self::Eq => left == right,
            Self::Ne => left != right,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Expr {
    Str(usize),
    AnyOfThem,
    AllOfThem,
    FileSize(Cmp, u64),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

impl Expr {
    fn eval(&self, matched: &[bool], size: u64) -> bool {
        match self {
            Self::Str(i) => matched.get(*i).copied().unwrap_or(false),
            Self::AnyOfThem => matched.iter().any(|&m| m),
            Self::AllOfThem => matched.iter().all(|&m| m),
            Self::FileSize(cmp, value) => cmp.apply(size, *value),
            Self::Not(e) => !e.eval(matched, size),
            Self::And(a, b) => a.eval(matched, size) && b.eval(matched, size),
            Self::Or(a, b) => a.eval(matched, size) || b.eval(matched, size),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Rule {
    pub(crate) name: String,
    pub(crate) score: ThreatScore,
    pub(crate) patterns: Vec<Pattern>,
    pub(crate) condition: Expr,
}

/// Règle qui correspond au contenu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    pub rule: String,
    pub score: ThreatScore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleScanError {
    /// Le budget d'opérations est épuisé : l'analyse par règles est incomplète.
    BudgetExceeded,
}

impl fmt::Display for RuleScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BudgetExceeded => write!(f, "budget de recherche des règles épuisé"),
        }
    }
}

impl std::error::Error for RuleScanError {}

/// Résultat d'une recherche qui a pu être interrompue par le budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleScanReport {
    /// Meilleure correspondance trouvée avant l'interruption éventuelle.
    pub best: Option<RuleMatch>,
    /// Faux si le budget s'est épuisé : certaines règles n'ont pas été évaluées.
    pub complete: bool,
}

#[derive(Debug, Clone)]
pub struct RuleSet {
    rules: Vec<Rule>,
    budget: u64,
}

impl RuleSet {
    pub fn parse(text: &str) -> Result<Self, RuleParseError> {
        Ok(Self {
            rules: parser::parse_rules(text)?,
            budget: DEFAULT_SCAN_BUDGET,
        })
    }

    #[must_use]
    pub fn with_budget(mut self, operations: u64) -> Self {
        self.budget = operations;
        self
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Règle correspondante de score le plus élevé (à égalité, la première déclarée).
    pub fn scan(&self, content: &[u8]) -> Result<Option<RuleMatch>, RuleScanError> {
        let report = self.scan_partial(content);
        if report.complete {
            Ok(report.best)
        } else {
            Err(RuleScanError::BudgetExceeded)
        }
    }

    /// Comme `scan`, mais garde la meilleure correspondance trouvée même si le budget s'épuise.
    pub fn scan_partial(&self, content: &[u8]) -> RuleScanReport {
        let size = content.len() as u64;
        let mut operations = 0u64;
        let mut best: Option<RuleMatch> = None;
        for rule in &self.rules {
            let mut matched = Vec::with_capacity(rule.patterns.len());
            for pattern in &rule.patterns {
                match contains(content, pattern, &mut operations, self.budget) {
                    Ok(found) => matched.push(found),
                    Err(RuleScanError::BudgetExceeded) => {
                        return RuleScanReport {
                            best,
                            complete: false,
                        };
                    }
                }
            }
            if rule.condition.eval(&matched, size)
                && best.as_ref().is_none_or(|b| rule.score > b.score)
            {
                best = Some(RuleMatch {
                    rule: rule.name.clone(),
                    score: rule.score,
                });
            }
        }
        RuleScanReport {
            best,
            complete: true,
        }
    }
}

/// Recherche naïve ; chaque position et chaque comparaison coûtent une opération.
fn contains(
    content: &[u8],
    pattern: &[Option<u8>],
    operations: &mut u64,
    budget: u64,
) -> Result<bool, RuleScanError> {
    if pattern.len() > content.len() {
        return Ok(false);
    }
    for start in 0..=content.len() - pattern.len() {
        *operations += 1;
        if *operations > budget {
            return Err(RuleScanError::BudgetExceeded);
        }
        let mut equal = true;
        for (i, expected) in pattern.iter().enumerate() {
            if let Some(byte) = expected {
                *operations += 1;
                if content[start + i] != *byte {
                    equal = false;
                    break;
                }
            }
        }
        if equal {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(text: &str) -> RuleSet {
        RuleSet::parse(text).unwrap()
    }

    fn scan(text: &str, content: &[u8]) -> Option<(String, u8)> {
        set(text)
            .scan(content)
            .unwrap()
            .map(|m| (m.rule, m.score.value()))
    }

    #[test]
    fn a_literal_string_matches_anywhere() {
        let rule = r#"rule R { strings: $a = "evil" condition: $a }"#;
        assert_eq!(scan(rule, b"xxevilxx"), Some(("R".into(), 50)));
        assert_eq!(scan(rule, b"evil"), Some(("R".into(), 50)));
        assert_eq!(scan(rule, b"evi"), None);
        assert_eq!(scan(rule, b""), None);
    }

    #[test]
    fn hex_patterns_support_wildcards() {
        let rule = "rule R { strings: $h = { 4D 5A ?? 90 } condition: $h }";
        assert!(scan(rule, &[1, 0x4D, 0x5A, 0x00, 0x90]).is_some());
        assert!(scan(rule, &[1, 0x4D, 0x5A, 0xFF, 0x90]).is_some());
        assert!(scan(rule, &[0x4D, 0x5A, 0x00, 0x91]).is_none());
        let leading = "rule R { strings: $h = { ?? 41 } condition: $h }";
        assert!(scan(leading, b"zA").is_some());
        assert!(scan(leading, b"A").is_none());
    }

    #[test]
    fn escapes_in_literals_are_decoded() {
        let rule = r#"rule R { strings: $a = "a\x00b\n\"\\" condition: $a }"#;
        assert!(scan(rule, b"a\x00b\n\"\\").is_some());
    }

    #[test]
    fn any_and_all_of_them() {
        let any = r#"rule R { strings: $a = "aa" $b = "bb" condition: any of them }"#;
        let all = r#"rule R { strings: $a = "aa" $b = "bb" condition: all of them }"#;
        assert!(scan(any, b"..aa..").is_some());
        assert!(scan(any, b"..cc..").is_none());
        assert!(scan(all, b"aa bb").is_some());
        assert!(scan(all, b"aa").is_none());
    }

    #[test]
    fn boolean_operators_and_parentheses() {
        let strings = r#"strings: $a = "aa" $b = "bb" $c = "cc""#;
        let check = |cond: &str, content: &[u8]| {
            scan(
                &format!("rule R {{ {strings} condition: {cond} }}"),
                content,
            )
            .is_some()
        };
        assert!(check("$a and $b", b"aa bb"));
        assert!(!check("$a and $b", b"aa"));
        assert!(check("$a or $b", b"bb"));
        assert!(check("not $a", b"bb"));
        assert!(!check("not $a", b"aa"));
        assert!(check("($a or $b) and not $c", b"aa"));
        assert!(!check("($a or $b) and not $c", b"aa cc"));
        // « and » est plus prioritaire que « or ».
        assert!(check("$a or $b and $c", b"aa"));
        assert!(!check("($a or $b) and $c", b"aa"));
    }

    #[test]
    fn filesize_comparisons() {
        let check = |cond: &str, len: usize| {
            scan(
                &format!("rule R {{ condition: filesize {cond} }}"),
                &vec![0u8; len],
            )
            .is_some()
        };
        assert!(check("== 0", 0));
        assert!(check("< 10", 9) && !check("< 10", 10));
        assert!(check("<= 10", 10) && !check("<= 10", 11));
        assert!(check("> 10", 11) && !check("> 10", 10));
        assert!(check(">= 10", 10) && !check(">= 10", 9));
        assert!(check("!= 3", 4) && !check("!= 3", 3));
    }

    #[test]
    fn the_highest_score_wins_and_ties_keep_the_first() {
        let rules = r#"
            rule Low  { meta: score = 20 strings: $a = "x" condition: $a }
            rule High { meta: score = 90 strings: $a = "x" condition: $a }
            rule High2 { meta: score = 90 strings: $a = "x" condition: $a }
        "#;
        assert_eq!(scan(rules, b"x"), Some(("High".into(), 90)));
    }

    #[test]
    fn meta_score_and_default_score() {
        assert_eq!(
            scan("rule R { meta: score = 100 condition: filesize >= 0 }", b""),
            Some(("R".into(), 100))
        );
        assert_eq!(
            scan("rule R { condition: filesize >= 0 }", b""),
            Some(("R".into(), 50))
        );
        let with_text = r#"rule R { meta: description = "ok" author = "x" score = 7 condition: filesize >= 0 }"#;
        assert_eq!(scan(with_text, b""), Some(("R".into(), 7)));
    }

    #[test]
    fn a_pattern_longer_than_the_content_does_not_match() {
        let rule = r#"rule R { strings: $a = "abcdef" condition: $a }"#;
        assert_eq!(scan(rule, b"abc"), None);
    }

    #[test]
    fn an_exhausted_budget_is_an_error_not_a_silent_miss() {
        let rules = set(r#"rule R { strings: $a = "zzz" condition: $a }"#).with_budget(10);
        assert_eq!(rules.scan(&[0u8; 1000]), Err(RuleScanError::BudgetExceeded));
        let enough = set(r#"rule R { strings: $a = "zzz" condition: $a }"#).with_budget(10_000);
        assert_eq!(enough.scan(&[0u8; 1000]), Ok(None));
    }

    #[test]
    fn scanning_never_panics_on_random_content() {
        let rules = set(
            r#"rule R { strings: $a = { 41 ?? 43 } $b = "zz" condition: $a or ($b and filesize > 3) }"#,
        );
        let mut seed: u64 = 0x1234_5678_9ABC_DEF1;
        for _ in 0..2000 {
            let len = (seed % 64) as usize;
            let content: Vec<u8> = (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    (seed >> 8) as u8 % 4 + 0x40
                })
                .collect();
            let _ = rules.scan(&content);
        }
    }
}
