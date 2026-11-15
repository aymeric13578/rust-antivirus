use std::fmt;

use antivirus_domain::detection::ThreatScore;

use super::{
    Cmp, DEFAULT_SCORE, Expr, MAX_PATTERN_LEN, MAX_RULE_FILE_BYTES, MAX_RULES,
    MAX_STRINGS_PER_RULE, Pattern, Rule,
};

const MAX_DEPTH: usize = 16;
const MAX_NODES: usize = 256;
const MAX_NAME_LEN: usize = 64;

/// Erreur d'analyse : numéro de ligne et motif statique (jamais le contenu de la règle).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleParseError {
    pub line: usize,
    pub reason: &'static str,
}

impl fmt::Display for RuleParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "règles, ligne {} : {}", self.line, self.reason)
    }
}

impl std::error::Error for RuleParseError {}

type Res<T> = Result<T, RuleParseError>;

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn err<T>(&self, reason: &'static str) -> Res<T> {
        let upto = self.pos.min(self.src.len());
        let line = 1 + self.src[..upto].iter().filter(|&&b| b == b'\n').count();
        Err(RuleParseError { line, reason })
    }

    fn skip_ws(&mut self) {
        loop {
            match self.src.get(self.pos) {
                Some(b) if b.is_ascii_whitespace() => self.pos += 1,
                Some(b'/') if self.src.get(self.pos + 1) == Some(&b'/') => {
                    while self.src.get(self.pos).is_some_and(|&b| b != b'\n') {
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, byte: u8, reason: &'static str) -> Res<()> {
        if self.eat(byte) {
            Ok(())
        } else {
            self.err(reason)
        }
    }

    fn ident(&mut self) -> Res<&'a str> {
        self.skip_ws();
        let src: &'a [u8] = self.src;
        let start = self.pos;
        while src
            .get(self.pos)
            .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            self.pos += 1;
        }
        if start == self.pos {
            return self.err("identifiant attendu");
        }
        if self.pos - start > MAX_NAME_LEN {
            return self.err("identifiant trop long");
        }
        match std::str::from_utf8(&src[start..self.pos]) {
            Ok(text) => Ok(text),
            Err(_) => self.err("identifiant invalide"),
        }
    }

    fn peek_ident(&mut self) -> Option<&'a str> {
        let saved = self.pos;
        let found = self.ident().ok();
        self.pos = saved;
        found
    }

    fn number(&mut self) -> Res<u64> {
        self.skip_ws();
        let start = self.pos;
        let mut value: u64 = 0;
        while let Some(&b) = self.src.get(self.pos) {
            if !b.is_ascii_digit() {
                break;
            }
            value = match value
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(b - b'0')))
            {
                Some(v) => v,
                None => return self.err("nombre trop grand"),
            };
            self.pos += 1;
        }
        if start == self.pos {
            self.err("nombre attendu")
        } else {
            Ok(value)
        }
    }

    fn hex_byte(&mut self) -> Res<u8> {
        let high = self.src.get(self.pos).copied().and_then(nibble);
        let low = self.src.get(self.pos + 1).copied().and_then(nibble);
        match (high, low) {
            (Some(h), Some(l)) => {
                self.pos += 2;
                Ok((h << 4) | l)
            }
            _ => self.err("octet hexadécimal attendu (deux chiffres)"),
        }
    }

    fn quoted(&mut self, max_len: usize) -> Res<Vec<u8>> {
        self.expect(b'"', "guillemet attendu")?;
        let mut out = Vec::new();
        loop {
            let Some(&byte) = self.src.get(self.pos) else {
                return self.err("chaîne non terminée");
            };
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\n' => return self.err("chaîne sur plusieurs lignes"),
                b'\\' => {
                    let Some(&escape) = self.src.get(self.pos) else {
                        return self.err("chaîne non terminée");
                    };
                    self.pos += 1;
                    match escape {
                        b'\\' => out.push(b'\\'),
                        b'"' => out.push(b'"'),
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'x' => {
                            let value = self.hex_byte()?;
                            out.push(value);
                        }
                        _ => return self.err("séquence d'échappement inconnue"),
                    }
                }
                other => out.push(other),
            }
            if out.len() > max_len {
                return self.err("chaîne trop longue");
            }
        }
    }

    fn hex_pattern(&mut self) -> Res<Pattern> {
        let mut out: Pattern = Vec::new();
        loop {
            self.skip_ws();
            match self.src.get(self.pos) {
                None => return self.err("motif hexadécimal non terminé"),
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'?') => {
                    if self.src.get(self.pos + 1) != Some(&b'?') {
                        return self.err("joker '??' attendu");
                    }
                    self.pos += 2;
                    out.push(None);
                }
                Some(_) => {
                    let value = self.hex_byte()?;
                    out.push(Some(value));
                }
            }
            if out.len() > MAX_PATTERN_LEN {
                return self.err("motif trop long");
            }
        }
    }

    fn enter(&mut self) -> Res<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return self.err("condition trop imbriquée");
        }
        Ok(())
    }

    fn node(&mut self) -> Res<()> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return self.err("condition trop longue");
        }
        Ok(())
    }

    fn rule(&mut self) -> Res<Rule> {
        let name = self.ident()?.to_string();
        self.expect(b'{', "'{' attendu")?;
        let mut score = DEFAULT_SCORE;
        let mut names: Vec<String> = Vec::new();
        let mut patterns: Vec<Pattern> = Vec::new();
        let mut condition = None;
        self.nodes = 0;
        self.depth = 0;
        while !self.eat(b'}') {
            let section = self.ident()?;
            self.expect(b':', "':' attendu après le nom de section")?;
            match section {
                "meta" => score = self.meta(score)?,
                "strings" => self.strings(&mut names, &mut patterns)?,
                "condition" => {
                    if condition.is_some() {
                        return self.err("condition en double");
                    }
                    condition = Some(self.expr(&names)?);
                }
                _ => return self.err("section inconnue (meta, strings, condition)"),
            }
        }
        let Some(condition) = condition else {
            return self.err("condition manquante");
        };
        let score = match ThreatScore::new(score) {
            Ok(score) => score,
            Err(_) => return self.err("score hors de 0..=100"),
        };
        Ok(Rule {
            name,
            score,
            patterns,
            condition,
        })
    }

    fn meta(&mut self, mut score: u8) -> Res<u8> {
        while let Some(key) = self.peek_ident() {
            if matches!(key, "meta" | "strings" | "condition") {
                break;
            }
            self.ident()?;
            self.expect(b'=', "'=' attendu")?;
            if self.peek() == Some(b'"') {
                self.quoted(MAX_PATTERN_LEN)?;
                if key == "score" {
                    return self.err("score numérique attendu");
                }
            } else {
                let value = self.number()?;
                if key == "score" {
                    score = match u8::try_from(value) {
                        Ok(v) if v <= 100 => v,
                        _ => return self.err("score hors de 0..=100"),
                    };
                }
            }
        }
        Ok(score)
    }

    fn strings(&mut self, names: &mut Vec<String>, patterns: &mut Vec<Pattern>) -> Res<()> {
        while self.peek() == Some(b'$') {
            self.pos += 1;
            let name = self.ident()?;
            self.expect(b'=', "'=' attendu")?;
            let pattern: Pattern = if self.eat(b'{') {
                self.hex_pattern()?
            } else {
                self.quoted(MAX_PATTERN_LEN)?
                    .into_iter()
                    .map(Some)
                    .collect()
            };
            if pattern.is_empty() {
                return self.err("motif vide");
            }
            if pattern.iter().all(Option::is_none) {
                return self.err("motif uniquement composé de jokers");
            }
            if names.len() >= MAX_STRINGS_PER_RULE {
                return self.err("trop de chaînes dans la règle");
            }
            if names.iter().any(|n| n == name) {
                return self.err("chaîne déclarée deux fois");
            }
            if self.peek_ident().is_some_and(|word| word != "condition") {
                return self.err("modificateur de chaîne non pris en charge");
            }
            names.push(name.to_string());
            patterns.push(pattern);
        }
        Ok(())
    }

    fn expr(&mut self, names: &[String]) -> Res<Expr> {
        self.enter()?;
        let mut left = self.and_expr(names)?;
        while self.peek_ident() == Some("or") {
            self.ident()?;
            let right = self.and_expr(names)?;
            self.node()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        self.depth -= 1;
        Ok(left)
    }

    fn and_expr(&mut self, names: &[String]) -> Res<Expr> {
        let mut left = self.unary(names)?;
        while self.peek_ident() == Some("and") {
            self.ident()?;
            let right = self.unary(names)?;
            self.node()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn unary(&mut self, names: &[String]) -> Res<Expr> {
        if self.peek_ident() == Some("not") {
            self.ident()?;
            self.enter()?;
            let inner = self.unary(names)?;
            self.depth -= 1;
            self.node()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.primary(names)
    }

    fn primary(&mut self, names: &[String]) -> Res<Expr> {
        self.node()?;
        if self.eat(b'(') {
            let inner = self.expr(names)?;
            self.expect(b')', "')' attendu")?;
            return Ok(inner);
        }
        if self.eat(b'$') {
            let name = self.ident()?;
            return match names.iter().position(|n| n == name) {
                Some(index) => Ok(Expr::Str(index)),
                None => self.err("chaîne inconnue dans la condition"),
            };
        }
        match self.ident() {
            Ok(word @ ("any" | "all")) => {
                if self.ident().ok() != Some("of") || self.ident().ok() != Some("them") {
                    return self.err("« any of them » ou « all of them » attendu");
                }
                if names.is_empty() {
                    return self.err("aucune chaîne déclarée");
                }
                Ok(if word == "any" {
                    Expr::AnyOfThem
                } else {
                    Expr::AllOfThem
                })
            }
            Ok("filesize") => {
                let cmp = self.comparator()?;
                Ok(Expr::FileSize(cmp, self.number()?))
            }
            _ => self.err("expression non prise en charge"),
        }
    }

    fn comparator(&mut self) -> Res<Cmp> {
        self.skip_ws();
        let two = self.src.get(self.pos..self.pos + 2);
        let (cmp, len) = match (two, self.src.get(self.pos)) {
            (Some(b"<="), _) => (Cmp::Le, 2),
            (Some(b">="), _) => (Cmp::Ge, 2),
            (Some(b"=="), _) => (Cmp::Eq, 2),
            (Some(b"!="), _) => (Cmp::Ne, 2),
            (_, Some(b'<')) => (Cmp::Lt, 1),
            (_, Some(b'>')) => (Cmp::Gt, 1),
            _ => return self.err("comparateur attendu"),
        };
        self.pos += len;
        Ok(cmp)
    }
}

pub(super) fn parse_rules(text: &str) -> Res<Vec<Rule>> {
    if text.len() > MAX_RULE_FILE_BYTES {
        return Err(RuleParseError {
            line: 1,
            reason: "fichier de règles trop volumineux",
        });
    }
    let mut parser = Parser {
        src: text.as_bytes(),
        pos: 0,
        depth: 0,
        nodes: 0,
    };
    let mut rules: Vec<Rule> = Vec::new();
    while parser.peek().is_some() {
        if parser.ident()? != "rule" {
            return parser.err("mot-clé 'rule' attendu");
        }
        if rules.len() >= MAX_RULES {
            return parser.err("trop de règles");
        }
        let rule = parser.rule()?;
        if rules.iter().any(|r| r.name == rule.name) {
            return parser.err("nom de règle en double");
        }
        rules.push(rule);
    }
    if rules.is_empty() {
        return parser.err("aucune règle");
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(text: &str) -> &'static str {
        parse_rules(text).err().map(|e| e.reason).unwrap_or("OK")
    }

    #[test]
    fn a_complete_rule_file_with_comments_parses() {
        let text = r#"
            // premier fichier
            rule A { meta: score = 80 strings: $a = "x" // note
                     condition: $a }
            rule B { condition: filesize > 1 }
        "#;
        assert_eq!(parse_rules(text).unwrap().len(), 2);
    }

    #[test]
    fn malformed_files_are_refused_with_a_reason() {
        let cases = [
            ("", "aucune règle"),
            ("   // rien\n", "aucune règle"),
            ("rule", "identifiant attendu"),
            ("rule A", "'{' attendu"),
            ("rule A {", "identifiant attendu"),
            ("rule A { condition: }", "expression non prise en charge"),
            ("rule A { strings: $a = \"x\" }", "condition manquante"),
            (
                "rule A { strings: $a = \"x\" condition: $b }",
                "chaîne inconnue dans la condition",
            ),
            (
                "rule A { condition: $a strings: $a = \"x\" }",
                "chaîne inconnue dans la condition",
            ),
            (
                "rule A { foo: x }",
                "section inconnue (meta, strings, condition)",
            ),
            (
                "rule A { strings: $a = \"x\" $a = \"y\" condition: $a }",
                "chaîne déclarée deux fois",
            ),
            (
                "rule A { strings: $a = { ?? ?? } condition: $a }",
                "motif uniquement composé de jokers",
            ),
            ("rule A { strings: $a = \"\" condition: $a }", "motif vide"),
            (
                "rule A { strings: $a = { 4 } condition: $a }",
                "octet hexadécimal attendu (deux chiffres)",
            ),
            (
                "rule A { strings: $a = { 4D ? } condition: $a }",
                "joker '??' attendu",
            ),
            (
                "rule A { strings: $a = \"x\" nocase condition: $a }",
                "modificateur de chaîne non pris en charge",
            ),
            (
                "rule A { strings: $a = /x/ condition: $a }",
                "guillemet attendu",
            ),
            (
                "rule A { strings: $a = \"x\\q\" condition: $a }",
                "séquence d'échappement inconnue",
            ),
            ("rule A { strings: $a = \"x", "chaîne non terminée"),
            (
                "rule A { condition: any of them }",
                "aucune chaîne déclarée",
            ),
            ("rule A { condition: filesize }", "comparateur attendu"),
            ("rule A { condition: filesize > }", "nombre attendu"),
            (
                "rule A { condition: filesize > 99999999999999999999999 }",
                "nombre trop grand",
            ),
            (
                "rule A { condition: 1 of them }",
                "expression non prise en charge",
            ),
            (
                "rule A { meta: score = 101 condition: filesize > 0 }",
                "score hors de 0..=100",
            ),
            (
                "rule A { meta: score = \"x\" condition: filesize > 0 }",
                "score numérique attendu",
            ),
            (
                "rule A { condition: filesize > 0 condition: filesize > 1 }",
                "condition en double",
            ),
            (
                "rule A { condition: filesize > 0 } rule A { condition: filesize > 0 }",
                "nom de règle en double",
            ),
            ("import \"pe\"", "mot-clé 'rule' attendu"),
            ("rule A { condition: (filesize > 0 }", "')' attendu"),
        ];
        for (text, expected) in cases {
            assert_eq!(reason(text), expected, "source : {text}");
        }
    }

    #[test]
    fn the_error_carries_the_right_line_number_and_no_source_text() {
        let text = "rule A {\n  condition: filesize > 0\n}\nrule B {\n  strings: $secret = nope\n  condition: $secret\n}";
        let error = parse_rules(text).unwrap_err();
        assert_eq!(error.line, 5);
        assert!(!error.to_string().contains("secret"));
    }

    #[test]
    fn size_limits_are_enforced() {
        let strings = |n: usize| {
            let decl: String = (0..n).map(|i| format!("$s{i} = \"a{i}\" ")).collect();
            format!("rule A {{ strings: {decl} condition: any of them }}")
        };
        assert!(parse_rules(&strings(MAX_STRINGS_PER_RULE)).is_ok());
        assert_eq!(
            reason(&strings(MAX_STRINGS_PER_RULE + 1)),
            "trop de chaînes dans la règle"
        );

        let pattern = |n: usize| {
            format!(
                "rule A {{ strings: $a = \"{}\" condition: $a }}",
                "a".repeat(n)
            )
        };
        assert!(parse_rules(&pattern(MAX_PATTERN_LEN)).is_ok());
        assert_eq!(reason(&pattern(MAX_PATTERN_LEN + 1)), "chaîne trop longue");

        let rules = |n: usize| -> String {
            (0..n)
                .map(|i| format!("rule R{i} {{ condition: filesize > {i} }}\n"))
                .collect()
        };
        assert_eq!(parse_rules(&rules(MAX_RULES)).unwrap().len(), MAX_RULES);
        assert_eq!(reason(&rules(MAX_RULES + 1)), "trop de règles");

        let huge = format!(
            "{}{}",
            "// ".repeat(MAX_RULE_FILE_BYTES / 3 + 1),
            "rule A { condition: filesize > 0 }"
        );
        assert_eq!(reason(&huge), "fichier de règles trop volumineux");
    }

    #[test]
    fn deep_or_long_conditions_are_refused_without_overflowing_the_stack() {
        let nested = format!(
            "rule A {{ condition: {}filesize > 0{} }}",
            "(".repeat(40),
            ")".repeat(40)
        );
        assert_eq!(reason(&nested), "condition trop imbriquée");
        let nots = format!("rule A {{ condition: {}filesize > 0 }}", "not ".repeat(40));
        assert_eq!(reason(&nots), "condition trop imbriquée");
        let long = format!(
            "rule A {{ condition: {}filesize > 0 }}",
            "filesize > 0 or ".repeat(300)
        );
        assert_eq!(reason(&long), "condition trop longue");
    }

    #[test]
    fn random_mutations_of_a_valid_file_never_panic() {
        let valid = r#"rule A { meta: score = 60 strings: $a = "ab\x00" $b = { 4D ?? 90 } condition: ($a and not $b) or any of them or filesize > 10 }"#;
        let mut seed: u64 = 0xA5A5_5A5A_1234_8765;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..5000 {
            let mut bytes = valid.as_bytes().to_vec();
            for _ in 0..3 {
                let i = (next() % bytes.len() as u64) as usize;
                bytes[i] = next() as u8;
            }
            let end = (next() % (bytes.len() as u64 + 1)) as usize;
            let _ = parse_rules(&String::from_utf8_lossy(&bytes[..end]));
        }
    }
}
