//! Représentation de l'état pour la page : texte déjà assaini côté Rust (ADR-034).
use antivirus_desktop::state::{AppState, Finding, Phase, Severity};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingView {
    pub path: String,
    pub name: String,
    pub score: u8,
    pub severity: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateView {
    pub running: bool,
    pub headline: String,
    pub coverage: Option<String>,
    pub findings: Vec<FindingView>,
}

fn finding(f: &Finding) -> FindingView {
    FindingView {
        path: f.path.clone(),
        name: f.name.clone(),
        score: f.score,
        severity: match f.severity {
            Severity::Malicious => "malicious",
            Severity::Suspicious => "suspicious",
        },
    }
}

impl StateView {
    pub fn from_state(state: &AppState) -> Self {
        Self {
            running: state.phase == Phase::Running,
            headline: state.headline(),
            coverage: state.coverage_line(),
            findings: state.findings.iter().map(finding).collect(),
        }
    }

    /// JSON écrit à la main : échappement strict, aucune dépendance supplémentaire.
    pub fn to_json(&self) -> String {
        let findings: Vec<String> = self
            .findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"path\":{},\"name\":{},\"score\":{},\"severity\":\"{}\"}}",
                    json_string(&f.path),
                    json_string(&f.name),
                    f.score,
                    f.severity
                )
            })
            .collect();
        let coverage = self
            .coverage
            .as_deref()
            .map_or("null".to_string(), json_string);
        format!(
            "{{\"running\":{},\"headline\":{},\"coverage\":{},\"findings\":[{}]}}",
            self.running,
            json_string(&self.headline),
            coverage,
            findings.join(",")
        )
    }
}

pub fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() || matches!(c, '<' | '>' | '&' | '\u{2028}' | '\u{2029}') => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_are_escaped_for_json_and_html() {
        assert_eq!(json_string("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(json_string("x\ny"), "\"x\\u000ay\"");
        assert_eq!(json_string("<script>"), "\"\\u003cscript\\u003e\"");
        assert_eq!(json_string("é"), "\"é\"");
        assert_eq!(json_string("😀"), "\"😀\"");
    }

    #[test]
    fn a_new_state_view_is_honest_and_has_no_findings() {
        let view = StateView::from_state(&AppState::new());
        assert!(view.headline.contains("EICAR"));
        assert!(view.findings.is_empty() && view.coverage.is_none());
        let json = view.to_json();
        assert!(json.starts_with("{\"running\":false,\"headline\":\"Aucun scan lanc"));
        assert!(json.contains("\"coverage\":null") && json.ends_with("\"findings\":[]}"));
    }

    #[test]
    fn the_page_never_uses_innerhtml_and_the_csp_is_strict() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        for file in ["dist/app.js", "dist/index.html"] {
            let text = std::fs::read_to_string(root.join(file)).unwrap();
            for forbidden in [
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "eval(",
                "document.write",
            ] {
                assert!(!text.contains(forbidden), "{file} contient {forbidden}");
            }
        }
        let conf = std::fs::read_to_string(root.join("tauri.conf.json")).unwrap();
        assert!(conf.contains("\"csp\": \"default-src 'self'\""));
        assert!(!conf.contains("http://") && !conf.contains("https://"));
    }
}
