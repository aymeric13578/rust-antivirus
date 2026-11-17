//! Représentation de l'état pour la page : texte déjà assaini côté Rust (ADR-034).
use antivirus_desktop::state::{AppState, Finding, Phase, Severity};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingView {
    pub path: String,
    pub name: String,
    pub score: u8,
    pub severity: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverageView {
    pub skipped: u64,
    pub unparseable: u64,
    pub rules_incomplete: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateView {
    pub running: bool,
    pub phase: &'static str,
    pub headline: String,
    pub root: Option<String>,
    pub analyzed: u64,
    pub failed: u64,
    pub malicious: u64,
    pub suspicious: u64,
    pub coverage: Option<CoverageView>,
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
            phase: match state.phase {
                Phase::Idle => "idle",
                Phase::Running => "running",
                Phase::Finished => "finished",
                Phase::Failed(_) => "failed",
            },
            headline: state.headline(),
            root: state.root.clone(),
            analyzed: state.analyzed,
            failed: state.failed,
            malicious: state.malicious,
            suspicious: state.suspicious,
            coverage: state.coverage.map(|c| CoverageView {
                skipped: c.content_skipped,
                unparseable: c.unparseable,
                rules_incomplete: c.rules_incomplete,
            }),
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
        let root = self.root.as_deref().map_or("null".to_string(), json_string);
        let coverage = self.coverage.map_or("null".to_string(), |c| {
            format!(
                "{{\"skipped\":{},\"unparseable\":{},\"rules_incomplete\":{}}}",
                c.skipped, c.unparseable, c.rules_incomplete
            )
        });
        format!(
            "{{\"running\":{},\"phase\":\"{}\",\"headline\":{},\"root\":{},\"analyzed\":{},\
             \"failed\":{},\"malicious\":{},\"suspicious\":{},\"coverage\":{},\
             \"engine\":{{\"version\":{},\"os\":{},\"arch\":{}}},\"findings\":[{}]}}",
            self.running,
            self.phase,
            json_string(&self.headline),
            root,
            self.analyzed,
            self.failed,
            self.malicious,
            self.suspicious,
            coverage,
            json_string(env!("CARGO_PKG_VERSION")),
            json_string(std::env::consts::OS),
            json_string(std::env::consts::ARCH),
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

    fn dist(file: &str) -> String {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(root.join("dist").join(file)).unwrap()
    }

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
        assert!(view.findings.is_empty() && view.coverage.is_none() && view.root.is_none());
        let json = view.to_json();
        assert!(
            json.starts_with(
                "{\"running\":false,\"phase\":\"idle\",\"headline\":\"Aucun scan lanc"
            )
        );
        assert!(json.contains("\"coverage\":null") && json.contains("\"root\":null"));
        assert!(json.ends_with("\"findings\":[]}"));
    }

    #[test]
    fn a_running_state_exposes_a_sanitized_root() {
        let mut state = AppState::new();
        state.begin("/r\u{1b}oot");
        let json = StateView::from_state(&state).to_json();
        assert!(json.contains("\"running\":true") && json.contains("\"phase\":\"running\""));
        assert!(json.contains("\"root\":\"/r\\u001boot\"") || json.contains("\"root\":\"/r?oot\""));
        assert!(!json.contains('\u{1b}'));
    }

    #[test]
    fn the_engine_block_describes_the_build() {
        let json = StateView::from_state(&AppState::new()).to_json();
        assert!(json.contains(&format!("\"os\":\"{}\"", std::env::consts::OS)));
        assert!(json.contains(&format!("\"arch\":\"{}\"", std::env::consts::ARCH)));
    }

    #[test]
    fn the_page_never_uses_innerhtml_and_the_csp_is_strict() {
        for file in ["app.js", "index.html"] {
            let text = dist(file);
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
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let conf = std::fs::read_to_string(root.join("tauri.conf.json")).unwrap();
        assert!(conf.contains("\"csp\": \"default-src 'self'\""));
        assert!(!conf.contains("http://") && !conf.contains("https://"));
        // Pas de style en ligne (bloqué par la CSP) ni de ressource distante.
        let html = dist("index.html");
        assert!(!html.contains("style=") && !html.contains("<style") && !html.contains("http"));
        assert!(!dist("style.css").contains("url(http"));
    }

    #[test]
    fn no_page_text_claims_protection_or_safety() {
        // ADR-006 : une absence de détection ne prouve jamais qu'un fichier est sûr.
        let words = [
            "protected",
            "protégé",
            "secure",
            "sécurisé",
            "safe",
            "tout va bien",
        ];
        for file in ["index.html", "app.js", "style.css"] {
            let text = dist(file).to_lowercase();
            for forbidden in words {
                assert!(!text.contains(forbidden), "{file} contient {forbidden:?}");
            }
        }
        // « 100 % » n'a de sens que dans le texte affiché, pas dans le CSS (width: 100%).
        for file in ["index.html", "app.js"] {
            let text = dist(file);
            assert!(
                !text.contains("100 %") && !text.contains("100%"),
                "{file} contient 100 %"
            );
        }
        assert!(dist("index.html").contains("ne garantit pas"));
    }
}
