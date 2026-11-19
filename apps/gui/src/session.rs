//! Session de scan : état et canal du fil de travail (ADR-035, ADR-037).
use std::sync::mpsc::Receiver;

use antivirus_desktop::config::{ScanConfig, start_scan_with};
use antivirus_desktop::controller::drain;
use antivirus_desktop::state::{AppState, Phase, UiEvent};

pub const MAX_PATH_CHARS: usize = 4096;

#[derive(Default)]
pub struct Session {
    pub state: AppState,
    rx: Option<Receiver<UiEvent>>,
    /// (base signée configurée, règles signées configurées).
    sources: (bool, bool),
}

pub fn validate_path(raw: &str) -> Result<&str, &'static str> {
    if raw.trim().is_empty() {
        return Err("chemin vide");
    }
    if raw.chars().count() > MAX_PATH_CHARS {
        return Err("chemin trop long");
    }
    if raw.chars().any(char::is_control) {
        return Err("chemin invalide (caractère de contrôle)");
    }
    Ok(raw)
}

impl Session {
    #[cfg(test)]
    pub fn start(&mut self, raw: &str) -> Result<(), String> {
        self.start_with(raw, "", "", "")
    }

    /// Lance un scan ; refusé si un scan est déjà en cours ou si la configuration est incohérente.
    pub fn start_with(
        &mut self,
        root: &str,
        db: &str,
        trust: &str,
        rules: &str,
    ) -> Result<(), String> {
        let root = validate_path(root).map_err(str::to_string)?;
        let config = ScanConfig::from_inputs(root, db, trust, rules)?;
        if self.state.phase == Phase::Running {
            return Err("un scan est déjà en cours".to_string());
        }
        let sources = (config.db.is_some(), config.rules.is_some());
        let rx = start_scan_with(config).map_err(|e| format!("démarrage impossible : {e}"))?;
        self.state.begin(root);
        self.rx = Some(rx);
        self.sources = sources;
        Ok(())
    }

    /// Applique les messages en attente, puis rend l'état.
    pub fn poll(&mut self) -> &AppState {
        if let Some(rx) = &self.rx {
            drain(&mut self.state, rx);
            if self.state.phase != Phase::Running {
                self.rx = None;
            }
        }
        &self.state
    }

    /// Sources configurées pour le dernier scan (texte affiché dans la carte Signatures).
    pub fn sources_label(&self) -> String {
        match self.sources {
            (false, false) => "Signature de test EICAR, intégrée au programme.".to_string(),
            (db, rules) => format!(
                "Sources configurées : {}{}. Elles sont vérifiées au démarrage du scan ; \
                 un échec empêche l'analyse.",
                if db {
                    "base de signatures signée"
                } else {
                    "signature de test EICAR"
                },
                if rules { " + règles signées" } else { "" }
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    const EICAR: &str = concat!(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    );

    #[test]
    fn paths_are_validated() {
        assert!(validate_path("/tmp").is_ok());
        for bad in ["", "   ", "a\nb", "a\u{1b}b", "a\0b"] {
            assert!(validate_path(bad).is_err(), "{bad:?}");
        }
        assert!(validate_path(&"a".repeat(MAX_PATH_CHARS)).is_ok());
        assert!(validate_path(&"a".repeat(MAX_PATH_CHARS + 1)).is_err());
    }

    #[test]
    fn a_session_scans_a_real_folder_and_refuses_a_second_scan_while_running() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("eicar.txt"), EICAR).unwrap();
        let mut session = Session::default();
        let root = dir.path().to_str().unwrap().to_string();

        session.start(&root).unwrap();
        if session.state.phase == Phase::Running {
            assert!(session.start(&root).is_err());
        }
        let start = Instant::now();
        while session.poll().phase == Phase::Running {
            assert!(start.elapsed() < Duration::from_secs(30));
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(session.state.phase, Phase::Finished);
        assert_eq!(session.state.malicious, 1);
        assert!(session.start(&root).is_ok());
    }

    #[test]
    fn an_invalid_start_leaves_the_state_untouched() {
        let mut session = Session::default();
        assert!(session.start("").is_err());
        assert!(session.start_with("/tmp", "/b.db", "", "").is_err());
        assert_eq!(session.state.phase, Phase::Idle);
        assert!(session.sources_label().contains("EICAR"));
    }

    #[test]
    fn the_sources_label_never_claims_more_than_configured() {
        let mut session = Session {
            sources: (true, false),
            ..Session::default()
        };
        let label = session.sources_label();
        assert!(label.contains("base de signatures signée") && !label.contains("règles"));
        session = Session {
            sources: (true, true),
            ..Session::default()
        };
        assert!(session.sources_label().contains("règles signées"));
    }
}
