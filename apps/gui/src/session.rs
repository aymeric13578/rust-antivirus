//! Session de scan : état et canal du fil de travail (ADR-035).
use std::sync::mpsc::Receiver;

use antivirus_desktop::controller::{drain, start_scan};
use antivirus_desktop::state::{AppState, Phase, UiEvent};

pub const MAX_PATH_CHARS: usize = 4096;

#[derive(Default)]
pub struct Session {
    pub state: AppState,
    rx: Option<Receiver<UiEvent>>,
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
    /// Lance un scan ; refusé si un scan est déjà en cours.
    pub fn start(&mut self, raw: &str) -> Result<(), String> {
        let path = validate_path(raw).map_err(str::to_string)?;
        if self.state.phase == Phase::Running {
            return Err("un scan est déjà en cours".to_string());
        }
        let rx = start_scan(path.into()).map_err(|e| format!("démarrage impossible : {e}"))?;
        self.state.begin(path);
        self.rx = Some(rx);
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
        // Un nouveau scan est de nouveau possible.
        assert!(session.start(&root).is_ok());
    }

    #[test]
    fn an_invalid_start_leaves_the_state_untouched() {
        let mut session = Session::default();
        assert!(session.start("").is_err());
        assert_eq!(session.state.phase, Phase::Idle);
    }
}
