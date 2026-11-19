//! Configuration d'un scan : sources de détection authentifiées (ADR-037).
use std::path::{Path, PathBuf};

use antivirus_core::application::commands::ScanDirectoryCommand;
use antivirus_core::application::ports::{EventPublisher, SignatureRepository};
use antivirus_core::application::use_cases::ScanReport;
use antivirus_core::{
    RuleSet, build_verifier, builtin_repository, load_signed_rules_with_state, new_scan_id,
    open_signature_database, scanner_with_rules,
};

use crate::controller::spawn_scan;

pub const MAX_PATH_CHARS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanConfig {
    pub root: PathBuf,
    pub db: Option<PathBuf>,
    pub trust: Option<PathBuf>,
    pub rules: Option<PathBuf>,
}

fn check_path(raw: &str) -> Result<PathBuf, &'static str> {
    if raw.chars().count() > MAX_PATH_CHARS {
        return Err("chemin trop long");
    }
    if raw.chars().any(char::is_control) {
        return Err("chemin invalide (caractère de contrôle)");
    }
    Ok(PathBuf::from(raw))
}

fn optional(raw: &str) -> Result<Option<PathBuf>, &'static str> {
    if raw.trim().is_empty() {
        Ok(None)
    } else {
        check_path(raw).map(Some)
    }
}

impl ScanConfig {
    pub fn from_inputs(root: &str, db: &str, trust: &str, rules: &str) -> Result<Self, String> {
        if root.trim().is_empty() {
            return Err("chemin vide".to_string());
        }
        let config = Self {
            root: check_path(root).map_err(|e| format!("dossier : {e}"))?,
            db: optional(db).map_err(|e| format!("base : {e}"))?,
            trust: optional(trust).map_err(|e| format!("clé de confiance : {e}"))?,
            rules: optional(rules).map_err(|e| format!("règles : {e}"))?,
        };
        config.check_consistency()?;
        Ok(config)
    }

    fn check_consistency(&self) -> Result<(), String> {
        let needs_key = self.db.is_some() || self.rules.is_some();
        if needs_key && self.trust.is_none() {
            return Err(
                "une base ou des règles exigent un fichier de confiance (clé publique)".into(),
            );
        }
        if !needs_key && self.trust.is_some() {
            return Err("fichier de confiance sans base ni règles : retirez-le".into());
        }
        Ok(())
    }
}

pub struct Engine {
    pub signatures: Box<dyn SignatureRepository>,
    pub rules: Option<RuleSet>,
}

/// Charge et VÉRIFIE les sources. Toute erreur empêche le scan.
pub fn load_engine(config: &ScanConfig) -> Result<Engine, String> {
    config.check_consistency()?;
    let verifier = match &config.trust {
        Some(trust) => Some(build_verifier(Some(trust.as_path())).map_err(|e| e.to_string())?),
        None => None,
    };
    let signatures = match (&config.db, &verifier) {
        (Some(db), Some(v)) => {
            open_signature_database(db, &**v)
                .map_err(|e| e.to_string())?
                .repository
        }
        _ => builtin_repository(),
    };
    let rules = match (&config.rules, &verifier) {
        (Some(path), Some(v)) => {
            let mut sig = path.clone().into_os_string();
            sig.push(".sig");
            let mut state = path.clone().into_os_string();
            state.push(".state");
            let set = load_signed_rules_with_state(path, Path::new(&sig), Path::new(&state), &**v)
                .map_err(|e| e.to_string())?;
            Some(set)
        }
        _ => None,
    };
    Ok(Engine { signatures, rules })
}

pub fn run_scan<P: EventPublisher>(config: ScanConfig, publisher: P) -> Result<ScanReport, String> {
    let engine = load_engine(&config)?;
    scanner_with_rules(engine.signatures, engine.rules, publisher)
        .execute(ScanDirectoryCommand {
            scan_id: new_scan_id(),
            root: config.root,
        })
        .map_err(|e| e.to_string())
}

pub fn start_scan_with(
    config: ScanConfig,
) -> std::io::Result<std::sync::mpsc::Receiver<crate::state::UiEvent>> {
    spawn_scan(move |publisher| run_scan(config, publisher))
}

#[cfg(test)]
mod tests {
    use antivirus_core::application::domain::scanning::ScanEvent;
    use antivirus_core::{
        generate_key_pair, import_signature_file, sign_list_file, sign_rules_file,
    };

    use super::*;

    const EICAR: &str = concat!(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    );
    const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    struct Silent;

    impl EventPublisher for Silent {
        fn publish(&self, _event: ScanEvent) {}
    }

    fn cfg(root: &str, db: &str, trust: &str, rules: &str) -> Result<ScanConfig, String> {
        ScanConfig::from_inputs(root, db, trust, rules)
    }

    #[test]
    fn inputs_are_validated() {
        assert!(cfg("/tmp", "", "", "").is_ok());
        assert!(cfg("", "", "", "").is_err());
        assert!(cfg("/tmp\n", "", "", "").is_err());
        assert!(cfg("/tmp", "", &"a".repeat(MAX_PATH_CHARS + 1), "").is_err());
        assert!(cfg("/tmp", "/b.db", "", "").is_err(), "base sans clé");
        assert!(cfg("/tmp", "", "", "/r.txt").is_err(), "règles sans clé");
        assert!(
            cfg("/tmp", "", "/k.pub", "").is_err(),
            "clé sans base ni règles"
        );
        assert!(cfg("/tmp", "/b.db", "/k.pub", "/r.txt").is_ok());
    }

    #[test]
    fn a_garbage_database_prevents_the_scan() {
        let dir = tempfile::tempdir().unwrap();
        let (private, public) = (dir.path().join("k.key"), dir.path().join("k.pub"));
        generate_key_pair("k1", &private, &public).unwrap();
        let db = dir.path().join("s.db");
        std::fs::write(&db, vec![b'x'; 2048]).unwrap();
        let config = ScanConfig {
            root: dir.path().to_path_buf(),
            db: Some(db),
            trust: Some(public),
            rules: None,
        };
        assert!(run_scan(config, Silent).is_err());
    }

    #[test]
    fn a_signed_database_detects_through_the_gui_path() {
        let dir = tempfile::tempdir().unwrap();
        let (private, public) = (dir.path().join("k.key"), dir.path().join("k.pub"));
        generate_key_pair("k1", &private, &public).unwrap();
        let (list, sig, db) = (
            dir.path().join("l.txt"),
            dir.path().join("l.sig"),
            dir.path().join("s.db"),
        );
        std::fs::write(&list, format!("sha256 {EICAR_SHA256} 90 Liste.Signee\n")).unwrap();
        sign_list_file(&private, &list, &sig, 1).unwrap();
        let verifier = build_verifier(Some(public.as_path())).unwrap();
        import_signature_file(&db, &list, &sig, &*verifier).unwrap();

        let scanned = dir.path().join("scanned");
        std::fs::create_dir(&scanned).unwrap();
        std::fs::write(scanned.join("e.txt"), EICAR).unwrap();
        let config = ScanConfig {
            root: scanned,
            db: Some(db),
            trust: Some(public),
            rules: None,
        };
        let report = run_scan(config, Silent).unwrap();
        assert_eq!(report.scan.counters().detected, 1);
    }

    #[test]
    fn altered_rules_prevent_the_scan() {
        let dir = tempfile::tempdir().unwrap();
        let (private, public) = (dir.path().join("k.key"), dir.path().join("k.pub"));
        generate_key_pair("k1", &private, &public).unwrap();
        let rules = dir.path().join("r.txt");
        let rules_sig = dir.path().join("r.txt.sig");
        std::fs::write(&rules, "rule R { condition: filesize > 0 }\n").unwrap();
        sign_rules_file(&private, &rules, &rules_sig, 1).unwrap();
        std::fs::write(&rules, "rule R { condition: filesize > 1 }\n").unwrap();

        let config = ScanConfig {
            root: dir.path().to_path_buf(),
            db: None,
            trust: Some(public),
            rules: Some(rules),
        };
        let error = run_scan(config, Silent).err().unwrap();
        assert!(error.contains("non fiables"), "{error}");
    }
}
