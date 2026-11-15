#![allow(dead_code)]
//! Outils partagés des tests d'intégration : vraies clés, vraies signatures Ed25519.
use std::path::{Path, PathBuf};

use antivirus_core::application::ports::ContentVerifier;
use antivirus_core::{
    ImportError, ImportReport, build_verifier, generate_key_pair, import_signature_file,
    sign_list_file, sign_rules_file,
};

pub const EICAR: &str = concat!(
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
    "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
);
pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// Dossier temporaire contenant une paire de clés fraîchement générée.
pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub private: PathBuf,
    pub trust: PathBuf,
}

impl Fixture {
    pub fn create() -> Self {
        Self::with_id("test-key")
    }

    pub fn with_id(id: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("private.key");
        let trust = dir.path().join("trust.txt");
        generate_key_pair(id, &private, &trust).unwrap();
        Self {
            dir,
            private,
            trust,
        }
    }

    pub fn verifier(&self) -> Box<dyn ContentVerifier> {
        build_verifier(Some(self.trust.as_path())).unwrap()
    }

    fn write_signed(
        &self,
        name: &str,
        text: &str,
        version: u64,
        rules: bool,
    ) -> (PathBuf, PathBuf) {
        let file = self.dir.path().join(format!("{name}.txt"));
        let sig = self.dir.path().join(format!("{name}.sig"));
        std::fs::write(&file, text).unwrap();
        if rules {
            sign_rules_file(&self.private, &file, &sig, version).unwrap();
        } else {
            sign_list_file(&self.private, &file, &sig, version).unwrap();
        }
        (file, sig)
    }

    pub fn write_signed_list(&self, name: &str, text: &str) -> (PathBuf, PathBuf) {
        self.write_signed(name, text, 1, false)
    }

    pub fn write_signed_list_v(&self, name: &str, text: &str, version: u64) -> (PathBuf, PathBuf) {
        self.write_signed(name, text, version, false)
    }

    pub fn write_signed_rules(&self, name: &str, text: &str) -> (PathBuf, PathBuf) {
        self.write_signed(name, text, 1, true)
    }

    pub fn write_signed_rules_v(&self, name: &str, text: &str, version: u64) -> (PathBuf, PathBuf) {
        self.write_signed(name, text, version, true)
    }

    pub fn import(&self, db: &Path, list: &Path, sig: &Path) -> Result<ImportReport, ImportError> {
        import_signature_file(db, list, sig, &*self.verifier())
    }

    pub fn signed_database(&self, name: &str, text: &str) -> PathBuf {
        let (list, sig) = self.write_signed_list(name, text);
        let db = self.dir.path().join(format!("{name}.db"));
        self.import(&db, &list, &sig).unwrap();
        db
    }
}
