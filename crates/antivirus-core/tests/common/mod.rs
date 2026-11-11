#![allow(dead_code)]
//! Outils partagés des tests d'intégration : vraies clés, vraies signatures Ed25519.
use std::path::{Path, PathBuf};

use antivirus_core::application::ports::ContentVerifier;
use antivirus_core::{
    ImportError, ImportReport, build_verifier, generate_key_pair, import_signature_file,
    sign_list_file,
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

    pub fn write_signed_list(&self, name: &str, text: &str) -> (PathBuf, PathBuf) {
        let list = self.dir.path().join(format!("{name}.txt"));
        let sig = self.dir.path().join(format!("{name}.sig"));
        std::fs::write(&list, text).unwrap();
        sign_list_file(&self.private, &list, &sig).unwrap();
        (list, sig)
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
