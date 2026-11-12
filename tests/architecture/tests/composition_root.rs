use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// `core` et les apps ne nomment aucun type de plateforme (ADR-017).
#[test]
fn core_and_apps_name_no_platform_specific_item() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut violations = Vec::new();
    for dir in [
        "crates/antivirus-core/src",
        "apps/cli/src",
        "apps/desktop/src",
    ] {
        let mut files = Vec::new();
        rust_files(&root.join(dir), &mut files);
        assert!(
            !files.is_empty(),
            "aucun fichier dans {dir} : test sans effet"
        );
        for file in files {
            let text = fs::read_to_string(&file).unwrap();
            for forbidden in ["Linux", "target_os"] {
                if text.contains(forbidden) {
                    violations.push(format!("{} contient {forbidden:?}", file.display()));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "dépendance de plateforme interdite :\n{}",
        violations.join("\n")
    );
}
