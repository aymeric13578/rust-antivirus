use cargo_metadata::{DependencyKind, MetadataCommand};
use std::collections::{BTreeMap, BTreeSet};

/// Règles de dépendance internes (préfixe `antivirus-`).
/// Source de vérité : docs/architecture/dependency-rules.md
const RULES: &[(&str, &[&str])] = &[
    ("antivirus-domain", &[]),
    ("antivirus-application", &["antivirus-domain"]),
    (
        "antivirus-detection",
        &["antivirus-domain", "antivirus-application"],
    ),
    (
        "antivirus-infrastructure",
        &["antivirus-domain", "antivirus-application"],
    ),
    (
        "antivirus-platform",
        &["antivirus-domain", "antivirus-application"],
    ),
    (
        "antivirus-security",
        &["antivirus-domain", "antivirus-application"],
    ),
    (
        "antivirus-core",
        &[
            "antivirus-application",
            "antivirus-detection",
            "antivirus-infrastructure",
            "antivirus-platform",
            "antivirus-security",
        ],
    ),
    ("antivirus-cli", &["antivirus-core"]),
    ("antivirus-desktop", &["antivirus-core"]),
    ("architecture-tests", &[]),
];

fn rules() -> BTreeMap<&'static str, BTreeSet<&'static str>> {
    RULES
        .iter()
        .map(|(k, v)| (*k, v.iter().copied().collect()))
        .collect()
}

#[test]
fn internal_dependencies_respect_the_rules() {
    let metadata = MetadataCommand::new().exec().expect("cargo metadata");
    let rules = rules();
    let mut violations = Vec::new();

    for pkg in metadata.workspace_packages() {
        let name = pkg.name.as_str();
        let Some(allowed) = rules.get(name) else {
            violations.push(format!(
                "crate inconnue des règles : {name} (mettre à jour le test et l'ADR)"
            ));
            continue;
        };
        for dep in pkg
            .dependencies
            .iter()
            .filter(|d| d.kind == DependencyKind::Normal)
        {
            if dep.name.starts_with("antivirus-") && !allowed.contains(dep.name.as_str()) {
                violations.push(format!("{name} -> {} est interdite", dep.name));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "violations d'architecture :\n{}",
        violations.join("\n")
    );
}

#[test]
fn every_rule_matches_an_existing_crate() {
    let metadata = MetadataCommand::new().exec().expect("cargo metadata");
    let existing: BTreeSet<_> = metadata
        .workspace_packages()
        .iter()
        .map(|p| p.name.to_string())
        .collect();
    let missing: Vec<_> = RULES
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| !existing.contains(*n))
        .collect();
    assert!(
        missing.is_empty(),
        "règles sans crate correspondante : {missing:?}"
    );
}

#[test]
fn domain_has_no_external_ui_or_os_dependencies() {
    let metadata = MetadataCommand::new().exec().expect("cargo metadata");
    let domain = metadata
        .workspace_packages()
        .into_iter()
        .find(|p| p.name.as_str() == "antivirus-domain")
        .expect("antivirus-domain");
    let forbidden = [
        "gpui",
        "libc",
        "nix",
        "windows",
        "windows-sys",
        "rusqlite",
        "tokio",
    ];
    let bad: Vec<_> = domain
        .dependencies
        .iter()
        .filter(|d| d.kind == DependencyKind::Normal && forbidden.contains(&d.name.as_str()))
        .map(|d| d.name.clone())
        .collect();
    assert!(
        bad.is_empty(),
        "le domaine ne doit pas dépendre de : {bad:?}"
    );
}
