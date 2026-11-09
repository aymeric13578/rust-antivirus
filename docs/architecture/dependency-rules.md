# Règles de dépendance
Source de vérité exécutable : tests/architecture/tests/dependency_rules.rs

domain -> (rien) | application -> domain
detection, infrastructure, platform, security -> domain, application
core -> application, detection, infrastructure, platform, security
cli, desktop -> core
