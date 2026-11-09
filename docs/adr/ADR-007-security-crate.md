# ADR-007 : Rôle de antivirus-security
Statut : accepté

`security` est une crate d'implémentation (validation de chemins, permissions, audit).
`application` définit les ports ; `security` les implémente ; `core` la branche.
Dépendances autorisées : domain, application.
