# ADR-008 : core ne dépend pas directement de domain
Statut : accepté

`core` (composition root) accède aux types du domaine uniquement via les
ré-exports de `antivirus-application`. Règle appliquée par tests/architecture.
