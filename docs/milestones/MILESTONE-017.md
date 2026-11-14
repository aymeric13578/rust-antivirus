# MILESTONE-017 : Vérification locale
Statut : terminé

- [x] scripts/check.sh : fmt, clippy -D warnings, tests --no-fail-fast, ARM64, fuzzing court (ADR-027).
- [x] Étape sautée signalée, jamais présentée comme réussie.
- [x] Le script échoue sur du code fautif (vérifié) et passe sur le code propre.
- [x] Tests : 306.

## Dettes
- Pas de CI hébergée (dépôt local) ; un workflow pourra appeler ce script.
- Pas de cargo audit ni de mesure de couverture.
