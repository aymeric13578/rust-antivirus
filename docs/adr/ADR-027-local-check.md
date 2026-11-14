# ADR-027 : Vérification locale unique
Statut : accepté

- `scripts/check.sh` est la règle de clôture : fmt, clippy -D warnings, tests --no-fail-fast, ARM64, fuzzing court.
- Pas de CI hébergée pour l'instant (dépôt local) ; un workflow pourra appeler ce même script.
- Une étape sautée (fuzzing) est signalée comme SAUTÉE, jamais comme réussie.
Limites : le script ne vérifie ni la couverture de tests, ni les dépendances vulnérables (cargo audit) ;
le fuzzing de 20 s ne prouve rien (voir ADR-026) ; dépend des outils installés sur la machine.
