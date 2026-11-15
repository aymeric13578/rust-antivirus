# MILESTONE-020 : Règles de type YARA en Rust pur
Statut : terminé

- [x] Sous-ensemble de règles (littéraux, hexadécimal avec jokers, and/or/not, any/all of them, filesize), borné (ADR-030).
- [x] RuleStrategy ; budget épuisé => RulesIncomplete (avertissement, pas de verdict) (ADR-031).
- [x] Règles chargées uniquement signées (--rules, <fichier>.sig, clé via --trust).
- [x] 5e cible de fuzzing (rule_parser).
- [x] scripts/check.sh vert. Tests : 379.

## Dettes
- Préfixe de séparation de domaine partagé avec les listes de signatures (jalon 021).
- Pas de numéro de version signé (rollback) (jalon 021).
- Recherche naïve O(n*m) ; aucune règle publique YARA ne se charge telle quelle.
