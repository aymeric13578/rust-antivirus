# MILESTONE-016 : Fuzzing des parseurs
Statut : terminé

- [x] cargo-fuzz (nightly) dans fuzz/, workspace séparé ; workspace principal inchangé (306 tests) (ADR-026).
- [x] Cibles : elf_parser, pe_parser (invariants sur les résultats Ok), heuristics (jamais Err).
- [x] Campagne de 60 s par cible : elf_parser 743 525 exécutions, pe_parser 2 678 132, heuristics 1 298 659 ; aucun plantage.
- [x] Graines versionnées (vrai ELF /bin/true, PE fabriqués) ; corpus et target ignorés par Git.

## Dettes
- Campagne très courte : à relancer longuement (heures) avant de conclure quoi que ce soit.
- Aucune exécution automatique (pas d'intégration continue).
- L'analyseur de listes de signatures n'est pas fuzzé (pub(crate)).
- Aucun vrai exécutable Windows dans les graines PE.
