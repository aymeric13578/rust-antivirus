# ADR-026 : Fuzzing des parseurs
Statut : accepté

- cargo-fuzz (libFuzzer), Rust nightly, dans `fuzz/` (workspace propre, hors du workspace principal).
- Cibles : elf_parser, pe_parser (aucun panic + invariants sur les résultats Ok), heuristics (jamais Err).
- Graines versionnées dans fuzz/seeds/ ; corpus généré dans fuzz/corpus/ (ignoré par Git).
- Tout plantage trouvé devient un test unitaire de régression AVANT correction.
Limites : l'analyseur de listes de signatures n'est pas fuzzé (pub(crate)) ; pas d'exécution automatique
(CI absente) ; sanitizers par défaut seulement ; durée de campagne courte (minutes).
