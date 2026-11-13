# MILESTONE-010 : Parseur ELF
Statut : terminé

- [x] Domaine ExecutableInfo ; port ExecutableFormatParser ; ElfParser borné (ADR-020).
- [x] Troncatures, tailles géantes et mutations aléatoires : aucune panique (testé).
- [x] Tests verts avec --no-fail-fast : 242 tests.

## Dettes
- Tableau de sections étendu et segments non gérés ; pas de vrai fuzzer.
- Un nom de section invalide devient une chaîne vide, sans erreur.
