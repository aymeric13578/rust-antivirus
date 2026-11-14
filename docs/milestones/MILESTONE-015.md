# MILESTONE-015 : Parseur PE
Statut : terminé

- [x] PeParser borné (PE32/PE32+, x86/x86_64/ARM/ARM64), enregistré dans ParserRegistry (ADR-025).
- [x] La règle W+X vaut pour ELF et PE sans modification (test d'intégration).
- [x] MZ sans structure PE => « exécutable illisible », jamais un verdict.
- [x] Tests verts avec --no-fail-fast : 306 tests.

## Dettes
- Imports, ressources, certificats non analysés ; cohérence machine/magic non vérifiée.
- Aucun test sur un vrai PE Windows.
