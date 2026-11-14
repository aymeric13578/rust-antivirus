# MILESTONE-013 : Exécutables illisibles
Statut : terminé

- [x] DetectionStrategy::assess et DetectionNote ; notes transmises par Box<dyn> et par le moteur (ADR-023).
- [x] ContentAnalysis::Unparseable ; SkippedTooLarge prioritaire.
- [x] CLI : avertissement sans verdict ni changement de code de sortie (vérifié sur un ELF tronqué).
- [x] Tests verts avec --no-fail-fast : 279 tests.
- [x] Compilation ARM64.

## Dettes
- Le scan de dossier ne compte ni les fichiers illisibles ni ceux dont le contenu n'a pas été analysé.
- PE et Mach-O non signalés comme « non analysés en profondeur ».
- Les codes de sortie ne reflètent pas l'avertissement.
