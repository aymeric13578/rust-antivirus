# MILESTONE-014 : Couverture du scan
Statut : terminé

- [x] ScanReport.coverage (contenu non examiné, exécutables illisibles) ; échecs exclus (ADR-024).
- [x] CLI : ligne « Couverture » dès que l'analyse n'est pas complète (vérifié à la main).
- [x] Tests verts avec --no-fail-fast : 286 tests.
- [x] Compilation ARM64.

## Dettes
- Les codes de sortie ignorent la couverture.
- PE et Mach-O non signalés comme « non analysés en profondeur ».
- La couverture n'existe que dans le rapport final, pas dans les événements.
