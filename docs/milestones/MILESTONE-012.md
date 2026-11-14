# MILESTONE-012 : Sévérité suspect / menace
Statut : terminé

- [x] Severity dérivée du score, seuil 70 (ADR-022).
- [x] Heuristiques branchées dans core avec les signatures ; le score le plus élevé gagne.
- [x] CLI : SUSPECT jamais appelé MENACE ; code de sortie 4 ; analyse incomplète non masquée.
- [x] Vérifié à la main : /bin/ls code 0, EICAR code 1.
- [x] Tests verts avec --no-fail-fast : NNN tests.
- [x] Compilation ARM64.

## Dettes
- Signature importée avec score < 70 affichée « suspect ».
- Seuil fixe ; ScanCounters ne distingue pas les niveaux.
- Liste des détections de la CLI non plafonnée.
- Exécutable malformé non signalé.
