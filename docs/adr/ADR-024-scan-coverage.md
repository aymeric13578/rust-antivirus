# ADR-024 : Couverture du scan
Statut : accepté

- `ScanReport.coverage` (`ScanCoverage`) compte les fichiers analysés dont le contenu n'a pas été examiné
  (trop gros) ou dont l'exécutable est illisible. `ScanCounters` ne change pas.
- Un fichier en échec (`failed`) n'est pas compté dans la couverture.
- La CLI affiche une ligne « Couverture » dès que la couverture est incomplète.
Limites : les codes de sortie ignorent la couverture ; les formats sans parseur (PE, Mach-O) ne sont pas
signalés ; `ScanEvent` ne porte pas l'information (seul le rapport final).
