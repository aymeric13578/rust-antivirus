# ADR-023 : Exécutables illisibles
Statut : accepté

- `DetectionStrategy::assess` rend un verdict et des notes (`DetectionNote`) ; par défaut = `inspect`.
  `Box<dyn DetectionStrategy>` et `DetectionEngine` transmettent les notes.
- Un exécutable dont le parseur échoue produit `UnparseableExecutable(ParseError)` :
  ce N'EST PAS une détection (pas de score, pas de code de sortie dédié).
- `ContentAnalysis::Unparseable(ParseError)` ; `SkippedTooLarge` reste prioritaire.
- La CLI affiche un avertissement : fichier corrompu != malveillant, mais != sûr non plus.
Limites : le scan de dossier ne totalise pas ces fichiers (comme SkippedTooLarge) ; un format sans
parseur (PE, Mach-O) n'est pas signalé ; une seule note par type de cause n'est pas dédupliquée.
