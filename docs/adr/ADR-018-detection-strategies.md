# ADR-018 : Stratégies de détection et moteur
Statut : accepté

- Port `DetectionStrategy` (application) ; `DetectionSubject` = chemin, taille, format, empreintes.
- `SignatureStrategy` et `DetectionEngine` (Composite) dans antivirus-detection.
- Combinaison : toutes les stratégies sont consultées ; le score le plus élevé l'emporte ;
  à égalité, la première déclarée. Une stratégie en échec => l'analyse échoue (pas de
  « non détecté » par défaut). Un moteur sans stratégie est refusé.
- Les stratégies ne voient que le sujet (pas le fichier ouvert) : le contenu brut pour
  YARA/heuristiques nécessitera une évolution du sujet (à décider dans un ADR dédié).
Limites : aucune parallélisation ni arrêt anticipé ; un échec masque une détection d'une
autre stratégie (choix strict, à rediscuter).
