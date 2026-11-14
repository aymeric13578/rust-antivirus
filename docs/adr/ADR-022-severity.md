# ADR-022 : Sévérité des détections
Statut : accepté

- `Severity` (domaine) dérivée du score : < 70 suspect, >= 70 menace (MALICIOUS_THRESHOLD).
- La CLI distingue les deux ; codes de sortie : 1 menace, 4 suspects seuls, 3 analyse incomplète
  sans détection, 2 erreur, 0 rien.
- Les heuristiques sont branchées dans core avec les signatures ; le score le plus élevé gagne.
Limites : la sévérité ne vient que du score (une signature importée avec un score < 70 s'affiche
« suspect ») ; seuil fixe, non configurable ; ScanCounters ne distingue pas les deux niveaux.
