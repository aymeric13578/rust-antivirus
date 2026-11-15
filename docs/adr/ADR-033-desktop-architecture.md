# ADR-033 : Architecture de l'application de bureau
Statut : accepté

- Le fil d'affichage n'appelle jamais le moteur : un fil de travail exécute le scan et émet des `UiEvent`
  par un canal BORNÉ (1024) ; le fil d'affichage les lit avec `drain` (non bloquant).
- `AppState::apply` est pure et testée sans interface graphique ; la fenêtre GPUI ne fait que l'afficher.
- Textes : jamais « protégé »/« sécurisé » ; « aucune détection » + « ne garantit pas » (ADR-006).
- Fil de travail interrompu sans `Finished` => état « échoué », jamais « terminé ».
- Noms de fichiers assainis (caractères de contrôle) avant affichage ; détections listées plafonnées à 1000.
Limites : pas d'annulation de scan ; scan avec la seule signature de test EICAR (pas de base --db ni de règles
dans l'interface) ; un scan à la fois ; pas de reprise.
