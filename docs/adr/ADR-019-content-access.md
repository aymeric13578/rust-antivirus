# ADR-019 : Accès au contenu des fichiers
Statut : accepté

- Le fichier est lu UNE fois ; le contenu est donné aux stratégies en lecture seule
  (`DetectionSubject.content: Option<&[u8]>`). Pas de relecture (pas de TOCTOU).
- Limite d'analyse de contenu : min(64 Mio, taille maximale d'analyse). Au-delà : `content = None`,
  le fichier est quand même haché (flux) et `FileAnalysis.content_analysis = SkippedTooLarge`.
- Un fichier qui grossit pendant la lecture bascule en mode flux ; la borne max+1 s'applique toujours.
Limites : 64 Mio en mémoire par fichier (à borner si on parallélise) ; le scan de dossier
ne totalise pas encore les fichiers dont le contenu n'a pas été analysé ; pic mémoire possible
si la taille déclarée est inférieure à la taille réelle.
