# MILESTONE-009 : Accès au contenu
Statut : terminé

- [x] Fichier lu une seule fois en mémoire, borné à 64 Mio (ADR-019).
- [x] DetectionSubject.content: Option<&[u8]> ; None au-delà de la limite.
- [x] FileAnalysis.content_analysis ; avertissement CLI si le contenu n'a pas été analysé (vérifié avec 70 Mo).
- [x] Fichier qui grossit pendant la lecture : bascule en mode flux (testé).
- [x] Tests verts avec --no-fail-fast : 218 tests.
- [x] Compilation ARM64.

## Dettes
- Le scan de dossier ne totalise pas les fichiers dont le contenu n'a pas été analysé.
- Mémoire : à borner globalement si on parallélise.
- Pic mémoire possible si la taille déclarée est inférieure à la taille réelle.
