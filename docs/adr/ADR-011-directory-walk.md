# ADR-011 : Parcours de dossiers
Statut : accepté

- Parcours itératif (pile explicite), jamais récursif.
- Les liens symboliques ne sont pas suivis (cohérent avec ADR-009), ni rapportés.
- Les fichiers non réguliers (tubes, sockets, périphériques) sont ignorés.
- Une racine qui est un lien symbolique est refusée.
- Une erreur sur un sous-élément devient `Unreadable` et le parcours continue.
Limites : les éléments ignorés ne sont pas comptés dans le rapport ;
fenêtre TOCTOU minime entre le contrôle de la racine et sa lecture.
