# ADR-009 : Politique sur les liens symboliques
Statut : accepté

Le lecteur de fichiers refuse les liens symboliques sur le dernier élément du
chemin (O_NOFOLLOW) et rend `FileAccessError::SymbolicLink`.
Limite : les liens présents dans les dossiers intermédiaires sont suivis.
Les fichiers non réguliers (tubes, périphériques, dossiers) sont refusés ;
O_NONBLOCK évite qu'un tube nommé bloque l'ouverture.
