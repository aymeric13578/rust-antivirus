# ADR-016 : Base signée et fichier de confiance
Statut : accepté

- Schéma 2 : `signatures` + `list_meta(id=1, list BLOB, sig BLOB)`, user_version = 2.
- Une base = une liste signée ; `import-db` remplace tout (transaction unique).
- Import : signature vérifiée AVANT toute écriture ; échec => base ni créée ni modifiée.
  Une liste sans signature valide est refusée (décision du jalon 006).
- Ouverture : (1) signature de la liste stockée vérifiée, (2) liste ré-analysée,
  (3) contenu de la table == contenu de la liste, sinon `Untrusted` => l'analyse échoue.
- Schéma 1 (non signé) refusé ; `init-db` supprimée.
- TrustStore : clés embarquées (vide tant qu'il n'y a pas de clé de production) +
  fichier `--trust` (`<id> <clé publique hexa>` par ligne) fourni par l'opérateur.
  Tant qu'aucune clé n'est embarquée, la confiance repose sur ce fichier : un processus
  du même compte qui peut le modifier peut changer la racine de confiance.
Limites : pas de protection contre le retour à une ancienne liste valide (rollback :
pas de numéro de version signé) ; la base peut être modifiée APRÈS la vérification à
l'ouverture (fenêtre TOCTOU) ; la base est relue en entier à chaque ouverture ;
clé privée en clair sur disque (0600), graine non effacée de la mémoire.
