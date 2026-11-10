# ADR-012 : Base de signatures SQLite
Statut : accepté

- `rusqlite` avec la feature `bundled`, uniquement dans antivirus-infrastructure.
- Schéma : table `signatures(algorithm, digest, threat_name, score)`, clé primaire
  (algorithm, digest), CHECK sur le score. Version du schéma dans `PRAGMA user_version` (1).
- Scan : base ouverte en LECTURE SEULE. Base absente, vide, corrompue ou d'une autre
  version => `SignatureRepositoryError::Unavailable` => l'analyse échoue (jamais de
  « non détecté » par défaut).
- Écriture (`import`) : transaction unique ; refuse un fichier SQLite qui n'est pas
  une base de signatures.
Limites connues : aucune vérification d'intégrité ni de signature de la base (quiconque
peut l'écrire peut aveugler l'antivirus) ; permissions du fichier = umask par défaut.
