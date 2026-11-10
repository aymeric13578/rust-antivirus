# MILESTONE-003 : Base de signatures persistante
Statut : terminé

## Critères
- [x] Base SQLite ouverte en lecture seule pour scanner (ADR-012).
- [x] Base absente, vide, corrompue ou d'une autre version => analyse en échec (vérifié à la main).
- [x] Contraintes en base : clé primaire (algorithme, empreinte), CHECK sur le score.
- [x] Import transactionnel ; refuse un fichier SQLite étranger.
- [x] Tout `ScanStarted` est suivi de `ScanCompleted` ou `ScanFailed`.
- [x] Commandes `init-db` et option `--db`.
- [x] Tests verts : 115 tests.
- [x] Compilation ARM64 (`cargo check`).

## Dettes connues
- Aucune intégrité de la base : qui peut l'écrire peut aveugler l'antivirus (base signée à prévoir).
- Fichier créé avec les permissions de l'umask (observé : 644) ; viser 0600 ou un dossier dédié.
- `init-db` n'écrit que EICAR ; pas d'import depuis un fichier.
- Une requête SQL par fichier, sans cache ni mesure.
- Code ARM64 compilé, jamais exécuté.
