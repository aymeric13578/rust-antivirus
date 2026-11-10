# MILESTONE-002 : Scan de dossier
Statut : terminé

## Critères
- [x] Entité `Scan` consommée par `complete()` (impossible de la modifier après la fin).
- [x] Événements ScanStarted, FileAnalyzed, ThreatDetected, FileFailed, ScanCompleted.
- [x] Un fichier en échec n'arrête pas le scan ; il est compté et listé (plafond de 100 détails).
- [x] Parcours itératif, liens symboliques non suivis, boucle de liens testée (ADR-011).
- [x] Commandes `analyze` et `scan` ; codes de sortie 0, 1, 2 et 3.
- [x] Un scan incomplet ne rend jamais le code 0 (vérifié sur /etc).
- [x] Tests verts : 95 tests.
- [x] Compilation ARM64 (`cargo check`).

## Dettes connues
- `ScanStarted` est publié avant la validation de la racine (pas de `ScanCompleted` si elle est invalide).
- Le rapport compte des « fichiers » non analysés alors que certains sont des dossiers.
- Les liens, tubes et sockets ignorés ne sont pas comptés.
- Pas de test « dossier illisible » (il échouerait sous root).
- `ScanId` dérivé de l'horloge et du PID : unique en pratique, pas un secret.
- Parcours séquentiel, sans mesure de performance.
- Signatures : EICAR seulement, en mémoire.
- Code ARM64 compilé, jamais exécuté.
