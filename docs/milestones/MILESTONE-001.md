# MILESTONE-001 : File Analysis Foundation
Statut : terminé

## Critères
- [x] Le workspace Cargo compile (`cargo build --workspace`).
- [x] Les frontières entre crates sont respectées (tests/architecture, 3 tests).
- [x] Le domaine est indépendant de GPUI et de l'OS (aucune dépendance externe, test dédié).
- [x] Un fichier peut être ouvert et inspecté (LinuxFileReader, O_NOFOLLOW, fstat).
- [x] Format identifié par le contenu (MagicBytesDetector ; test `.txt` contenant un en-tête ELF).
- [x] SHA-256 et BLAKE3 corrects (vecteurs connus, comparés à `sha256sum`).
- [x] Signature connue détectée (EICAR, test d'intégration et CLI).
- [x] Absence de correspondance = « non détecté », jamais « sain » (pas de variante `Clean`, test sur la CLI).
- [x] Erreurs gérées (chemin invalide, introuvable, lien symbolique, trop gros, base indisponible).
- [x] Tests unitaires et d'intégration verts (67 tests).
- [x] Logs techniques (tracing, stderr, ADR-010).
- [x] Compilation ARM64 (`cargo check --target aarch64-unknown-linux-gnu`).

## Dettes connues
- Logs non couverts par un test automatique.
- ARM64 : le code compile, mais n'a jamais été exécuté sur ARM64.
- Liens symboliques dans les dossiers intermédiaires suivis (ADR-009).
- Seule la signature EICAR existe ; pas encore de base persistante (SQLite).
- Détection PE par `MZ` seul (les anciens exécutables DOS sont classés PE).
- Pas de test « accès refusé » (il échouerait sous root).
- `core` ne compile que sous Linux.
- `apps/desktop` est un squelette console sans GPUI.
