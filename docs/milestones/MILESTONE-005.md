# MILESTONE-005 : Permissions de la base et modèle de menace
Statut : terminé

## Critères
- [x] Base créée en 0600, de façon atomique (O_EXCL), vérifié à la main (`-rw-------`).
- [x] Base existante : droits jamais modifiés en silence (test).
- [x] Avertissement si la base est modifiable par le groupe ou d'autres (vérifié avec 666).
- [x] Lien symbolique refusé comme chemin de base ; la cible n'est pas créée (vérifié).
- [x] Modèle de menace documenté (ADR-014), avec ce qui n'est PAS protégé.
- [x] Tests verts : 148 tests.
- [x] Compilation ARM64 (`cargo check`).

## Dettes connues
- Les droits de fichier ne protègent pas contre un processus du même compte.
- Propriétaire du fichier non vérifié.
- Aucune signature des listes ; base non vérifiée après import (MILESTONE-006).
- Fichier journal SQLite après plantage : droits non testés.
- Code ARM64 compilé, jamais exécuté.
