# MILESTONE-006 : Listes et base signées
Statut : terminé

## Critères
- [x] Liste non signée ou mal signée refusée ; base ni créée ni modifiée (vérifié à la main).
- [x] Port `ContentVerifier` (stratégie) ; Ed25519 dans antivirus-security (ADR-015).
- [x] Format `.sig` auto-descriptif (algorithme + id de clé), séparation de domaine.
- [x] Base de schéma 2 : liste signée stockée ; revérifiée à chaque ouverture (ADR-016).
- [x] Base falsifiée (DELETE direct) => `Untrusted` => analyse en échec (vérifié à la main).
- [x] Commandes `gen-key`, `sign-list`, `import-db` signé, options `--trust`.
- [x] Aucune clé de développement dans un binaire ; clés de test générées à la volée.
- [x] Tests verts : 195 tests.
- [x] Compilation ARM64 (`cargo check`).

## Dettes connues
- Rollback : une ancienne liste signée valide est acceptée (pas de version signée).
- Base modifiable après la vérification à l'ouverture (TOCTOU).
- `--trust` fourni par l'opérateur : racine de confiance modifiable par le même compte.
- Clé privée en clair (0600), graine non effacée de la mémoire.
- Ouverture coûteuse (liste relue en entier) : à mesurer.
- `init-db` supprimée ; anciennes bases (schéma 1) à recréer.
- Code ARM64 compilé, jamais exécuté.
