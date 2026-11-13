# MILESTONE-007 : PlatformFactory
Statut : terminé

- [x] Port PlatformFactory (Abstract Factory) ; current_platform() est le seul choix de plateforme (ADR-017).
- [x] core et apps ne nomment aucun type de plateforme (test d'architecture).
- [x] Plateforme non supportée : compile_error!.
- [x] Tests verts : 196 tests.

## Dettes
- infrastructure utilise encore cfg(unix) pour les permissions.
- compile_error! non testé sur une plateforme étrangère.

## Correction
Le test d'architecture (core et apps sans nom de plateforme) échouait à la clôture :
apps/desktop affichait « Linux » en dur. Corrigé ensuite (std::env::consts).
Total mesuré après correction, avec --no-fail-fast : 213 tests.
