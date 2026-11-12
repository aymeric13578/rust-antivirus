# ADR-017 : PlatformFactory
Statut : accepté

- Port `PlatformFactory` (application) : lecteur de fichiers, parcours de dossiers, aléa.
- `platform::current_platform()` est le SEUL endroit qui choisit la plateforme (#[cfg(target_os)]).
- Plateforme non supportée : `compile_error!` (jamais de binaire qui ne scanne rien).
- Les types Linux* ne sont pas exportés ; `core` et les apps ne nomment aucun type de plateforme
  (test dans tests/architecture).
- Ajouter Windows/macOS = nouveau module + une branche cfg dans `current_platform`.
Limites : appel dynamique (Box<dyn>) par fichier, négligeable devant l'E/S ; infrastructure
utilise encore cfg(unix) pour les permissions de fichier.
