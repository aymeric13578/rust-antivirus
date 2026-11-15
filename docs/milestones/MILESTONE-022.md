# MILESTONE-021 et 022 : séparation de domaine, état et contrôleur de bureau
Statut : terminé

## 021 (ADR-032)
- [x] Domaine signé (liste / règles), signatures v2 versionnées, anti-rollback de la base (schéma 3) et des règles (fichier d'état).
- [x] Total de tests : non mesuré à l'époque.

## 022 (ADR-033)
- [x] AppState pur et contrôleur (fil de travail, canal borné de 1024, drain non bloquant), sans interface graphique.
- [x] Un fil de travail qui panique donne « échoué », jamais « terminé » (testé).
- [x] Textes sans « protégé » ni « sécurisé » (testé) ; noms de fichiers assainis ; détections plafonnées à 1000.
- [x] Vérifié à la main : EICAR détecté, /etc/ssl incomplet, dossier absent en échec.
- [x] scripts/check.sh vert. Tests : 419.

## GPUI : abandon provisoire (ADR-034, à écrire)
- gpui 0.2.2 ne compile pas ici : xattr 0.2.3 (via gpui_http_client puis zed-async-tar) réclame libc::ENOATTR,
  absent de libc 0.2.191 sous Linux ; cargo update ne change rien. Arbre d'environ 1400 lignes.

## Dettes
- Pas d'annulation de scan ; seule la signature EICAR dans l'interface (ni --db ni --rules).
- Le binaire desktop rend 0 même s'il y a des menaces (il signale la fin du scan).
- cargo audit / cargo deny absents de check.sh.
