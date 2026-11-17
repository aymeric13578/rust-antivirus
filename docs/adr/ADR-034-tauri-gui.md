# ADR-034 : Interface graphique Tauri (abandon de GPUI)
Statut : accepté (amende ADR-003)

- GPUI abandonné : gpui 0.2.2 ne compile pas ici. xattr 0.2.3 (via gpui_http_client puis zed-async-tar)
  réclame libc::ENOATTR, absent de libc 0.2.191 sous Linux ; la dépendance reste présente avec
  default-features = false ; cargo update ne change rien. Arbre d'environ 1400 lignes.
- Tauri 2 retenu : essai jetable concluant (fenêtre affichée, arbre d'environ 801 lignes).
- Projet séparé `apps/gui` avec son propre [workspace] (comme fuzz/) : invisible pour check.sh.
- Surface d'attaque : CSP `default-src 'self'`, aucun plugin, aucun contenu distant, commandes minimales,
  la page n'utilise jamais innerHTML (textContent seulement), noms de fichiers assainis côté Rust.
- Les textes viennent de `AppState::headline` (ADR-006) : la page n'écrit aucun message de sécurité elle-même.
Limites : dépendance à WebKitGTK système ; arbre d'environ 800 lignes à auditer (cargo audit) ; rendu
sous Wayland non testé sur d'autres machines ; pas de compilation ARM64 de la GUI.
