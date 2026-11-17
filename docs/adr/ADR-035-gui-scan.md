# ADR-035 : Scan depuis l'interface Tauri
Statut : accepté

- Commandes exposées : get_state (drain puis lecture), start_scan(path), rien d'autre.
- Chemin saisi dans un champ texte (pas de plugin dialog) ; validé : non vide, <= 4096 car., sans caractère de contrôle.
- Sondage toutes les 250 ms ; un seul scan à la fois ; textContent uniquement.
Limites : pas d'annulation ; seule la signature EICAR (ni --db ni --rules) ; sondage plutôt qu'événements ;
l'utilisateur peut scanner n'importe quel dossier lisible (comme la CLI).
