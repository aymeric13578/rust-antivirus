# ADR-036 : Pastille de statut et audit des dépendances
Statut : accepté

- Pastille : rouge si menace, grise si analyse incomplète, verte seulement si terminé et complet.
  « Terminé » ne doit jamais se lire « sûr » (ADR-006).
- scripts/audit.sh : cargo audit sur Cargo.lock du moteur et de apps/gui. Outil absent => SAUTÉ (code 3),
  jamais présenté comme réussi. Vulnérabilité trouvée => code 1. Hors check.sh (base distante).
Limites : cargo audit ne voit que les failles CONNUES (RustSec) ; ne remplace pas une revue de la chaîne
d'approvisionnement ; fraîcheur de la base dépendante du réseau.
