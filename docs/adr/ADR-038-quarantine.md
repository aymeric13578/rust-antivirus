# ADR-038 : Quarantaine
Statut : accepté

- Déplacer, jamais supprimer ; restauration possible ; jamais automatique (confirmation de l'utilisateur).
- Un suspect (< 70) exige une confirmation explicite (allow_suspicious).
- Le magasin revérifie le SHA-256 sur le fichier déplacé (anti-remplacement) ; liens symboliques refusés (ADR-009).
- QuarantineId strictement 32 hexadécimaux minuscules (sert de nom de fichier : pas de traversée de chemin).
- Dossier par défaut : ~/.local/share/antivirus/quarantine (0700). Restauration sans écraser.
Limites : module quarantine regroupé dans application (écart de découpage) ; pas de chiffrement ni de
vérification de la fraîcheur de l'index ; un processus du même compte peut modifier le dossier (ADR-014).
