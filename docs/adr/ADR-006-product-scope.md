# ADR-006 : Périmètre du produit
Statut : accepté

Le produit est un moteur d'analyse antivirus. Sont exclus de la roadmap initiale :
VPN, firewall, packet filter, booster, coffre-fort de mots de passe, game mode.
Les maquettes (docs/design) servent de vision, pas de périmètre.

Règle de communication : l'interface n'affiche jamais « protégé à 100 % » ni
« sécurisé ». États autorisés : « Aucune menace détectée », « Non analysé »,
« Signatures du <date> ».
