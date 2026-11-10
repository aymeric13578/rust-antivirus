# ADR-014 : Modèle de menace de la base de signatures
Statut : accepté

## Ce qu'on protège
La base de signatures (sig.db), les listes importées et les résultats de scan.

## Acteurs
- A : autre utilisateur de la machine.
- B : processus tournant sous le même compte que l'antivirus (par exemple un malware).
- C : fournisseur ou transport d'une liste de signatures (liste altérée).
- D : fichier analysé au contenu hostile.
- E : root (hors périmètre : root peut tout faire).

## Mesures en place
- A : base créée en 0600 (atomique, O_EXCL) ; avertissement si une base existante est
  modifiable par le groupe ou d'autres utilisateurs.
- A/B : base ouverte en lecture seule pour scanner ; création refusée via un lien symbolique.
- D : lectures bornées, noms échappés, base indisponible => l'analyse échoue.

## Ce qu'on ne protège PAS (dettes explicites)
- B : un processus du même compte peut changer les droits, remplacer ou vider la base.
  Les droits de fichier ne sont pas une protection d'intégrité.
- C : aucune signature numérique des listes (prévu : MILESTONE-006).
- Le propriétaire du fichier n'est pas vérifié ; la base ouverte n'est pas vérifiée
  après import (prévu : MILESTONE-006).
- Fenêtre TOCTOU minime entre le contrôle du lien symbolique et l'ouverture par SQLite.
