# MILESTONE-004 : Import de signatures
Statut : terminé

## Critères
- [x] Format texte défini (ADR-013) : `sha256 <hexa> <score> <nom>`, commentaires et lignes vides ignorés.
- [x] Une ligne invalide est rejetée avec son numéro ; les valides sont importées en une transaction.
- [x] Aucune ligne valide : la base n'est pas créée (vérifié).
- [x] Bornes : ligne <= 1024 octets, fichier <= 64 Mio (vérifié avec 70 Mo).
- [x] Caractères de contrôle rejetés dans les noms ; le contenu brut n'est jamais recopié.
- [x] Commande `import-db` ; code 3 si import partiel.
- [x] 100 000 signatures importées en 1,4 s (vérifié à la main) ; test automatique sur 5 000.
- [x] Tests verts : 142 tests.
- [x] Compilation ARM64 (`cargo check`).

## Dettes connues
- Le compteur « importées » compte les lignes écrites, pas les empreintes distinctes.
- Authenticité de la liste et intégrité de la base non vérifiées.
- Permissions de la base = umask (644 observé).
- Un tube nommé passé comme liste peut bloquer la commande.
- Code ARM64 compilé, jamais exécuté.
