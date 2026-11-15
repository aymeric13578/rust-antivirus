# ADR-032 : Séparation de domaine et anti-rollback
Statut : accepté (amende ADR-015 et ADR-016)

- `SignatureDomain` (application) ; message signé = "antivirus-signed-v2\0" + libellé du domaine + "\0"
  + version (u64 big endian) + contenu. Une signature d'un domaine ne vaut pas pour l'autre.
- Fichier .sig v2 : `antivirus-sig-v2 <algo> <id-clé> <version> <signature hexa>` ; v1 refusé.
- Base SQLite schéma 3 (colonne version) ; import refusé si version < version installée (égale acceptée) ;
  ouverture : colonne version == version signée, sinon Untrusted. Schémas 1 et 2 refusés.
- Règles : `<règles>.state` (antivirus-state-v1 <version>), 0600, écriture atomique, lien symbolique refusé,
  écrit après vérification ; version < dernière vue => refus.
Limites : un processus du même compte peut réécrire le fichier d'état (ADR-014), ou le mettre à u64::MAX
(déni de service) ; deux listes différentes signées avec la même version restent rejouables entre elles
(erreur du signataire) ; pas de fsync ; l'anti-rollback des règles ne protège pas un premier chargement
(aucun état antérieur) ; la clé de confiance reste la racine.
