# ADR-015 : Signature des listes de signatures
Statut : accepté

- Une liste non signée, ou mal signée, est REFUSÉE (décision n°1 du jalon 006).
- Port `ContentVerifier` (application) ; implémentation Ed25519 dans antivirus-security
  (crate `ed25519-dalek`, `verify_strict`).
- Fichier `.sig` : une ligne `antivirus-sig-v1 <algorithme> <id-de-clé> <signature hexa>`.
  L'algorithme et l'id de clé sont dans le fichier : rotation et nouveaux algorithmes
  sans casser les anciens fichiers.
- Message signé : `"antivirus-signature-list-v1\0" || contenu` (séparation de domaine).
- Clés de confiance injectées par la composition root (core) ; jamais de clé privée
  ni de clé de développement dans un binaire livré. Les tests génèrent leurs clés.
- Un id de clé duplicate dans le TrustStore est refusé.
Limites : le contenu est copié en mémoire pour le message (<= 64 Mio) ; Ed25519 n'est
pas en flux ; la signature ne protège pas contre le remplacement du binaire lui-même
(qui contient la clé publique) ; `Ed25519Signer` vit dans la même crate que le vérifieur
(à séparer dans un outil dédié si la clé de production doit rester hors du produit).
