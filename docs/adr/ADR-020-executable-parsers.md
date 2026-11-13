# ADR-020 : Parseurs de formats exécutables
Statut : accepté

- Domaine : `ExecutableInfo` (format, architecture, endianness, bits, point d'entrée, sections).
- Port `ExecutableFormatParser` (application) ; implémentations dans antivirus-detection
  (un format n'est pas lié à l'OS courant : on analyse du PE sous Linux).
- Le parseur DÉCRIT, il ne produit aucun verdict (rôle des heuristiques, indépendantes du format).
- Tout accès aux octets passe par `ByteReader` : jamais d'indexation directe, additions vérifiées,
  erreur au lieu de panique. Plafonds : 4096 sections, noms de 64 caractères.
- Les noms de sections sont assainis (caractères de contrôle remplacés).
- Les offsets/tailles de sections sont décrits tels que le fichier les annonce (non validés
  contre la taille du fichier : les sections NOBITS n'ont pas de données).
Limites : tableau de sections étendu (e_shnum = 0 avec e_shoff != 0) non géré ; segments
(program headers) non analysés ; un nom invalide devient une chaîne vide, sans erreur ;
pas encore de registre de parseurs ni de branchement dans le moteur.
