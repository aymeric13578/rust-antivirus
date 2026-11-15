# ADR-030 : Sous-ensemble de règles de type YARA en Rust pur
Statut : accepté

- Option B retenue : pas de libyara (pas d'unsafe, surface d'attaque C évitée) ; libyara resterait possible
  plus tard comme SECONDE DetectionStrategy dans une crate à part.
- Langage : rule / meta (score) / strings (littéraux, hexadécimal avec ??) / condition (and, or, not, parenthèses,
  any of them, all of them, filesize <op> N). Le reste est refusé explicitement.
- Bornes : 1 Mio, 1000 règles, 64 chaînes, motifs 1..=256 octets, profondeur 16, 256 nœuds ; motif tout en jokers refusé.
- Recherche naïve avec budget d'opérations (512 M par analyse) ; dépassement = erreur, jamais « non détecté ».
- Les chaînes doivent être déclarées AVANT la condition. Erreurs statiques avec numéro de ligne.
Limites : recherche O(n*m) (grosses règles sur gros fichiers => budget dépassé) ; pas de modificateurs, regex,
modules ; non branché dans core (maillon B) ; analyseur non fuzzé (maillon B).
