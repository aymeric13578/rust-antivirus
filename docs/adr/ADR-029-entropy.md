# ADR-029 : Entropie des sections exécutables
Statut : accepté

- `HeuristicRule::evaluate_with_content(info, contenu)` (défaut : `evaluate`) ; la stratégie l'appelle.
- Règle `HighEntropyExecutableSection` : entropie de Shannon >= 7,2 bits/octet sur une section EXÉCUTABLE
  d'au moins 1024 octets => Suspicious, score 30.
- Budget d'analyse de 64 Mio par fichier (sinon des sections qui se chevauchent coûteraient des Go).
- Mach-O universel : les offsets de section sont rendus relatifs au fichier entier (ils l'étaient à la tranche).
Limites : seuil fixe (7,2) ; sections non exécutables ignorées ; une seule détection remontée (la plus haute) ;
faux positifs possibles (code légitimement compressé, chiffré ou protégé) ; sections NOBITS non exclues
explicitement (elles ne sont pas exécutables en pratique).
