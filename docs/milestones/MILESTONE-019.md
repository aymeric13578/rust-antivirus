# MILESTONE-019 : Mach-O (018) et entropie (019)
Statut : terminé

- [x] Parseur Mach-O fin et universel, détecteur CAFEBABE distinguant les classes Java (ADR-028). Tests : ….
- [x] Règle d'entropie des sections exécutables, score 30, budget de 64 Mio (ADR-029).
- [x] Offsets Mach-O universels relatifs au fichier entier.
- [x] Vérifié à la main : ELF packé => suspect (code 4), /bin/ls et /bin/bash => aucune détection.
- [x] scripts/check.sh vert. Tests : ….

## Dettes
- Seuil 7,2 non calibré sur un corpus réel ; seule la détection la plus haute est remontée.
- Fat Mach-O : architecture et point d'entrée de la première tranche.
- Aucun vrai binaire macOS ou Windows testé.
