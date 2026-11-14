# ADR-028 : Parseur Mach-O
Statut : accepté

- `MachOParser` (detection) : Mach-O fin 32/64 bits, little/big endian, et binaires universels (fat 32/64).
- Architectures : x86, x86_64, ARM, ARM64 ; sinon `Unknown` (cputype hors u16 => u16::MAX).
- Permissions normalisées depuis `initprot` du segment (W=2, X=4) : la règle W+X vaut pour ELF, PE et Mach-O.
- Nom de section « segment,section » assaini ; `entry_point` = LC_MAIN.entryoff (offset fichier), 0 sinon.
- Binaire universel : sections de TOUTES les tranches fusionnées ; architecture et point d'entrée de la
  première tranche. Fat imbriqué refusé.
- `MagicBytesDetector` : CAFEBABE/CAFEBABF = Mach-O universel seulement si le nombre d'architectures est
  1..=30 (un .class Java a une version >= 45 à cet emplacement).
- Bornes : 1024 commandes, 4096 sections au total (budget partagé), 30 tranches, tout dans le fichier.
Limites : architecture de la première tranche seulement ; LC_UNIXTHREAD, signature de code, dyld info non
lus ; cohérence cputype/magic non vérifiée ; aucun vrai binaire macOS testé.
