# ADR-025 : Parseur PE
Statut : accepté

- `PeParser` (detection) : DOS (MZ, e_lfanew), signature PE, COFF, en-tête optionnel PE32/PE32+, sections.
- Architectures : x86, x86_64, ARM (Thumb-2), ARM64 ; sinon `Unknown(machine)`.
- Permissions normalisées depuis IMAGE_SCN_MEM_WRITE / IMAGE_SCN_MEM_EXECUTE : la règle W+X vaut pour ELF et PE.
- `entry_point` est le champ brut du format : RVA pour PE, adresse virtuelle pour ELF (pas de normalisation
  tant qu'aucune règle n'en dépend).
- Bornes : <= 96 sections, en-tête optionnel et table de sections entièrement dans le fichier, noms assainis.
- Un fichier MZ sans structure PE (DOS, fichier quelconque) => ParseError => « exécutable illisible » (ADR-023).
Limites : répertoires de données (imports, ressources, certificats) non analysés ; cohérence machine/magic non
vérifiée ; `kind` vaut 0 pour PE ; VirtualSize ignorée ; en-têtes PE chevauchant l'en-tête DOS non traités
spécialement.
