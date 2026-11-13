# ADR-021 : Registre de parseurs et heuristiques
Statut : accepté

- `ParserRegistry` (detection) : un parseur par `FileType` ; doublon refusé à la construction.
- `ExecutableSection.writable/executable` : permissions normalisées, posées par chaque parseur
  (ELF : seulement si SHF_ALLOC). Les règles ne lisent jamais les drapeaux bruts.
- Trait `HeuristicRule` ; première règle : section écrivable ET exécutable (score 40).
- `ExecutableHeuristicStrategy` : sans contenu, sans parseur ou fichier malformé => non détecté.
  Le score le plus élevé gagne, à égalité la première règle.
- NON branchée dans core tant que « suspect » n'est pas distingué de « menace » (voir jalon 012).
Limites : un fichier malformé n'est pas signalé ; règle unique ; aucune notion de sévérité.
