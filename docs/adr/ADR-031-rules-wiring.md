# ADR-031 : Branchement des règles
Statut : accepté

- `RuleStrategy` (detection) ; détection nommée `Rule.<nom>` ; sévérité dérivée du score (ADR-022).
- `RuleSet::scan_partial` garde la meilleure correspondance même si le budget s'épuise ; `scan` reste strict.
- Budget épuisé => note `RulesIncomplete` => `ContentAnalysis::RulesIncomplete` (avertissement, pas de verdict ni
  d'échec). Précédence : SkippedTooLarge > Unparseable > RulesIncomplete.
- Règles chargées uniquement signées (`load_signed_rules`, vérification AVANT analyse) ; `--rules` + `<fichier>.sig`
  + clé via `--trust`. Sans clé de confiance : erreur.
Limites : le vérifieur partage le préfixe de séparation de domaine des listes de signatures (une liste signée ne
peut pas être un fichier de règles valide en pratique, mais ce n'est pas garanti par construction) ; pas de numéro
de version signé (rollback) ; règles non liées à une base ; un fichier peut cumuler plusieurs problèmes, un seul est
signalé ; recherche naïve O(n*m).
