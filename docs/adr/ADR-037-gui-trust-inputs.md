# ADR-037 : Base signée et règles dans l'interface
Statut : accepté

- Champs texte optionnels : base, clé de confiance, règles. Chemins validés (<= 4096 car., sans caractère de contrôle).
- Même chemin que la CLI (build_verifier, open_signature_database, load_signed_rules_with_state).
- Base/règles sans clé => refus ; clé sans base ni règles => refus ; échec de chargement => scan échoué.
- Le contenu de ces fichiers n'est jamais renvoyé à la page.
Limites : chemins libres (comme la CLI, un utilisateur local lit ce qu'il peut déjà lire) ; clé signataire non
affichée ; état anti-rollback des règles dans <règles>.state ; pas de dialogue de sélection de fichier.
