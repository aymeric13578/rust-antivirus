# MILESTONE-023 à 025 : interface Tauri
Statut : terminé, vérification visuelle partielle

- [x] GPUI abandonné, Tauri retenu (ADR-034) ; scan en direct (ADR-035) ; pastille et audit (ADR-036).
- [x] Base signée, clé et règles dans l'interface, même chemin que la CLI (ADR-037).
- [x] Tests automatiques : moteur 423, GUI 11.
- [x] Vérifié à l'écran : état initial, scan d'un dossier propre, menace EICAR (pastille rouge à confirmer).
- [x] Audit : aucune vulnérabilité connue ; 3 avertissements hérités de Tauri (glib unsound, proc-macro-error, chrono hors plateforme).

## Non vérifié visuellement (à tester à la main)
- /etc/ssl (non analysés, pastille grise), /inexistant (échec), champ vide (erreur).
- Les 5 cas de l'ADR-037 : base sans clé, base + clé, mauvais fichier, clé seule.

## Dettes
- glib unsound : bloqué en amont par Tauri ; relancer scripts/audit.sh à chaque mise à jour.
- Logique JavaScript sans test automatique ; clé signataire non affichée ; pas de dialogue de fichier.
- Pas d'annulation de scan ; GUI absente de check.sh et de l'ARM64.
