# MILESTONE-008 : Stratégies de détection
Statut : terminé

- [x] Port DetectionStrategy ; SignatureStrategy ; DetectionEngine (Composite) (ADR-018).
- [x] Toutes les stratégies consultées ; score le plus élevé gagne ; échec d'une stratégie => analyse en échec.
- [x] Moteur sans stratégie refusé ; moteurs imbriquables (testé).
- [x] Comportement utilisateur inchangé (vérifié à la main, base invalide => code 2).
- [x] Tests verts avec --no-fail-fast : 213 tests.
- [x] Compilation ARM64.

## Dettes
- Les stratégies ne voient pas le contenu du fichier (jalon 009).
- Moteur séquentiel, sans arrêt anticipé.
- Un échec de stratégie masque la détection d'une autre (choix strict).
- Avertissement de droits : libellé « base » aussi pour le fichier de confiance.
