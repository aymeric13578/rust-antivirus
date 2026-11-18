#!/usr/bin/env bash
# Audit des dépendances (voir ADR-036). Codes : 0 rien trouvé, 1 vulnérabilité, 3 outil absent (SAUTÉ).
set -uo pipefail
cd "$(dirname "$0")/.."
if ! cargo audit --version >/dev/null 2>&1; then
  echo "SAUTÉ : cargo-audit n'est pas installé (cargo install cargo-audit)"
  exit 3
fi
status=0
for lock in Cargo.lock apps/gui/Cargo.lock; do
  echo "== audit de $lock =="
  cargo audit -f "$lock" || status=1
done
[ "$status" = 0 ] && echo "audit : aucune vulnérabilité connue (cela ne garantit pas l'absence de failles)"
exit "$status"
