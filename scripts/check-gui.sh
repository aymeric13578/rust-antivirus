#!/usr/bin/env bash
# Vérification de la GUI (projet séparé, voir ADR-034). Usage : scripts/check-gui.sh
set -euo pipefail
cd "$(dirname "$0")/../apps/gui"
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT
cargo test >"$LOG" 2>&1 || { cat "$LOG"; echo "ECHEC : tests de la GUI"; exit 1; }
echo "gui : $(awk '/^test result/ {s+=$4} END {print s+0}' "$LOG") tests"
