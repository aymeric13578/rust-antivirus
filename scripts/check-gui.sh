#!/usr/bin/env bash
# Vérification de la GUI (projet séparé, voir ADR-034). Usage : scripts/check-gui.sh
set -euo pipefail
cd "$(dirname "$0")/../apps/gui"
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test 2>&1 | tee /tmp/gui-test.log | grep -E "FAILED|panicked|^error" && exit 1
echo "gui : $(awk '/^test result/ {s+=$4} END {print s+0}' /tmp/gui-test.log) tests"
