#!/usr/bin/env bash
# Vérification complète du projet (voir ADR-027). Usage : scripts/check.sh
# FUZZ_SECONDS=0 saute le fuzzing ; FUZZ_SECONDS=N règle la durée par cible (défaut 20).
set -euo pipefail
cd "$(dirname "$0")/.."

FUZZ_SECONDS="${FUZZ_SECONDS:-20}"
SKIPPED=()

step() { printf '\n== %s ==\n' "$1"; }

step "format"
cargo fmt --all -- --check

step "clippy (avertissements = erreurs)"
cargo clippy --workspace --all-targets -- -D warnings

step "tests (--no-fail-fast)"
LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT
if ! cargo test --workspace --no-fail-fast 2>&1 | tee "$LOG" | grep -E "FAILED|panicked|^error"; then
  :
fi
if grep -qE "FAILED|panicked|^error" "$LOG"; then
  echo "ECHEC : des tests ont échoué"
  exit 1
fi
TOTAL="$(awk '/^test result/ {s+=$4} END {print s+0}' "$LOG")"
echo "total tests : $TOTAL"

step "compilation ARM64"
cargo check --workspace --target aarch64-unknown-linux-gnu

step "fuzzing (${FUZZ_SECONDS}s par cible)"
if [ "$FUZZ_SECONDS" = "0" ]; then
  SKIPPED+=("fuzzing (FUZZ_SECONDS=0)")
elif ! cargo fuzz --help >/dev/null 2>&1 || ! rustup toolchain list | grep -q nightly; then
  SKIPPED+=("fuzzing (cargo-fuzz ou nightly absents)")
else
  (
    cd fuzz
    for t in elf_parser pe_parser mach_o_parser heuristics rule_parser; do
      mkdir -p "corpus/$t"
      cargo +nightly fuzz run "$t" "corpus/$t" "seeds/$t" -- \
        -max_total_time="$FUZZ_SECONDS" -max_len=65536 >/dev/null 2>&1 || {
        echo "ECHEC : le fuzzer a échoué sur $t"; exit 1; }
    done
    if [ -n "$(find artifacts -type f 2>/dev/null)" ]; then
      echo "ECHEC : plantage trouvé dans fuzz/artifacts"; exit 1
    fi
  )
  echo "fuzzing : aucun plantage"
fi

printf '\n== RÉSUMÉ ==\n'
echo "tout est vert : $TOTAL tests"
for s in "${SKIPPED[@]:-}"; do
  [ -n "$s" ] && echo "SAUTÉ : $s"
done
exit 0
