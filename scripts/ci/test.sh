#!/usr/bin/env bash
# Runs the whole workspace test suite and fails if anything failed or was ignored.
set -euo pipefail

log=$(mktemp)
cargo test --workspace --locked --all-features --no-fail-fast 2>&1 | tee "$log"

totals=$(awk '/^test result:/ { for (i = 1; i <= NF; i++) { if ($(i+1) ~ /^passed/) p += $i; if ($(i+1) ~ /^failed/) f += $i; if ($(i+1) ~ /^ignored/) g += $i } } END { printf "%d %d %d", p, f, g }' "$log")
read -r passed failed ignored <<< "$totals"
summary="tests: $passed passed, $failed failed, $ignored ignored"
echo "$summary"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  echo "$(uname -s): $summary" >> "$GITHUB_STEP_SUMMARY"
fi
[ "$passed" -gt 0 ] && [ "$failed" -eq 0 ] && [ "$ignored" -eq 0 ]
