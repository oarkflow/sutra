#!/usr/bin/env bash
# Run the Sutra oracle-interop suite and print a pass/fail/skip matrix.
# Usage: bash compliance/run.sh [--json <file>] [--md <file>]
# Env: GO overrides toolchain; MATRIX_JSON / MATRIX_MD set output files.
set -uo pipefail
cd "$(dirname "$0")/.."
GO="${GO:-go}"
command -v "$GO" >/dev/null 2>&1 || GO="$HOME/workspace/tools/go125/bin/go"
JSON_OUT="${MATRIX_JSON:-compliance/matrix.json}"
MD_OUT="${MATRIX_MD:-compliance/matrix.md}"
while [ $# -gt 0 ]; do
  case "$1" in
    --json) JSON_OUT="$2"; shift 2 ;;
    --md) MD_OUT="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

echo "== oracle tools =="
for tool in curl python3 dig openssl ssh sftp redis-cli mosquitto_pub aws psql mysql mongosh kcat grpcurl wg; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf '%-8s %s\n' "$tool" "$("$tool" --version 2>&1 | head -1)"
  else
    printf '%-8s MISSING (its subtests will skip)\n' "$tool"
  fi
done
echo
echo "== oracle suite =="
LOG="$(mktemp)"
"$GO" test -count=1 -v ./compliance/ 2>&1 | tee "$LOG"
STATUS=${PIPESTATUS[0]}
echo
echo "== matrix =="
MATRIX="$(grep -E '^\s*--- (PASS|FAIL|SKIP): Test(Oracle|OracleExtended|OracleTools|UDPLoopback)/' "$LOG" \
  | sed -E 's/^\s*--- (PASS|FAIL|SKIP): (Test(Oracle|OracleExtended|OracleTools|UDPLoopback)\/[^ ]+).*/\1  \2/' \
  | sort -k2)"
echo "$MATRIX"
PASS=$(grep -cE '^\s*--- PASS: Test(Oracle|OracleExtended|OracleTools|UDPLoopback)/' "$LOG" || true)
FAIL=$(grep -cE '^\s*--- FAIL: Test(Oracle|OracleExtended|OracleTools|UDPLoopback)/' "$LOG" || true)
SKIP=$(grep -cE '^\s*--- SKIP: Test(Oracle|OracleExtended|OracleTools|UDPLoopback)/' "$LOG" || true)
echo
printf 'pass=%s fail=%s skip=%s\n' "$PASS" "$FAIL" "$SKIP"

# Machine-readable matrix (JSON) + human table (markdown).
if [ -n "$JSON_OUT" ]; then
  {
    printf '{\n  "pass": %s, "fail": %s, "skip": %s,\n  "results": [\n' "$PASS" "$FAIL" "$SKIP"
    echo "$MATRIX" | awk 'NF{printf "%s    {\"status\": \"%s\", \"test\": \"%s\"}", (NR>1?",\n":""), $1, $2} END{print ""}'
    printf '  ]\n}\n'
  } > "$JSON_OUT"
  echo "wrote $JSON_OUT"
fi
if [ -n "$MD_OUT" ]; then
  {
    echo "# Sutra compliance matrix"
    echo
    echo "pass=$PASS fail=$FAIL skip=$SKIP"
    echo
    echo "| Status | Oracle test |"
    echo "|---|---|"
    echo "$MATRIX" | awk 'NF{printf "| %s | %s |\n", $1, $2}'
  } > "$MD_OUT"
  echo "wrote $MD_OUT"
fi
rm -f "$LOG"
exit "$STATUS"
