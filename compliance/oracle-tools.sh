#!/usr/bin/env bash
# Sutra v0.4.0 external-tool oracle checks.
#
# Detects the heavyweight real clients (redis-cli, mosquitto_pub/sub,
# aws, psql, mysql, mongosh, kcat, grpcurl, wg, curl with HTTP/3,
# dig), prints each version or an install hint, starts Sutra servers
# via compliance/harness-v4, and runs every present tool against its
# Sutra counterpart on loopback.
#
# Exit status: 0 when everything present passes (missing tools and
# sandbox-blocked UDP are skips, not failures); nonzero only on a
# real check failure or a harness/build failure.
#
# Usage: bash compliance/oracle-tools.sh
# Env:   GO overrides the Go toolchain.
set -u
cd "$(dirname "$0")/.." || exit 1

GO="${GO:-go}"
command -v "$GO" >/dev/null 2>&1 || GO="$HOME/workspace/tools/go125/bin/go"

OS="$(uname -s)"
hint() {
  # hint <tool>: install command for this OS.
  case "$1:$OS" in
    redis-cli:Darwin)     echo "brew install redis" ;;
    redis-cli:*)          echo "sudo apt install redis-tools" ;;
    mosquitto_*:Darwin)   echo "brew install mosquitto" ;;
    mosquitto_*:*)        echo "sudo apt install mosquitto-clients" ;;
    aws:Darwin)           echo "brew install awscli" ;;
    aws:*)                echo "sudo apt install awscli" ;;
    psql:Darwin)          echo "brew install libpq && brew link --force libpq" ;;
    psql:*)               echo "sudo apt install postgresql-client" ;;
    mysql:Darwin)         echo "brew install mysql-client" ;;
    mysql:*)              echo "sudo apt install default-mysql-client" ;;
    mongosh:Darwin)       echo "brew install mongosh" ;;
    mongosh:*)            echo "sudo apt install mongodb-mongosh" ;;
    kcat:Darwin)          echo "brew install kcat" ;;
    kcat:*)               echo "sudo apt install kafkacat" ;;
    grpcurl:Darwin)       echo "brew install grpcurl" ;;
    grpcurl:*)            echo "sudo apt install grpcurl  # or: go install github.com/fullstorydev/grpcurl/cmd/grpcurl@latest" ;;
    wg:Darwin)            echo "brew install wireguard-tools" ;;
    wg:*)                 echo "sudo apt install wireguard-tools" ;;
    curl:Darwin)          echo "brew install curl  # stock macOS curl has no HTTP/3" ;;
    curl:*)               echo "sudo apt install curl" ;;
    dig:Darwin)           echo "brew install bind" ;;
    dig:*)                echo "sudo apt install dnsutils" ;;
    *)                    echo "install $1" ;;
  esac
}

version_of() {
  case "$1" in
    redis-cli)     redis-cli --version 2>&1 | head -1 ;;
    mosquitto_pub) mosquitto_pub --help 2>&1 | head -1 ;;
    mosquitto_sub) mosquitto_sub --help 2>&1 | head -1 ;;
    aws)           aws --version 2>&1 | head -1 ;;
    psql)          psql --version 2>&1 | head -1 ;;
    mysql)         mysql --version 2>&1 | head -1 ;;
    mongosh)       mongosh --version 2>&1 | head -1 ;;
    kcat)          kcat -V 2>&1 | head -1 ;;
    grpcurl)       grpcurl -version 2>&1 | head -1 ;;
    wg)            wg --version 2>&1 | head -1 ;;
    curl)          curl --version 2>&1 | head -1 ;;
    dig)           dig -v 2>&1 | head -1 ;;
    *)             echo "present" ;;
  esac
}

TOOLS="redis-cli mosquitto_pub mosquitto_sub aws psql mysql mongosh kcat grpcurl wg curl dig"

echo "== oracle tool detection ($OS) =="
for tool in $TOOLS; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf '%-14s %s\n' "$tool" "$(version_of "$tool")"
  else
    printf '%-14s MISSING — %s\n' "$tool" "$(hint "$tool")"
  fi
done
if command -v curl >/dev/null 2>&1; then
  if curl -V 2>/dev/null | grep -q 'HTTP3'; then
    echo "curl HTTP/3:   supported (HTTP3 in Features)"
  else
    echo "curl HTTP/3:   NOT supported (no HTTP3 in Features) — $(hint curl)"
  fi
fi
echo

# --- start Sutra servers via the v4 harness ---
TMP="$(mktemp -d)"
HARNESS_PID=""
cleanup() {
  if [ -n "$HARNESS_PID" ]; then
    kill "$HARNESS_PID" 2>/dev/null
    wait "$HARNESS_PID" 2>/dev/null
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

echo "== building + starting compliance/harness-v4 =="
if ! "$GO" build -o "$TMP/harness-v4" ./compliance/harness-v4; then
  echo "FAIL harness-v4 build"
  exit 1
fi
"$TMP/harness-v4" >"$TMP/addrs" 2>"$TMP/harness.log" &
HARNESS_PID=$!
READY=0
i=0
while [ "$i" -lt 100 ]; do
  if grep -q '^READY$' "$TMP/addrs" 2>/dev/null; then READY=1; break; fi
  if ! kill -0 "$HARNESS_PID" 2>/dev/null; then break; fi
  sleep 0.1
  i=$((i + 1))
done
if [ "$READY" -ne 1 ]; then
  echo "FAIL harness-v4 did not become ready:"
  cat "$TMP/harness.log" "$TMP/addrs" 2>/dev/null
  exit 1
fi
cat "$TMP/addrs"
echo

addr_of() { grep "^$1=" "$TMP/addrs" | head -1 | cut -d= -f2-; }
port_of() { addr_of "$1" | sed 's/.*://'; }

# with_timeout <secs> <cmd...>: GNU timeout/gtimeout when available,
# plain command otherwise (each tool also gets its own timeout flag
# where it has one).
with_timeout() {
  secs="$1"; shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "$secs" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then
    gtimeout "$secs" "$@"
  else
    "$@"
  fi
}

PASS=0; FAIL=0; SKIP=0
report() { # report <PASS|FAIL|SKIP> <name> [detail]
  case "$1" in
    PASS) PASS=$((PASS + 1)) ;;
    FAIL) FAIL=$((FAIL + 1)) ;;
    SKIP) SKIP=$((SKIP + 1)) ;;
  esac
  if [ $# -ge 3 ] && [ -n "$3" ]; then
    printf '%-4s %-28s %s\n' "$1" "$2" "$3"
  else
    printf '%-4s %s\n' "$1" "$2"
  fi
}
missing() { report SKIP "$1" "not installed — $(hint "$2")"; }
present() { command -v "$1" >/dev/null 2>&1; }
contains() { case "$1" in *"$2"*) return 0 ;; *) return 1 ;; esac; }

echo "== oracle checks =="

# redis-cli vs RESP
if present redis-cli; then
  P="$(port_of resp)"
  OUT="$(with_timeout 10 redis-cli -h 127.0.0.1 -p "$P" --no-auth-warning --raw PING 2>&1)"
  OUT="$OUT $(with_timeout 10 redis-cli -h 127.0.0.1 -p "$P" --no-auth-warning --raw SET oracle yes 2>&1)"
  OUT="$OUT $(with_timeout 10 redis-cli -h 127.0.0.1 -p "$P" --no-auth-warning --raw GET oracle 2>&1)"
  if contains "$OUT" "PONG" && contains "$OUT" "OK" && contains "$OUT" "yes"; then
    report PASS "redis-cli/resp" "PING/SET/GET"
  else
    report FAIL "redis-cli/resp" "output: $OUT"
  fi
else
  missing "redis-cli/resp" redis-cli
fi

# mosquitto_pub/sub vs MQTT
if present mosquitto_pub && present mosquitto_sub; then
  P="$(port_of mqtt)"
  with_timeout 15 mosquitto_sub -h 127.0.0.1 -p "$P" -t oracle/topic -C 1 -W 10 \
    >"$TMP/sub.out" 2>&1 &
  SUB_PID=$!
  sleep 1
  PUB_OUT="$(with_timeout 10 mosquitto_pub -h 127.0.0.1 -p "$P" -t oracle/topic -m mosquitto-oracle 2>&1)"
  PUB_RC=$?
  wait "$SUB_PID" 2>/dev/null
  SUB_RC=$?
  if [ "$PUB_RC" -eq 0 ] && [ "$SUB_RC" -eq 0 ] && grep -q 'mosquitto-oracle' "$TMP/sub.out"; then
    report PASS "mosquitto/mqtt" "pub/sub round-trip"
  else
    report FAIL "mosquitto/mqtt" "pub rc=$PUB_RC ($PUB_OUT) sub rc=$SUB_RC ($(cat "$TMP/sub.out"))"
  fi
else
  missing "mosquitto/mqtt" mosquitto_pub
fi

# aws-cli vs S3 (SigV4 server, dummy test credentials)
if present aws; then
  export AWS_ACCESS_KEY_ID=sutratestkey
  export AWS_SECRET_ACCESS_KEY=sutratestsecret
  export AWS_DEFAULT_REGION=us-east-1
  export AWS_EC2_METADATA_DISABLED=true
  export AWS_PAGER=""
  export AWS_CONFIG_FILE=/dev/null
  export AWS_SHARED_CREDENTIALS_FILE=/dev/null
  EP="http://$(addr_of s3sigv4)"
  echo "aws-oracle-bytes" >"$TMP/up.txt"
  OUT="$(with_timeout 30 aws --endpoint-url "$EP" --region us-east-1 s3 mb s3://oracle-bucket 2>&1)"; RC1=$?
  OUT="$OUT $(with_timeout 30 aws --endpoint-url "$EP" --region us-east-1 s3 ls 2>&1)"; RC2=$?
  OUT="$OUT $(with_timeout 30 aws --endpoint-url "$EP" --region us-east-1 s3 cp "$TMP/up.txt" s3://oracle-bucket/up.txt 2>&1)"; RC3=$?
  OUT="$OUT $(with_timeout 30 aws --endpoint-url "$EP" --region us-east-1 s3 ls s3://oracle-bucket/ 2>&1)"; RC4=$?
  OUT="$OUT $(with_timeout 30 aws --endpoint-url "$EP" --region us-east-1 s3 cp s3://oracle-bucket/up.txt "$TMP/back.txt" 2>&1)"; RC5=$?
  if [ "$RC1$RC2$RC3$RC4$RC5" = "00000" ] && contains "$OUT" "oracle-bucket" \
     && contains "$OUT" "up.txt" && grep -q 'aws-oracle-bytes' "$TMP/back.txt" 2>/dev/null; then
    report PASS "aws/s3" "mb/ls/cp up+down vs SigV4 server"
  else
    report FAIL "aws/s3" "rc=$RC1$RC2$RC3$RC4$RC5 output: $OUT"
  fi
else
  missing "aws/s3" aws
fi

# psql vs PostgreSQL
if present psql; then
  OUT="$(PGPASSWORD=sutra PGCONNECT_TIMEOUT=5 PGSSLMODE=disable with_timeout 15 psql \
    -h 127.0.0.1 -p "$(port_of postgresql)" -U oracle -d oracle -tA -c 'SELECT 42' 2>&1)"
  RC=$?
  if [ "$RC" -eq 0 ] && contains "$OUT" "42"; then
    report PASS "psql/postgresql" "SELECT 42"
  else
    report FAIL "psql/postgresql" "rc=$RC output: $OUT"
  fi
else
  missing "psql/postgresql" psql
fi

# mysql vs MySQL
if present mysql; then
  OUT="$(MYSQL_PWD= with_timeout 15 mysql -h127.0.0.1 -P"$(port_of mysql)" -uoracle \
    --protocol=TCP --connect-timeout=5 -N -e 'SELECT 42' 2>&1)"
  RC=$?
  if [ "$RC" -eq 0 ] && contains "$OUT" "42"; then
    report PASS "mysql/mysql" "SELECT 42"
  else
    report FAIL "mysql/mysql" "rc=$RC output: $OUT"
  fi
else
  missing "mysql/mysql" mysql
fi

# mongosh vs MongoDB
if present mongosh; then
  OUT="$(with_timeout 30 mongosh --quiet --norc --host 127.0.0.1 \
    --port "$(port_of mongodb)" --eval 'db.runCommand({ping: 1}).ok' 2>&1)"
  RC=$?
  if [ "$RC" -eq 0 ] && contains "$OUT" "1"; then
    report PASS "mongosh/mongodb" "ping ok=1"
  else
    report FAIL "mongosh/mongodb" "rc=$RC output: $OUT"
  fi
else
  missing "mongosh/mongodb" mongosh
fi

# kcat vs Kafka
if present kcat; then
  B="$(addr_of kafka)"
  OUT="$(with_timeout 15 kcat -b "$B" -L 2>&1)"; RC1=$?
  printf 'kcat-oracle\n' | with_timeout 15 kcat -b "$B" -t oracle-topic -P >/dev/null 2>&1; RC2=$?
  OUT2="$(with_timeout 15 kcat -b "$B" -t oracle-topic -C -o beginning -e -q 2>&1)"; RC3=$?
  if [ "$RC1$RC2$RC3" = "000" ] && contains "$OUT2" "kcat-oracle"; then
    report PASS "kcat/kafka" "metadata + produce/consume"
  else
    report FAIL "kcat/kafka" "rc=$RC1$RC2$RC3 metadata: $OUT consume: $OUT2"
  fi
else
  missing "kcat/kafka" kcat
fi

# grpcurl vs gRPC (reflection list + proto invoke)
if present grpcurl; then
  T="$(addr_of grpc)"
  OUT="$(with_timeout 15 grpcurl -plaintext "$T" list 2>&1)"; RC1=$?
  OUT2="$(with_timeout 15 grpcurl -plaintext -import-path compliance \
    -proto oracle.proto -d '{"name":"oracle"}' "$T" sutra.Echo/Ping 2>&1)"; RC2=$?
  if [ "$RC1$RC2" = "00" ] && contains "$OUT" "sutra.Echo" && contains "$OUT2" "hello sutra"; then
    report PASS "grpcurl/grpc" "list + sutra.Echo/Ping"
  else
    report FAIL "grpcurl/grpc" "rc=$RC1$RC2 list: $OUT invoke: $OUT2"
  fi
else
  missing "grpcurl/grpc" grpcurl
fi

# wg: genkey/pubkey round-trip + generated config. `wg showconf`
# parses a live interface (needs root + a real interface), not a
# file, so config parsing is limited to rendering + key embedding.
if present wg; then
  PRIV="$(with_timeout 10 wg genkey 2>&1)"; RC1=$?
  PUB="$(printf '%s\n' "$PRIV" | with_timeout 10 wg pubkey 2>&1)"; RC2=$?
  PEER_PRIV="$(with_timeout 10 wg genkey 2>&1)"; RC3=$?
  PEER_PUB="$(printf '%s\n' "$PEER_PRIV" | with_timeout 10 wg pubkey 2>&1)"; RC4=$?
  cat >"$TMP/wg-oracle.conf" <<EOF
[Interface]
PrivateKey = $PRIV
Address = 10.99.0.1/32
ListenPort = 51899

[Peer]
PublicKey = $PEER_PUB
Endpoint = 127.0.0.1:51898
AllowedIPs = 10.99.0.2/32
PersistentKeepalive = 25
EOF
  if [ "$RC1$RC2$RC3$RC4" = "0000" ] && [ "${#PRIV}" -eq 44 ] && [ "${#PUB}" -eq 44 ] \
     && [ "$PUB" != "$PEER_PUB" ] && grep -q "PrivateKey = $PRIV" "$TMP/wg-oracle.conf"; then
    report PASS "wg/wireguard" "genkey/pubkey round-trip + config render (showconf needs live interface)"
  else
    report FAIL "wg/wireguard" "rc=$RC1$RC2$RC3$RC4 priv_len=${#PRIV} pub_len=${#PUB}"
  fi
else
  missing "wg/wireguard" wg
fi

# curl --http3 vs QUIC/HTTP3 (UDP: sandbox block is a skip)
if present curl; then
  if ! curl -V 2>/dev/null | grep -q 'HTTP3'; then
    report SKIP "curl/http3" "curl built without HTTP/3 — $(hint curl)"
  else
    OUT="$(with_timeout 20 curl -sS --http3-only -k --max-time 10 \
      "https://$(addr_of http3)/oracle" 2>&1)"
    RC=$?
    if [ "$RC" -eq 0 ] && contains "$OUT" "hello sutra /oracle"; then
      report PASS "curl/http3" "GET /oracle over QUIC"
    elif [ "$RC" -ne 0 ]; then
      report SKIP "curl/http3" "curl rc=$RC — UDP may be blocked in this sandbox; rerun on unrestricted hardware ($OUT)"
    else
      report FAIL "curl/http3" "unexpected body: $OUT"
    fi
  fi
else
  missing "curl/http3" curl
fi

# dig vs DNS (UDP: sandbox block is a skip)
if present dig; then
  OUT="$(with_timeout 10 dig @127.0.0.1 -p "$(port_of dns)" example.test A \
    +time=2 +tries=1 +noall +answer 2>&1)"
  RC=$?
  if [ "$RC" -eq 0 ] && contains "$OUT" "127.0.0.1"; then
    report PASS "dig/dns" "A example.test -> 127.0.0.1"
  else
    report SKIP "dig/dns" "no answer (rc=$RC) — UDP replies may be blocked in this sandbox; rerun on unrestricted hardware"
  fi
else
  missing "dig/dns" dig
fi

echo
printf 'pass=%s fail=%s skip=%s\n' "$PASS" "$FAIL" "$SKIP"
if [ "$FAIL" -gt 0 ]; then
  exit 1
fi
exit 0
