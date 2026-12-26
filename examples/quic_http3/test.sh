#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/quic_http3 | grep -q "OK quic_http3"
echo "PASS quic_http3"
