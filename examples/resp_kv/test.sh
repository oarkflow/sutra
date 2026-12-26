#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/resp_kv | grep -q "OK resp_kv"
echo "PASS resp_kv"
