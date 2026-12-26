#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/resp_streams | grep -q "OK resp_streams"
echo "PASS resp_streams"
