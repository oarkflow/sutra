#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/http_ws | grep -q "OK http_ws"
echo "PASS http_ws"
