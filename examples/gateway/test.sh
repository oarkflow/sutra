#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/gateway | grep -q "OK gateway"
echo "PASS gateway"
