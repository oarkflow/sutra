#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/all_protocols | grep -q "OK all_protocols"
echo "PASS all_protocols"
