#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/custom_protocol | grep -q "OK custom_protocol"
echo "PASS custom_protocol"
