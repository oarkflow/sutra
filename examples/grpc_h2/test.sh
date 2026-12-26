#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/grpc_h2 | grep -q "OK grpc_h2"
echo "PASS grpc_h2"
