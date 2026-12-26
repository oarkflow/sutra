#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/kafka_groups | grep -q "OK kafka_groups"
echo "PASS kafka_groups"
