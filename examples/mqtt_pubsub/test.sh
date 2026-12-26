#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/mqtt_pubsub | grep -q "OK mqtt_pubsub"
echo "PASS mqtt_pubsub"
