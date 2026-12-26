#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/modbus_device | grep -q "OK modbus_device"
echo "PASS modbus_device"
