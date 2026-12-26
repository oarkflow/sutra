#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/s3_objects | grep -q "OK s3_objects"
echo "PASS s3_objects"
