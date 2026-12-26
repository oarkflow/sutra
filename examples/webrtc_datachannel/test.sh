#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/webrtc_datachannel | grep -q "OK webrtc_datachannel"
echo "PASS webrtc_datachannel"
