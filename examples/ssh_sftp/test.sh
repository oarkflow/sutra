#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
go run ./examples/ssh_sftp | grep -q "OK ssh_sftp"
echo "PASS ssh_sftp"
