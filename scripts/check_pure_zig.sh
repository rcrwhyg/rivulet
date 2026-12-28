#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo 'check_pure_zig.sh is a legacy entry point; running the' >&2
echo 'license, dependency and native-source deny audit.' >&2
exec zig run scripts/check_repository.zig -- deny
