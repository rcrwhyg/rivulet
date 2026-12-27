#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
INPUT="${1:-$ROOT/tests/fixtures/interop/http_flv_smoke.flv}"

if ! command -v vlc >/dev/null 2>&1; then
  echo "vlc is required. Install it locally, then rerun this script." >&2
  exit 127
fi

if [[ ! -f "$INPUT" ]]; then
  echo "fixture not found: $INPUT" >&2
  exit 1
fi

vlc --play-and-exit --intf dummy "$INPUT"
