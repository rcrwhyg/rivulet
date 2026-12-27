#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUTPUT="${1:-$ROOT/tests/fixtures/interop/ffmpeg_recorded.flv}"

if ! command -v ffmpeg >/dev/null 2>&1; then
  echo "ffmpeg is required. Install it locally, then rerun this script." >&2
  exit 127
fi

mkdir -p "$(dirname "$OUTPUT")"
ffmpeg -hide_banner -loglevel warning \
  -f lavfi -i "testsrc2=size=320x240:rate=30" \
  -f lavfi -i "sine=frequency=1000:sample_rate=48000" \
  -t 2 \
  -c:v libx264 -profile:v baseline -pix_fmt yuv420p \
  -c:a aac -b:a 96k \
  -flags +global_header -f flv \
  -y "$OUTPUT"

echo "recorded $OUTPUT"
