#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUTPUT="${1:-$ROOT/zig-out/interop/phase4}"
DURATION="${RIVULET_PHASE4_DURATION:-1}"

for tool in ffmpeg ffprobe; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "$tool is required. Install it locally, then rerun this script." >&2
    exit 127
  fi
done

MP4="$OUTPUT/media.mp4"
TS="$OUTPUT/media.ts"
PLAYLIST="$OUTPUT/hls/index.m3u8"
mkdir -p "$OUTPUT/hls"

ffmpeg -hide_banner -loglevel warning \
  -f lavfi -i "testsrc2=size=320x240:rate=30" \
  -f lavfi -i "sine=frequency=1000:sample_rate=48000" \
  -t "$DURATION" \
  -c:v libx264 -profile:v baseline -preset ultrafast -tune zerolatency \
  -pix_fmt yuv420p -g 15 -keyint_min 15 -sc_threshold 0 \
  -c:a aac -b:a 64k -ar 48000 -flags +global_header \
  -movflags +faststart -f mp4 -y "$MP4"

ffmpeg -hide_banner -loglevel warning \
  -f lavfi -i "testsrc2=size=320x240:rate=30" \
  -f lavfi -i "sine=frequency=1000:sample_rate=48000" \
  -t "$DURATION" \
  -c:v libx264 -profile:v baseline -preset ultrafast -tune zerolatency \
  -pix_fmt yuv420p -g 15 -keyint_min 15 -sc_threshold 0 \
  -c:a aac -b:a 64k -ar 48000 -flags +global_header \
  -mpegts_flags +resend_headers -f mpegts -y "$TS"

ffmpeg -hide_banner -loglevel warning \
  -f lavfi -i "testsrc2=size=320x240:rate=30" \
  -f lavfi -i "sine=frequency=1000:sample_rate=48000" \
  -t "$DURATION" \
  -c:v libx264 -profile:v baseline -preset ultrafast -tune zerolatency \
  -pix_fmt yuv420p -g 15 -keyint_min 15 -sc_threshold 0 \
  -c:a aac -b:a 64k -ar 48000 -flags +global_header \
  -hls_time 0.5 -hls_playlist_type vod -hls_segment_type fmp4 \
  -hls_flags independent_segments \
  -hls_segment_filename "$OUTPUT/hls/segment_%03d.m4s" \
  -y "$PLAYLIST"

probe_format() {
  ffprobe -v error -show_entries format=format_name \
    -of default=noprint_wrappers=1:nokey=1 "$1"
}

probe_streams() {
  ffprobe -v error -show_entries stream=index,codec_type,codec_name \
    -of csv=p=0 "$1" | sed '/^$/d' | sort -u
}

probe_duration() {
  ffprobe -v error -show_entries format=duration \
    -of default=noprint_wrappers=1:nokey=1 "$1"
}

for fixture in "$MP4" "$TS" "$PLAYLIST"; do
  duration="$(probe_duration "$fixture")"
  awk -v value="$duration" 'BEGIN { exit !(value > 0) }' || {
    echo "invalid duration for $fixture: $duration" >&2
    exit 1
  }
done

case "$(probe_format "$MP4")" in
  *mp4*) ;;
  *) echo "MP4 format check failed" >&2; exit 1 ;;
esac
case "$(probe_format "$TS")" in
  *mpegts*) ;;
  *) echo "MPEG-TS format check failed" >&2; exit 1 ;;
esac
case "$(probe_format "$PLAYLIST")" in
  *hls*) ;;
  *) echo "HLS format check failed" >&2; exit 1 ;;
esac

EXPECTED_STREAMS=$'0,h264,video\n1,aac,audio'
[[ "$(probe_streams "$MP4")" == "$EXPECTED_STREAMS" ]] || { echo "MP4 stream check failed" >&2; exit 1; }
[[ "$(probe_streams "$TS")" == "$EXPECTED_STREAMS" ]] || { echo "TS stream check failed" >&2; exit 1; }
[[ "$(probe_streams "$PLAYLIST")" == "$EXPECTED_STREAMS" ]] || { echo "HLS stream check failed" >&2; exit 1; }

"$ROOT/zig-out/bin/rivulet-phase4-validate" "$MP4" "$TS" "$PLAYLIST"
echo "phase4 external fixtures ready in $OUTPUT"
