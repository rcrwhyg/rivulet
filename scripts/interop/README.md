# Rivulet interoperability harnesses

These scripts require external desktop/media tools and are not part of CI.

- `ffmpeg_record_fixture.sh` records a small H.264/AAC FLV fixture with ffmpeg.
- `ffmpeg_phase4_fixture.sh` generates MP4, MPEG-TS and fMP4 HLS fixtures with
  ffmpeg, validates them with ffprobe, and then validates their structure with
  the pure-Zig `rivulet-phase4-validate` tool.
- `vlc_play_fixture.sh` validates a committed or locally recorded FLV fixture.
- `obs_http_flv_checklist.md` is the manual OBS checklist for a future runner
  media listener.
- `phase5_local_interop.py` independently exercises the local TURN-over-TCP and
  SRT (none/AES-128/AES-256) runtime paths, official `srt-live-transmit`, and
  libsrt-enabled `ffmpeg` push/play without launching a browser or contacting
  a remote host.
- `phase5_webrtc_browser.py` runs one controlled isolated headless Chrome
  loopback WHIP/WHEP check, writes a user-space UDP proxy pcap, and validates
  CORS, partial m-line rejection, trickle PATCH, DTLS-SRTP media and DELETE.
- `phase6_sip_interop.py` runs an independent Python standard-library SIP/2.0
  UAC against the native Rivulet CLI over loopback UDP and TCP, covering
  RFC 7616 Digest 401/retry, REGISTER bindings, MESSAGE, OPTIONS,
  INVITE/401-ACK/100/200/ACK/BYE, TCP fragmentation and pipelining.
- `phase6_sipp_interop.py` runs third-party SIPp 3.8.1 scenarios over loopback
  UDP and TCP with SHA-256 Digest, covering REGISTER, MESSAGE and
  INVITE/ACK/BYE.
- `phase6_gb28181_interop.py` runs an independent Python GB28181 device
  simulator and, when SIPp is available, the
  `sipp/gb28181_register_keepalive.xml` scenario against the native CLI over
  loopback, validating numeric-domain registration, same-source Keepalive,
  platform-initiated Catalog/DeviceInfo queries, device query responses,
  error responses and published metrics.
- `phase6_gb28181_media_interop.py` uses a local FFmpeg binary to generate
  H.264 MPEG-1 and MPEG-2 Program Stream fixtures and runs the native
  `rivulet-phase6-gb28181-validate` tool, which wraps the bytes in RTP and
  confirms PS demux, H.264 access-unit assembly and media consumer delivery.

## Committed fixture

`tests/fixtures/interop/http_flv_smoke.flv` is a deterministic Rivulet-generated
FLV fixture with one AVC sequence tag. `tests/golden/phase3` embeds the same
bytes in CI. It exercises the parser and delivery envelope; it is not an
externally recorded media stream.

## Phase 4 external fixtures

Run `zig build` first, then:

```bash
./scripts/interop/ffmpeg_phase4_fixture.sh
```

The default output is `zig-out/interop/phase4`, which is ignored by Git. The
script requires local `ffmpeg` and `ffprobe`, is not part of CI, and does not
make either tool a Rivulet runtime dependency. Override the output directory by
passing a path; override duration with `RIVULET_PHASE4_DURATION`.

## Phase 5 local interoperability

Build the native CLI first, then run:

```bash
zig build
python3 scripts/interop/phase5_local_interop.py
```

Use `--turn-only` or `--srt-only` for a focused run. The script starts the local
`rivulet --serve` binary with temporary loopback configuration and authenticates
to `/v0/metrics` to confirm readiness and counters.

- The TURN oracle uses Python stdlib to implement STUN framing, long-term
  credential HMAC-SHA1 MESSAGE-INTEGRITY and FINGERPRINT, 401 challenge,
  Allocate, CreatePermission, Send/Data indication, ChannelBind and ChannelData
  over TCP with 4-byte padding.
- The SRT oracle uses Python stdlib plus a local cryptographic command-line
  tool for RFC 3394 key wrap/unwrap and AES-CTR. It performs induction/conclusion handshakes,
  HSREQ/HSRSP capability checks, stream-id and KMREQ/KMRSP with SECDIST,
  publisher/subscriber loopback media exchange and separate AES-128/AES-256
  direction keys.
- `--libsrt-only` exercises official Homebrew `srt-live-transmit` 1.5.7 for
  `none`, `aes_128` and `aes_256`; `--ffmpeg <path>` selects a libsrt-enabled
  ffmpeg for encrypted push/play (`--ffmpeg-only` runs only that check).

### Minimal dev-only ffmpeg with libsrt

The Homebrew `ffmpeg` formula on the current host does not include SRT. For
local verification, build a minimal development-only binary from the official
FFmpeg 9.1 release archive (SHA-256
`1a4d394ae63d190a526cd052eb4415c156b5c5e2df37efab41a7de0b8fde2433`) while
linking the existing Homebrew `srt` 1.5.7 and `x264`:

```bash
cd $TMPDIR
curl -4 -fL -o rivulet-ffmpeg-9.1.tar.xz \
  https://ffmpeg.org/releases/ffmpeg-9.1.tar.xz
shasum -a 256 rivulet-ffmpeg-9.1.tar.xz
tar -xf rivulet-ffmpeg-9.1.tar.xz
mv ffmpeg-9.1 rivulet-ffmpeg-9.1
cd rivulet-ffmpeg-9.1
./configure --prefix=$TMPDIR/rivulet-ffmpeg-srt \
  --disable-everything --disable-autodetect --disable-doc --disable-debug \
  --disable-asm --enable-gpl --enable-libsrt --enable-libx264 \
  --enable-protocol=libsrt --enable-protocol=file --enable-indev=lavfi \
  --enable-filter=color --enable-filter=format --enable-filter=scale \
  --enable-decoder=wrapped_avframe --enable-decoder=h264 \
  --enable-encoder=wrapped_avframe --enable-encoder=libx264 \
  --enable-muxer=h264 --enable-muxer=null --enable-demuxer=h264 \
  --enable-parser=h264
make -j8 ffmpeg
```

Ensure `pkg-config` can resolve `srt` and `x264` (for example `pkgconf` with
`PKG_CONFIG_PATH=$TOOL_PREFIX/lib/pkgconfig`). The resulting binary is
`$FFMPEG`; pass it with `--ffmpeg`. It is a
development verification tool and is never a Rivulet runtime dependency.

Host tool availability is reported explicitly and capture is never automatic:

- `ffmpeg` without the `srt` protocol is reported as `SKIP`; the local oracle
  summary only claims ffmpeg push/play when a libsrt-enabled binary passes;
- `tshark` is used offline by `phase5_webrtc_browser.py`, not for live capture;
- `tcpdump` is present, but loopback BPF capture requires host privileges and is
  intentionally not attempted.

This harness combines independent protocol oracles with optional official
libsrt/ffmpeg and controlled Chrome checks.

## Phase 6 SIP loopback oracle

Build the native CLI first, then run:

```bash
zig build
python3 -B scripts/interop/phase6_sip_interop.py
```

The script reserves one loopback port for both UDP and TCP, starts
`rivulet --serve` with a temporary configuration in a temporary directory,
and never contacts a remote host or launches a browser. It uses SHA-256
Digest `qop=auth`, checks both SHA-256 and MD5 challenges on the first 401,
and finishes with JSON output.

### SIPp third-party check

For the external-tool gate, install SIPp as a development-only tool (for
example with Homebrew) and run:

```bash
python3 -B scripts/interop/phase6_sipp_interop.py
```

The script uses `sipp -auth_uri example.com` so the Digest `uri` matches the
scenario request-target, then runs `register_auth.xml`, `message_auth.xml` and
`invite_auth_bye.xml` over both UDP and TCP. It requires exit code 0, checks
for `Authorization: Digest` with `algorithm=SHA-256`, and validates the
401/100/200 and ACK/BYE transcript. It reports `ok=true` and
`external_network=false` without launching a browser. SIPp and its libraries
are never Rivulet runtime dependencies.

## Phase 6 GB28181 loopback check

Build the native CLI first, then run:

```bash
zig build
python3 -B scripts/interop/phase6_gb28181_interop.py
```

The script uses the GB28181 numeric SIP domain `3402000000`, device ID
`34020000001320000001` and platform ID `34020000002000000001`. It starts the
native CLI with `sip.enabled=true` and `gb28181.enabled=true`, registers with
SHA-256 Digest, sends registered same-source MESSAGE requests without
repeating Digest for Keepalive, receives and acknowledges platform Catalog and
DeviceInfo queries, sends bounded Catalog and DeviceInfo responses, and checks
Prometheus metrics through the authenticated Control API. If `sipp` is on
`PATH` (or provided with `--sipp`), it also runs the third-party SIPp
`gb28181_register_keepalive.xml` scenario. Everything runs on `127.0.0.1` and
does not exercise media, ONVIF or external networks.

## Phase 6 GB28181 RTP/PS media check

Build the native validator first, then run:

```bash
zig build
python3 -B scripts/interop/phase6_gb28181_media_interop.py \
  --ffmpeg $FFMPEG \
  --validator zig-out/bin/rivulet-phase6-gb28181-validate
```

The script generates one-second, five-frame H.264 fixtures with the MPEG-1
`mpeg` muxer and the MPEG-2 `vob` muxer. For each fixture the native validator
wraps the Program Stream bytes in RTP, feeds the GB28181 RTP/PS media bridge,
publishes validated access units into a media pipeline consumer and calls the
final flush. Expected output reports 4 PES, 5 frames, 1 keyframe and 6897
bytes per fixture with `ok=true` and `external_network=false`. FFmpeg is a
development-only tool and is not a Rivulet runtime or build dependency.

## Phase 6 ONVIF loopback check

Build the native CLI first, then run:

```bash
zig build
python3 -B scripts/interop/phase6_onvif_interop.py \
  --binary zig-out/bin/rivulet
```

The Python standard-library client starts the native CLI with temporary
loopback HTTP, Control and UDP discovery ports and never accesses an external
network or browser. It checks WS-Discovery Probe/ProbeMatches, QName namespace
filtering, `GetCapabilities` categories, `GetServices` versions and
`IncludeCapability`, Device/Media `GetServiceCapabilities`, MD5 and SHA-256
HTTP Digest with replay rejection, WS-Security UsernameToken replay,
wrong-password and stale/future/invalid `wsu:Created` rejection plus accepted
fractional/offset timestamps, `GetProfiles`, `GetStreamUri` faults and
Prometheus ONVIF metrics. It reports `ok=true` and `external_network=false`.

The script validates the bounded Profile S/Discovery/Stream URI subset only.
It does not validate TLS/HTTPS, a live RTSP media listener, Events/PTZ/Imaging/
analytics/recording or physical ONVIF device/VMS certification.

## Phase 5 Chrome/WebRTC controlled check

Build the native CLI and run:

```bash
zig build
python3 -B scripts/interop/phase5_webrtc_browser.py \
  --pcap-out zig-out/interop/phase5-webrtc-browser.pcap
```

The script uses one isolated headless Chrome process with a temporary profile,
loopback-only endpoints and no remote networking. It writes the pcap,
Rivulet log, Chrome stderr and rendered DOM under `zig-out/interop/`.
`tshark 5.0.1` decodes STUN, DTLS handshake, DTLS-SRTP protection profiles and
SRTCP; because that tshark build has no standalone decrypting SRTP dissector,
Python structural checks verify bidirectional SRTP RTP, the negotiated BUNDLE
MID header extension and SRTCP encryption framing, while Chrome and server
metrics prove actual H264 media round-trip. Keep browser runs controlled and
do not repeat them unnecessarily after a passing run.
