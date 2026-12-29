# Rivulet architecture

Rivulet is a media server and library family implemented primarily in Zig.
Zig standard-library and Zig-ecosystem solutions are preferred; approved
cross-platform dependencies, including statically linked C libraries, are
allowed only when they satisfy ADR 0013 and `policy/deny.toml`.

## Layers

```text
apps/rivulet
  CLI and service composition, including configured metric-history lifecycle,
  startup primary/backup recovery, monotonic save scheduling, status metrics and
  capacity/persistence alert events, optional SRT, WebRTC and external TURN UDP
  client runtimes, DTLS
  identity/fingerprint loading, WHIP/WHEP signaling registration, unified
  Control/SRT/WebRTC/TURN descriptor readiness and deadline-bounded `poll` wakeups,
  local host ICE candidate publication for concrete UDP binds and explicit
  advertised candidate configuration for wildcard binds, dynamic single/dual
  TURN relayed ICE candidate publication, relayed WebRTC datagram routing and local
  TURN-relayed ICE/DTLS/SRTP loopback validation, browser-compatible SDP
  answer attributes, verified Chromium WHIP ICE/DTLS connection, WHEP outbound
  subscriber bridge lifecycle, timer-driven SRTP pumping, late-subscriber
  keyframe alignment, bounded GOP replay and WHEP-to-WHIP PLI/FIR forwarding,
  final shutdown flush, with independently optional Control and SRT services and
  WebRTC requiring Control signaling

packages/rivulet-rtp
  complete std-only RTP/RTCP media transport package: canonical RFC 3550 RTP
  header/CSRC/extension/padding and RTCP compound SR/RR/SDES/BYE/APP codecs,
  RFC 4585/5104 feedback, draft TWCC FMT=15 and RFC 8888 CCFB, RFC 8285
  header extensions/maps, RFC 4588 RTX helpers and bounded RTX cache,
  allocation-free RTP/RTCP session analysis with RFC 3550 A.1 admission,
  detailed events and snapshots, randomized RFC 3550 report scheduling, and
  stateful bandwidth, keyframe-request and RTX-suppression controllers;
  consumed directly by Rivulet product adapters through the root `.path`
  dependency

packages/rivulet-rtp-h264
  RFC 6184 structural H264 RTP Single NAL Unit, STAP-A and FU-A
  packetization/depacketization with bounded reorder and Annex B access-unit
  reassembly; depends on approved sibling `rivulet-rtp` through canonical
  workspace path `../rivulet-rtp`; consumed by `WebRtcRtpTransport`, which
  retains media publication, RTP extensions, wallclock timing and
  transport-specific state; release audit rejects the workspace path until RTP
  is pinned to URL plus fixed hash

packages/rivulet-sdp
  canonical constrained SDP types, generic structured RFC 8866 session/media
  parser and renderer with strict/lenient modes, bounded diagnostics and
  resource limits, ordered raw-line and span views, known attribute views,
  explicit RFC 4566 compatibility, WebRTC WHIP/WHEP offer/answer parser and
  builder, and RTSP session description builder/parser; candidate endpoints use
  transport-neutral `Address`/`Endpoint` values with no STUN dependency;
  consumed directly through a local `.path` dependency; shared SDP types remain
  at the package root while structured, WebRTC and RTSP operations live in the
  `structured`, `webrtc` and `rtsp` submodules

packages/rivulet-stun
  bounded RFC 5389/8489 STUN message, padded attribute, IPv4/IPv6 mapped/XOR
  address, error-code, HMAC-SHA1 integrity and CRC32 fingerprint codecs;
  consumed directly by ICE, TURN, WebRTC and server adapters through a local
  `.path` dependency

packages/rivulet-ice
  bounded server-side ICE-lite binding state machine with authenticated STUN
  Binding handling, 487/420 responses, consent freshness, nomination switching,
  failed-pair reclamation and deferred full agent/ICE-TCP work; depends on
  approved sibling `rivulet-stun` through canonical workspace development path
  `../rivulet-stun`; consumed directly by WebRTC adapters through a local
  `.path` dependency; release audit rejects the workspace path until STUN is
  pinned to URL plus fixed hash

packages/rivulet-turn
  complete TURN capability: bounded protocol attributes and stream framing in
  `attributes` and `framing`, sans-I/O client control state in `client`, and
  UDP/TCP server allocation policy in `server` with credential challenges,
  single/dual allocations, permissions, channels, relayed data/ICMP,
  reservations, expiry and DONT-FRAGMENT policy; depends on approved sibling
  `rivulet-stun` through canonical workspace development path `../rivulet-stun`;
  exposes only the `errors`, `attributes`, `framing`, `client` and `server`
  submodules; consumed directly through a local `.path` dependency; release
  audit rejects the workspace path until STUN is pinned to URL plus fixed hash

packages/rivulet-srtp
  bounded AES-128/256-GCM SRTP and SRTCP transforms with RFC 7714 IV layout,
  per-SSRC ROC/replay windows, padding preservation, compound RTCP/index
  validation through `rivulet_rtp.rtcp`, tamper rejection and explicit key
  zeroization; depends only on approved sibling `rivulet-rtp` through canonical
  workspace path `../rivulet-rtp`; consumed directly by DTLS and WebRTC
  adapters through a local `.path` dependency; release audit rejects the
  workspace path until RTP is pinned to URL plus fixed hash

packages/rivulet-dtls
  bounded DTLS 1.2 record/handshake framing,
  Hello negotiation, P-256 ECDHE/ECDSA authentication, key schedule, AEAD
  record protection, X.509 validation, keying exporter, client/server
  handshake state machine, package-owned `Fingerprint` and the `dtls_srtp`
  keying contract; SDP fingerprint mapping remains in the WebRTC product
  adapter; depends only on approved sibling `rivulet-srtp` through canonical
  workspace path `../rivulet-srtp`; consumed directly by DTLS and WebRTC
  adapters through a local `.path` dependency; release audit rejects the
  workspace path until SRTP is pinned to URL plus fixed hash

packages/rivulet-rtsp
  std-only RTSP request/response messages, transport negotiation, interleaved
  framing, RTP-over-TCP routing and the `session` state machine; depends on
  approved siblings `rivulet-rtp` and `rivulet-sdp` through canonical workspace
  paths; consumed directly by the RTSP adapter and conformance layer; release
  audit rejects the paths until both dependencies are pinned to URL plus fixed
  hashes

packages/rivulet-rtmp
  std-only RTMP classic handshake, bounded chunk decoder, AMF0 codec, command
  envelopes and protocol errors; the RTMP media demux bridge remains in
  `libs/protocols` as a product adapter because it converts protocol messages
  into Rivulet media packets

packages/rivulet-srt
  std-only SRT packet framing, caller/listener/rendezvous handshakes, ACK/NAK
  flow control, TSBPD delivery, congestion/pacing, RTT estimation and adaptive
  ACK frequency; consumed directly by SRT session adapters and the server
  runtime; Rivulet media stream-id mapping and media-session adapters remain in
  `libs/crypto-transport`

packages/rivulet-sip
  std-only RFC 3261 SIP/2.0 message
  parsing/rendering, SIP/SIPS URI and header validation, RFC 7616 Digest
  authentication and sans-I/O INVITE/non-INVITE transaction state machines;
  owns copied message data and exposes no socket, timer, registrar or product
  policy state; `libs/server` consumes it for bounded UDP/TCP registrar and
  signaling adapters; exact 10-digit GB28181 numeric SIP domains are accepted
  as a documented URI compatibility extension; GB28181 and ONVIF XML/profile
  policy remain product-layer work in `libs/server`

packages/rivulet-*
  the active public package set is the 12 packages above. No speculative names
  are pre-approved, and no empty package directories are added. Package naming
  and boundaries remain governed by ADR 0006, ADR 0009, ADR 0011, ADR 0012 and
  ADR 0014

libs/core
  IDs, errors, version, primitive Rivulet model types

libs/net
  backend-neutral event-loop API, mock loop, TCP/UDP adapters, timers,
  deadlines, cancellation, finite-timeout UDP receive, backpressure, Packet,
  BufferPool and bounded queues

libs/media
  Frame, Track, Stream, Consumer, Producer, RingBuffer, keyframe-aligned GOP
  cache with hard frame/payload-byte budgets and explicit timestamp/clock model

libs/formats
  sans-I/O FLV, HTTP-FLV delivery, MP4/fMP4 CMAF, MPEG-TS PAT/PMT/PES,
  HLS/LL-HLS playlist/segment cores, crash-safe recording journal/index models,
  and borrowed-frame source-to-container bridges

libs/protocols
  product-facing adapters over standalone packages: RTMP audio/video media
  demux and media-producer bridge, RTSP conformance/soak composition, golden
  and deterministic malformed-input coverage, codec-conformance helpers, and
  GB28181 RTP/PS stream demux, RTP reorder/gap reset, H.264 Annex B access-unit
  assembly and media-pipeline publication. These modules import canonical
  packages directly and do not mirror or re-export package APIs.

libs/crypto-transport
  product-side SRT stream-id mapping and media/caller/rendezvous session
  adapters, WebRTC transport/session composition and TURN ICMP/relay adapters.
  The module imports canonical packages directly: H264 RTP packetization,
  depacketization and reorder from `rivulet_rtp_h264`; SRT framing, handshake,
  flow, TSBPD, congestion, RTT and ACK frequency from `rivulet_srt`; RTP/RTCP
  packets, extensions, feedback, TWCC/CCFB, RTX and stateful controllers from
  `rivulet_rtp`; WebRTC SDP types/offer helpers from `rivulet_sdp`; STUN from
  `rivulet_stun`; ICE-lite from `rivulet_ice`; TURN client/server from
  `rivulet_turn`; SRTP/SRTCP from `rivulet_srtp`; and DTLS-SRTP plus DTLS 1.2
  cores from `rivulet_dtls`. SDP-to-DTLS fingerprint mapping remains a narrow
  product adapter here; package APIs are not mirrored or re-exported. It
  composes DTLS 1.2
  record/handshake framing, bounded
  fragment reassembly and
  hello/authentication/key-exchange body codecs, stateless cookie/hello
  negotiation, P-256 ECDHE/ECDSA authentication helpers, transcript hashing,
  key-schedule/Finished primitives and bounded AEAD record protection plus
  RFC 5705/5764 DTLS-SRTP exporter and session-key binding, bounded WebRTC
  P-256 X.509 certificate validation and a sans-I/O client/server DTLS 1.2
  handshake state machine plus deferred SRTP media integration, DTLS/SRTP
  datagram routing and established-epoch DTLS
  application-data protection with a bounded 64-record replay window and a
  sans-I/O DataChannel-over-DTLS transport composition plus shared-DTLS
  DataChannel multiplexing, SDP `m=application` DataChannel negotiation and
  CLI/session-level DataChannel configuration and metrics, plus one-shot
  client-initiated RFC 5746 DTLS 1.2 secure renegotiation with epoch/key
  rotation, SRTP ROC/SRTCP index continuity and UDP retransmission scheduling,
  plus a sans-I/O TURN UDP client control core with long-term credentials,
  allocation/refresh, requested IPv4/IPv6 address-family selection,
  `ADDITIONAL-ADDRESS-FAMILY` IPv4/IPv6 dual allocation and
  `ADDRESS-ERROR-CODE` partial-failure handling, permissions, channel binding
  and ChannelData framing, plus a sans-I/O TURN UDP server allocation policy
  core with long-term credential challenges, quotas, permissions, channels,
  `EVEN-PORT`/`RESERVATION-TOKEN` reservations, protected ICMP error Data
  indications, relayed Send/Data/ChannelData routing and allocation expiry
  management,
  plus a server-layer TURN UDP client adapter with socket ownership,
  retransmission, automatic refresh and owned relayed-data inbox, plus a
  JSON-configured CLI TURN runtime with address-family configuration, unified
  polling and Prometheus metrics, plus a TURN UDP server adapter with a bounded
  pre-bound relay pool, opt-in Linux/macOS IPv4/IPv6 `DONT-FRAGMENT` socket
  control, raw IPv4/IPv6 ICMP embedded-UDP extraction and opt-in Linux/macOS
  privileged raw ICMP socket ingestion, plus a JSON-configured
  CLI TURN server runtime with validated credential/relay-pool configuration,
  secure per-process nonce/key generation, unified socket polling, expiry
  timers, bounded TURN-over-TCP listener/connection framing over the same
  relay pool and Prometheus metrics; TURN-over-TLS remains deferred by ADR
  0008 and real-browser DataChannel interoperability remains optional manual
  validation;
  current STUN with
  RFC 5389 network-byte-order framing, message-type, XOR-address and
  unknown-attribute codecs, multi-codec SDP offer payload lists and `rtpmap`
  selection for configured codec preferences, media-level and session-level
  ICE/DTLS SDP credential merging with conflict rejection, SDP `fmtp`
  parsing/answer echoing, ICE-lite with standard SDP fingerprint/direction
  answers and negotiated payload-type
  rebinding, timestamped consent freshness and failed-pair reclamation,
  single-active-pair nomination switching, strict Binding
  priority/role/use-candidate and duplicate-attribute validation, 420
  unknown-attribute responses, source-bound transaction replay, SDP,
  WHIP/WHEP signaling, plus
  a bounded sans-I/O SCTP common-header, CRC32c, chunk-framing, DATA and SACK
  core, INIT/COOKIE association handshake state machine, DATA/SACK delivery
  and retransmission endpoint, user-message fragmentation/reassembly, DCEP
  OPEN/ACK DataChannel establishment manager, composed DCEP-over-SCTP
  DataChannel session core, RFC 6525 RE-CONFIG stream-reset/close codec and
  bounded RE-CONFIG retransmission timers, WebRTC DataChannel PPID constants,
  SRT caller/listener/rendezvous handshake with AES-128/256-CTR payload
  encryption using PBKDF2-HMAC-SHA1 and RFC 3394 key wrap, KMREQ/KMRSP
  extensions and SECDIST per-direction keys, and bounded SRT TSBPD delivery,
  caller/rendezvous-side SRT media-session composition,
  full caller data-plane controls,
  full rendezvous data-plane controls,
  peer-error/congestion/drop-request control handling,
  sender-queue drop-request application,
  graceful shutdown generation,
  deterministic SRT transport mutation coverage,
  SRT AIMD congestion/pacing control with SRTT/RTTVAR/RTO estimation and
  sender timestamp fallback, ACKACK timing, ACK batching, delayed ACK polling
  and adaptive ACK frequency with paced retransmission,
  direct RTP/RTCP media datagrams, AES-128/256-GCM SRTP/SRTCP protection with
  tagged 128/256-bit key material, padding-preserving RTP protection, RFC 7714
  network-byte-order IV derivation
  and DTLS-SRTP master-key derivation into separate SRTP/SRTCP session configs,
  SRT media data-path and WebRTC media-session
  facades, plus bounded SRT message reassembly, packetization and timed
  retransmission polling with keepalive/shutdown session control and terminal
  shutdown/peer-error datagram gating, ICE consent expiry enforcement in
  media-session datagram/Binding paths, unified WebRTC consent/RTCP/keyframe
  next-deadline and aggregate timer polling, and bounded
  WebRTC frame-to-SRTP delivery with H264 NAL/FU-A packetization and inbound
  single-NAL/FU-A/STAP-A access-unit reassembly plus RTCP Receiver Reports,
  Generic NACK, PLI feedback, RTCP Sender Reports, SR/RR scheduling and
  compound SR+SDES, plus bounded H264 RTP reordering
  and RFC 4588 RTX encapsulation with bounded retransmission caches and
  per-SSRC SRTP state, plus NACK-to-RTX response generation and inbound RTX
  dispatch with REMB/FIR feedback and keyframe-request scheduling
  and protected keyframe-request delivery
  with SDP RTP header-extension negotiation and RFC 8285 extension codecs
  plus outbound extension-value mapping/attachment and inbound extraction
  with automatic TWCC status generation, feedback and RTP duplicate suppression
  plus end-to-end RTX recovery across SRTP/H264 paths
  and REMB/TWCC bandwidth control with paced subscriber/RTX delivery and NACK
  suppression, plus deterministic transport mutation coverage
  and independent TWCC feedback scheduling
  with automatic TWCC reference-time derivation
  and inbound feedback-driven bandwidth adaptation
  with H264 IDR keyframe acknowledgement
  and automatic paced NACK RTX responses
  with NACK partial-cache miss handling and stable SRT statistics snapshots
  mapped to prefixed Prometheus metrics

libs/observability
  ordered Rivulet Event Envelope bus, SSE frame formatter, structured bounded
  audit records, Prometheus name validation and StableId-derived metric
  prefixes for deterministic per-resource Prometheus text metrics, plus bounded
  metric snapshots/history, checksummed persistence byte contracts and an
  atomic filesystem store with bounded multi-generation backup rotation plus a
  caller-polled periodic save scheduler with retry backoff used by the service
  loop

libs/server
  sans-I/O Rivulet Control API v0, registries, policy hooks, audit endpoint,
  shutdown coordinator, RTMP/RTSP registry adapters, HTTP/SSE transport
  adapter, plus SRT handshake-to-media server sessions, SRT subscriber frame
  delivery, caller/rendezvous-side SRT registry sessions with stats,
  StableId metric identity and metric forwarding, and WebRTC
  handshake/registry session lifecycle bindings with optional DTLS transport
  datagram routing, shared-DTLS DataChannel message inbox and retransmission
  polling, DataChannel-only and mixed SDP offer handling, per-session SCTP
  configuration and DataChannel metrics, a single-peer real-UDP WebRTC adapter
  with STUN/DTLS/SRTP/DataChannel dispatch and caller-polled bounded
  DTLS/DataChannel retransmission scheduling, a bounded
  multi-peer WebRTC UDP listener with pending WHIP/WHEP session admission by
  ICE ufrag, factory fallback, source-endpoint routing, forged-request
  restoration, idle/consent cleanup, protocol metrics and rotating timer
  polling, sans-I/O WHIP/WHEP HTTP signaling routes with pending-resource
  registration and `Location` resource closure, resource existence checks for
  runtime slot reuse, and unified timer polling,
  consent-expiry registry and metric-source cleanup, subscriber queue
  invalidation on consent loss, WebRTC subscriber keyframe-aligned admission,
  cached GOP replay, remote PLI/FIR capture, source-side protected keyframe
  request emission and source-restart queue invalidation, plus a bounded
  active-protocol
  metrics source registry refreshed into a fresh per-scrape registry before
  `/v0/metrics` rendering with session-owned automatic unregistration and
  automatic registration of each admitted SRT peer under a StableId-derived
  prefix, plus a single-peer SRT UDP adapter with paced retransmissions and
  terminal-peer receive gating, plus a
  bounded dual-stack IPv4/IPv6 SRT UDP listener with per-peer socket IDs and
  subscriber frame pumping, a TURN UDP client adapter with request
  retransmission, authentication retry and owned relayed-data inbox, a TURN
  server UDP relay adapter with a bounded pre-bound relay socket pool,
  control/relay dispatch, poll descriptors, per-Send Linux/macOS IPv4/IPv6 DF
  socket control, raw ICMP error dispatch and a JSON-configured CLI service
  runtime, a WebRTC relay sender with on-demand TURN permissions, automatic
  `ChannelBind` and `ChannelData` promotion with `Send` indication fallback, and
  relayed peer dispatch,
  unified
  Control/SRT/WebRTC/TURN descriptor readiness and
  bounded SRT receive/subscriber pacing budgets, plus listener-wide
  congestion-token and byte-budgeted timer retransmissions with rotated peer
  fairness, listener-wide subscriber packet/byte budgets with pending-frame
  preservation, explicit ignored-dispatch activity gating, per-peer/global
  next-deadline aggregation and lifetime timer observability
  plus JSON-configured SRT stream pre-provisioning into the shared registry at
  listener startup and bounded reference-counted per-stream media pipelines
  selected by admitted registry stream identity, with graceful `SHUTDOWN`
  emission, immediate peer-initiated `SHUTDOWN`/`PEERERROR` teardown with
  queued-frame, pipeline and post-admission failed-session registry cleanup,
  role-aware source/consumer lifecycle
  transitions and last-session stream draining during listener teardown, plus
  bounded GOP cache payload
  byte budgets with oversize rejection and whole-GOP invalidation when
  keyframe alignment cannot be preserved, single-source admission per active
  SRT stream and drop-newest backpressure isolation for slow SRT
  subscribers, with aggregate enqueue/send/drop/pacing metrics retained across
  peer retirement, TSBPD-unwrapped media timestamps normalized to track clock
  ticks, monotonic delivery wallclock propagation to subscriber pacing, and
  TSBPD delivery deadlines anchored to arrival-clock time with timer-driven
  delivery polling plus undecoded Annex B H264 IDR keyframe classification
  and keyframe-aligned video-subscriber admission, with timer-driven bounded
  TSBPD gap abandonment and safe orphan-continuation discards
  configured through validated JSON policy reaching the CLI media session
  with pre/post-delivery gap checks and partial-assembly invalidation
  plus logical SRT source-restart detection and keyframe re-admission for
  retained subscribers, with old-source outbound queue invalidation at restart
  and bounded late-subscriber GOP replay from per-stream media pipelines
  configured by validated JSON frame/byte cache-capacity policy
  with active/lifetime GOP cache byte, frame and rejection observability
  and logical source-restart invalidation of retained GOPs
  exposed through listener-owned Control metrics scrape hooks
  covering the complete listener metric surface
  with explicit DONE handshake rejection for failed stream admission
  and transactional registry-session rollback
  optional bounded history capture, JSON query, checksummed binary export and
  validated replacement import
```

The SIP product boundary keeps `SipEndpoint` sans-I/O: it owns bounded
Digest nonces/replay records, registrar bindings, transaction policy and minimal
INVITE/ACK/BYE/MESSAGE dialog state, while `SipServer` owns UDP/TCP sockets,
TCP framing buffers, poll descriptors and timeout/routing cleanup. The CLI
config section `sip` is disabled by default and requires explicit credentials
and listeners. SDP/media negotiation, GB28181 live-device profiles, ONVIF and
TLS/SIPS server transport remain out of scope for this boundary; the separate
ONVIF subset is described below.

The GB28181 signaling slice stays above the SIP core: `Gb28181Signaling` is a
sans-I/O, bounded MANSCDP state machine for Keepalive notifications,
Catalog/DeviceInfo responses, device counters and query XML rendering with
bounded query scheduling/retry state. Registered same-source MESSAGE requests
may use the existing SIP registration binding instead of repeating Digest;
other MESSAGE requests still require RFC 7616 authentication. The outbound
query path uses bounded SIP client transactions and registered UDP/TCP route
selection in the server adapter; the CLI schedules Catalog then DeviceInfo
queries and surfaces state through metrics. The GB28181 RTP/PS media path stays
sans-I/O in `libs/protocols`: bounded MPEG-1/MPEG-2 PS demux, RTP reorder and
gap recovery, H.264 Annex B access-unit assembly across PES boundaries and
publication into a `media.Pipeline` with optional opaque audio samples. A
development-only validator verifies recorded MPEG-1/MPEG-2 PS fixtures without
making an external media tool a runtime dependency. Physical GB28181 device
certification and external ONVIF validation remain separate unverified areas.

The ONVIF Profile S/Discovery/Stream URI subset keeps parsing and protocol
policy in `libs/server/src/onvif_xml.zig` and `onvif.zig`: the XML parser is
namespace-aware and bounded, while `OnvifService` owns WS-Discovery
Probe/ProbeMatches/Hello/Bye, Device/Media capability queries, HTTP Digest
MD5/SHA-256 nonce and replay state, WS-Security UsernameToken PasswordDigest
with `wsu:Created` freshness and bounded replay retention, one configured
H.264 Profile S profile and `GetStreamUri` validation. `onvif_server.zig` is
the transport boundary that owns the HTTP listener, optional UDP discovery
socket and IPv4 multicast membership; the CLI config, readiness loop and
metrics remain product integration. TLS/HTTPS is deferred under ADR 0008,
`GetStreamUri` returns a configured `rtsp://` URI without serving live media,
and external ONVIF device/VMS certification remains unverified.

## Invariants

1. Application protocols are adapters, not the core.
2. Protocol state machines are sans-I/O.
3. Transport adapters own sockets and event-loop concerns.
4. Media ownership is explicit and testable.
5. No protocol module may directly depend on a socket implementation.
6. Runtime dependencies prefer Zig and Zig-ecosystem implementations.
   Approved cross-platform dependencies, including statically linked C
   libraries, are allowed when they satisfy ADR 0013 and the deny policy.
7. Public package names describe protocols or capabilities, never internal
   layer words such as `wire`, `codec` or `core`; dependency boundaries are
   enforced by policy and CI.
8. Cryptographic and TLS dependencies prefer `std.crypto` first, then the Zig
   ecosystem, then approved C libraries after security review. TLS server
   selection remains deferred until a concrete feature requires it.
9. Shared package versions remain `0.x.y` and published tags/assets are
   immutable.

## Network and media boundary

`rivulet-net` owns transport and event scheduling concerns. Protocol code will
receive bytes, timers and transport events; it will not call sockets directly.
`rivulet-media` owns frame identity, metadata, lifecycle, zero-copy payload
references, replay windows and fan-out. It does not parse or generate any codec
or application protocol payload.

Frames use explicit reference-counted buffers. A producer retains a frame for
each synchronous consumer callback and releases it afterward; a consumer that
needs to outlive the callback must retain it again. Slow-consumer rejection is
explicit, while drop/block policy is defined by transport queue configuration.
