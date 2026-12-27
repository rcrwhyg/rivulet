# Phase 6 ONVIF Profile S/Discovery/Stream URI milestone

Status: verified locally on 2026-12-08 for the bounded ONVIF Profile S
Discovery/GetProfiles/GetStreamUri subset.
Lifecycle IDs: `P6-ONVIF` (verified) and `P6-ONVIF-EXTERNAL-INTEROP`
(blocked on an external device, VMS or approved third-party ONVIF client).

## Standards baseline

- SOAP 1.2 (`http://www.w3.org/2003/05/soap-envelope`)
- WS-Addressing 2004/08 and WS-Discovery 2005/04
- ONVIF Core Specification 26.06 and Media Service Specification 24.12
- ONVIF Device WSDL 26.06, Media WSDL 21.06 and ONVIF Schema 25.12
- HTTP Digest MD5 baseline with RFC 7616 SHA-256 support; WS-Security
  UsernameToken 1.0 PasswordDigest with nonce and creation timestamp

The implementation is a compatibility subset, not a claim of complete ONVIF
or Profile S certification. The official specifications and WSDL/XSD
definitions were reviewed directly for element order, required fields,
authentication behavior and GetStreamUri response semantics; they are not
bundled into the repository or runtime.

## Scope delivered

- `libs/server/src/onvif_xml.zig` provides a bounded, namespace-aware XML
  parser with default and prefixed namespaces, shadowing, QName prefix
  resolution, attributes, comments, CDATA, predefined and numeric entities,
  and CDATA/text limits. It rejects DTDs, unknown entities, malformed
  nesting, duplicate attribute namespaces, invalid namespace declarations
  and inputs exceeding byte, depth, node, attribute or name limits.
- `libs/server/src/onvif.zig` is the sans-I/O ONVIF core:
  - WS-Discovery parses Probe `Action`, `MessageID`, `Types`, `Scopes` and
    `MatchBy`; it resolves QName prefixes in scope, matches the ONVIF
    NetworkVideoTransmitter/Device types and RFC 3986 scope prefixes, emits
    ProbeMatches and supports Hello/Bye with `AppSequence` and the
    WS-Discovery `To` URI.
  - Device PRE_AUTH operations: `GetCapabilities` with category filtering,
    `GetServices` with XML boolean `IncludeCapability`, required service
    `Version` elements and nested Device/Media capabilities, and
    `GetServiceCapabilities` with explicit transport/auth capability flags.
  - Media operations: `GetProfiles` returns one fixed H.264 Main Profile
    profile with source, bounds, resolution, rate-control, GOP and multicast
    configuration; `GetStreamUri` accepts only `RTP-Unicast` with `UDP` or
    `RTSP`, rejects tunnels and unsupported setups, returns `ter:NoProfile`
    or `ter:InvalidStreamSetup` as appropriate and fixes
    `InvalidAfterConnect=false`, `InvalidAfterReboot=false` and
    `Timeout=PT0S`.
  - HTTP Digest issues MD5 and SHA-256 challenges with nonce, opaque value,
    TTL, bounded nonce storage and bounded replay tracking; it validates
    username, realm, target URI, algorithm, qop, nc, cnonce, opaque and
    constant-time digest response.
  - WS-Security UsernameToken validates the PasswordDigest type, Base64
    nonce, SHA-1 digest and `wsu:Created` timestamp. Created timestamps are
    accepted only within `replay_ttl_seconds` of the real wall clock and
    support fractional seconds as well as explicit UTC offsets. Replay
    records are retained until the accepted timestamp leaves that window and
    bounded capacity fails closed. Monotonic time governs nonce/replay expiry
    so wall-clock adjustments do not extend live credentials.
  - Invalid Digest credentials and missing credentials return HTTP 401 with
    fresh challenges. Invalid WS-Security credentials return HTTP 400 with a
    SOAP `env:Sender / ter:NotAuthorized` fault. When both mechanisms are
    present, HTTP Digest is validated before WS-Security as required by ONVIF
    Core 5.9.1.
- `libs/server/src/onvif_server.zig` binds the HTTP listener, optional UDP
  discovery listener, IPv4 multicast group join, source-address unicast
  ProbeMatches replies and Hello/Bye sending. It adds ONVIF descriptors and
  timer deadlines to the bounded CLI polling loop.
- `libs/config` adds the disabled-by-default `onvif` JSON section with
  listener, advertised host, UUID, media profile, credential, TTL, capacity
  and message-size validation plus synchronized JSON Schema and example JSON.
  Password bytes are zeroized when owned config memory is freed.
- `apps/rivulet` starts and stops the optional ONVIF runtime, announces
  Hello/Bye best-effort, polls ONVIF timers and publishes ONVIF request,
  discovery, authentication, profile, stream-URI and fault metrics.
- `scripts/interop/phase6_onvif_interop.py` is an independent Python
  standard-library client that starts the native CLI on loopback only.

## Verification

- `zig fmt --check apps libs tests scripts packages build.zig`
- Fresh-cache `zig build test --summary all`: 57/57 build steps and 528/528
  tests passed, including 21/21 `libs/server/src/onvif.zig` tests and 4/4
  `libs/server/src/onvif_xml.zig` tests.
- `zig build`, `zig build -Dtarget=x86_64-linux-gnu`,
  `zig build -Dtarget=aarch64-linux-gnu` and `./scripts/check_pure_zig.sh`
  passed.
- `python3 -B scripts/interop/phase6_onvif_interop.py --binary
  zig-out/bin/rivulet` returned `ok=true`, `external_network=false` and 16
  checks:
  - WS-Discovery Probe/ProbeMatches and wrong-QName non-match;
  - GetCapabilities, category filtering and unsupported category fault;
  - GetServices with `IncludeCapability=false` and `1`, service versions and
    nested capabilities;
  - Device and Media GetServiceCapabilities;
  - GetProfiles with MD5 and SHA-256 Digest plus replay rejection;
  - WS-Security UsernameToken, replay/wrong-password rejection, stale,
    future and malformed Created timestamps, and fractional/offset timestamp
    acceptance;
  - GetStreamUri, `ter:NoProfile` and `ter:InvalidStreamSetup` faults; and
    Prometheus ONVIF metrics.
- Repository pre-commit/typos/structure/deny checks, lifecycle checks,
  package discovery/self-tests, all 17 shared-package fmt/test/build/cross
  checks, `git diff --check` and 100-column checks for new Zig lines pass.

## Boundaries and deferred work

- TLS/HTTPS is not implemented because TLS server transport selection remains
  explicitly deferred by ADR 0008. All current ONVIF HTTP Digest and
  WS-Security traffic is plaintext on the configured listener.
- `GetStreamUri` returns the configured `rtsp://` URI; it does not start a
  live RTSP session, serve media packets or negotiate SDP. Live RTSP/ONVIF
  media delivery remains Phase 7 hardening/product integration work.
- WS-Discovery Resolve/ResolveMatches, remote discovery, SOAP
  mustUnderstand header handling, all Device management writes/users/network
  APIs, Events, PTZ, Imaging, Analytics, Recording, Media2 and the full
  Profile S operation set are intentionally excluded from this subset.
- The HTTP adapter remains a sequential one-request listener; request
  read-timeout enforcement, concurrent connection pressure limits, multicast
  retransmission scheduling and slowloris hardening remain Phase 7
  production-hardening work.
- `P6-ONVIF-EXTERNAL-INTEROP` stays blocked until a physical ONVIF Profile S
  device/VMS or approved third-party ONVIF client runs a controlled loopback
  or isolated-LAN interoperability check. The Python oracle and WSDL/XSD
  review are automated local evidence, not external device certification.
- No tag, push, GitHub Release or remote repository operation was performed.
