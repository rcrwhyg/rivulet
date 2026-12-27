# Phase 6 GB28181 signaling milestone

Status: verified on 2026-12-08 for the bounded automated signaling subset.
Lifecycle IDs: `P6-GB28181-SIGNALING` and `P6-GB28181-QUERY-CLIENT`.

## Scope delivered

- `packages/rivulet-sip` accepts 10-digit GB28181 numeric SIP domains as an
  explicit compatibility extension while preserving ordinary RFC host rules.
- `libs/server/src/gb28181_signaling.zig` provides a sans-I/O bounded MANSCDP
  parser/state machine for Keepalive notifications, Catalog responses,
  DeviceInfo responses, online/expiry tracking, Catalog/DeviceInfo query XML
  builders and bounded query scheduling/retry state.
- `SipEndpoint` stores registration source routes and transport, permits
  registered same-source MESSAGE requests without repeating Digest, and invokes
  typed MESSAGE policy handlers. Other MESSAGE requests still require RFC 7616
  Digest authentication.
- Outbound platform MESSAGE queries use bounded SIP client transactions,
  retransmission/timeout polling, registered UDP/TCP route selection and
  response matching in `SipEndpoint`/`SipServer`.
- `libs/config` adds disabled-by-default `gb28181` policy requiring
  `sip.enabled=true`, with 20-digit platform ID, keepalive timeout and
  device/catalog/field bounds; schema and example JSON are synchronized.
- The CLI schedules Catalog first and DeviceInfo after a Catalog response,
  polls keepalive/query deadlines and publishes bounded GB28181 gauges and
  counters.

## Verification

- `zig fmt --check apps libs tests scripts packages build.zig`
- Fresh-cache `zig build test --cache-dir
  $TMPDIR/rivulet-gb28181-signaling-final-cache --summary all`:
  57/57 build steps and 493/493 tests passed.
- Unit tests cover strict MANSCDP parsing/entity handling, DTD/entity
  rejection, malformed XML, limit enforcement, Keepalive expiry, Catalog
  storage, DeviceInfo storage, query ordering, retry timers, registered route
  matching, outbound SIP MESSAGE construction, UDP/TCP response matching,
  retransmission and timeout cleanup.
- `python3 -B scripts/interop/phase6_sip_interop.py` and
  `python3 -B scripts/interop/phase6_sipp_interop.py` pass for the SIP
  transport baseline.
- `python3 -B scripts/interop/phase6_gb28181_interop.py` returns `ok=true`
  with `external_network=false`:
  - numeric domain `3402000000` REGISTER `401/200`;
  - same-source registered no-digest Keepalive `200`;
  - platform Catalog and DeviceInfo MESSAGE queries received, acknowledged
    and answered by the device simulator;
  - metrics report one device, two catalog items, one online device, one
    Keepalive, one Catalog/DeviceInfo query and response each;
  - mismatched DeviceID `400`, wrong Content-Type `415`, unregistered source
    `401`;
  - SIPp 3.8.1 `gb28181_register_keepalive.xml` exits 0 using SHA-256 Digest.
- `check_repository.zig`, `check_lifecycle.zig`, package fmt/test/build/cross
  checks, `./scripts/check_pure_zig.sh` and `git diff --check` pass.

## Boundaries and follow-up

- `P6-GB28181-DEVICE-INTEROP` remains blocked on a physical GB28181 device or
  vendor-qualified simulator; Python/SIPp simulations are automated external
  interop, not physical-device certification.
- `P6-GB28181-MEDIA` (RTP/PS media demux/session bridge) and `P6-ONVIF` were
  not part of this milestone; they are tracked separately in
  `phase-6-gb28181-media.md` and `phase-6-onvif.md`.
- TLS/SIPS server transport remains deferred by ADR 0008.
