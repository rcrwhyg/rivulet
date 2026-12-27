# Phase 6 SIP transport and registrar milestone

Status: verified on 2026-12-08.
Lifecycle IDs: `P6-SIP-TRANSPORT-REGISTRAR` and
`P6-SIP-EXTERNAL-INTEROP`.

## Scope delivered

- `packages/rivulet-sip` remains the standalone std-only sans-I/O SIP/2.0
  package; root build consumes it through a local workspace path.
- `libs/server` contains the product SIP endpoint and transport adapter:
  bounded registrar bindings, `401` Digest challenge/retry, nonce expiry and
  replay rejection, `Expires`/`Min-Expires`, `Contact` handling, minimal
  authenticated INVITE/ACK/BYE dialogs, MESSAGE storage, OPTIONS and 405.
- `libs/config` exposes the disabled-by-default `sip` section with credentials,
  listener addresses, expiry/nonce/binding/dialog/message limits, schema and
  example JSON.
- `apps/rivulet` starts optional SIP UDP/TCP listeners when configured and
  integrates their descriptors and transaction deadlines into the existing
  polling loop.

## Verification

- `zig fmt --check apps libs tests scripts packages build.zig`
- `zig build test --cache-dir $TMPDIR/rivulet-phase6-zig-cache --summary all`:
  57/57 build steps and 483/483 tests passed on the fresh cache run.
- `zig build`, `./scripts/check_pure_zig.sh`, repository policy checks and
  lifecycle checks passed; all 17 shared packages passed independent fmt,
  test, build and Windows/FreeBSD cross-build checks.
- `python3 -B scripts/interop/phase6_sip_interop.py` passed on loopback with
  `external_network=false`: UDP and TCP REGISTER/401/200/query/remove, MESSAGE
  and INVITE 401-ACK/100-200/ACK/BYE, TCP fragmentation and pipelining.
- Third-party acceptance: SIPp v3.8.1-TLS-PCAP via
  `python3 -B scripts/interop/phase6_sipp_interop.py` returned `ok=true` for
  all six scenarios (REGISTER, MESSAGE and INVITE/ACK/BYE over UDP and TCP),
  each with exit code 0 and SHA-256 Digest Authorization verified from the
  message trace.
- SIPp is a development-only verification tool. It is not part of Rivulet
  manifests, CI runtime dependencies, packages or release artifacts.

## Boundaries and follow-up

Signaling-only INVITE accepts an empty body and returns `415` for unsupported
session bodies. SDP/media negotiation, route sets/proxying, TLS/SIPS server
transport, GB28181 profiles/media and ONVIF are not part of this milestone.
The next Phase 6 lifecycle item is `P6-GB28181-SIGNALING`; it must remain
bounded and sans-I/O until its own verification and device-interoperability
gates are satisfied.
