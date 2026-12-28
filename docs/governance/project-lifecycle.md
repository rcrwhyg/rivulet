# Project lifecycle management

Status as of 2026-12-08. The executable source of truth is
`docs/governance/lifecycle.json`; `scripts/check_lifecycle.zig` validates it in
pre-commit and CI.

## Status model

Every phase, approved package, capability, verification obligation, risk,
decision and release gate has one stable ID. Status transitions are:

```text
proposed -> accepted -> scheduled -> in_progress -> implemented -> verified -> closed
                                         |               |
                                         +-> deferred/blocked/rejected
```

`deferred` and `blocked` items are not discarded: they must name a target
schedule/gate and a concrete review trigger. `implemented`, `verified` and
`closed` items require recorded evidence. An item is never deleted to close a
gate.

## Phase schedule

| Phase | Current lifecycle state | Exit gate |
| --- | --- | --- |
| Phase 0: repository/policy/CI | Verified locally; GitHub remote settings blocked on owner action | Local governance checks + owner applies repository rules |
| Phase 1: net/media kernel | In progress; portable polling core verified, native OS event loop deferred to Phase 7 | Core kernel tests + explicit event-loop disposition |
| Phase 2: control plane | Verified | Control API/config/events/metrics tests |
| Phase 3: RTMP/RTSP | In progress; protocol cores verified, live listeners deferred | Core protocol tests + live listener integration decision |
| Phase 4: formats | In progress; format cores verified, live HLS listener deferred | Format tests + live delivery integration decision |
| Phase 5: SRT/WebRTC | Verified; deferred/blocked items retain triggers | `docs/governance/phase-5-closeout.md` |
| Phase 6: GB28181/SIP/ONVIF | In progress; SIP core/transport/registrar, bounded GB28181 signaling/query client and RTP/PS media path, and bounded ONVIF Profile S/Discovery/Stream URI subset verified by Zig tests, Python/SIPp/FFmpeg loopback checks with `external_network=false`; physical GB28181 and external ONVIF device/VMS certification blocked | SIP + GB28181 signaling/media + ONVIF subset verified; physical/external certification gates remain |
| Phase 7: production hardening | Scheduled | Stability, performance, clustering and release-hardening gates |

## Deferred and trigger-only commitments

The registry currently records these deliberate deferrals so they remain in
the project backlog:

- **Phase 7 hardening:** SRT AES-GCM/KM refresh, ICE restart, full ICE
  agent/ICE-TCP, audio/Opus and non-H264 WebRTC codec expansion, TURN client
  TCP, DataChannel application-level routing, coverage-guided fuzzing,
  SRT/WebRTC soak and real-network congestion measurements, raw ICMP IPv6
  extension headers, native OS event loop, live RTMP/RTSP/HLS listeners.
- **Trigger-only / blocked:** TURN-over-TLS/DTLS and TLS server transport
  (ADR 0008 reassessment), AES-192 (Zig stdlib/peer requirement), WHEP
  server-sent counter-offer, SRT CLI caller/rendezvous (concrete outbound
  service requirement), external TURN tool interoperability when coturn/
  turnutils is available, physical GB28181 device/vendor-qualified simulator
  certification, physical/external ONVIF Profile S device/VMS or approved
  third-party client certification, remote GitHub rules and formal releases
  (explicit human instruction).
- **No speculative package names:** the active registry contains only the 12
  packages in ADR 0012. Earlier names such as `rivulet-sdp-negotiation`,
  `rivulet-ice-agent`, `rivulet-turn-client`, `rivulet-rtmp-session` and
  `rivulet-srt-session` are retired rather than pre-approved; capabilities
  remain with their owning package (`rivulet-sdp`, `rivulet-ice`,
  `rivulet-turn`, `rivulet-rtmp` and `rivulet-srt`) and are tracked by
  capability IDs.

## Review and closeout rules

1. At every phase closeout, review all non-`verified`/non-`closed` items for
   that phase and dependencies.
2. A `verified` or `closed` transition requires evidence commands, byte
   vectors, loopback/interop results or accepted external verification.
3. A deferred item cannot become `closed` without either implementing and
   verifying it or an explicit superseding decision recorded in the registry
   and an ADR/governance document.
4. Every approved package name must be represented exactly once; package
   directory state and policy state are cross-checked automatically.
5. External tools (ffmpeg/libsrt, Chrome, tshark and SIPp) are
   development-only validation tools, never Rivulet runtime dependencies.
   Browser validation must remain local, low-pressure and isolated.
6. No calendar dates are invented for unapproved scope; schedules are phase
   gates plus review triggers. A target date can be added only when the owner
   approves it.

## Change control

- Update `docs/governance/lifecycle.json` in the same change as the associated
  code, test or governance document.
- Run `zig run scripts/check_lifecycle.zig` and
  `zig test scripts/check_lifecycle.zig`.
- The lifecycle checker is part of `scripts/check_repository.zig` required
  governance files, `.pre-commit-config.yaml` and `.github/workflows/ci.yml`.
