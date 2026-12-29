# Changelog

All notable changes to `rivulet-sdp` are documented in this file.

## [0.0.0-dev] - 2026-12-08

### Added

- Initial standalone package extraction from the canonical Rivulet RTSP and
  WebRTC SDP cores.
- Shared SDP types for media kinds, directions, fingerprints, RTP maps,
  header extensions, candidates and transport-neutral IP endpoints.
- Constrained WebRTC WHIP/WHEP offer/answer parser and builder.
- Constrained RTSP `RTP/AVP` session description builder and parser.
- Exact wire vectors, ownership cleanup, malformed input, attribute mutation
  and truncation coverage.
- Shared SDP types remain at the package root; WebRTC operations are exposed
  only through `sdp.webrtc` and RTSP operations through `sdp.rtsp`.
- Added the `sdp.structured` RFC 8866 session/media parser, ordered raw-line
  model and span-preserving views for common RTP/RTCP/ICE/DTLS/SCTP/RTSP
  attributes.
- Added strict and lenient parsing modes with bounded diagnostics, hard input
  and collection limits, and an explicit `.rfc4566_compat` specification for
  legacy `z=` placement and pre-RFC 8866 IPv6 literal grammar.
- Added `Document.render` for CRLF-normalized raw-line preservation and
  `renderModel` for validated canonical rendering of caller-built structured
  session and media models.
- Added exact fixture, strict-error, lenient-recovery, compatibility,
  resource-limit, model round-trip and truncation/mutation coverage for the
  structured SDP codec.
- Tightened shared `rtpmap` parsing to RFC 8866 zero-based/positive integer
  forms, token encoding names, no leading zeroes and bounded channel counts.
- Added strict connection-address validation distinguishing IPv4/IPv6 unicast
  and multicast forms, required IPv4-multicast TTL, optional nonzero counts,
  FQDN/unicast suffix rejection and `rfc4566_compat` legacy IPv6 handling.
- Added cross-section `mid` uniqueness and RFC 8285 `extmap` scope-mixing
  checks, deeper `rtcp-fb`/`fingerprint`/`candidate` validation, and exact
  byte-string handling for `extmap` extension attributes.
- Made lenient required-field presence consistent across malformed `v`/`o`/`t`
  lines, documented post-media session-field behavior, and fixed per-line
  diagnostics so bare-LF and missing-final-CRLF codes are never overwritten.
- Enforced RFC 8866 scope rules for `c=` connection addresses: session-level
  `/count` is rejected while media-level IPv4/IPv6 multicast counts remain
  supported, and `renderModel` applies the same scope validation.
- Added dedicated unicast validation for `o=` origins and RFC 4566 `hexpart`
  compatibility validation for legacy IPv6 addresses consistently across
  origins, connections, candidate addresses and `raddr`.
- Documented silent lenient whitespace normalization with raw-byte
  preservation, aligned `ExtmapAttribute.attributes` across modes, required
  non-empty VCHAR candidate extension values, and refined strict `rtcp-fb`
  parameter byte-string handling.
- Required every connection in a multi-`c=` media description to be a multicast
  literal, in both parser and `renderModel`.
- Added RFC 8285 `extmap` negotiation identifiers `4096-4351`, allowing repeated
  negotiation IDs as mutually exclusive candidates while keeping `1-256` IDs
  unique.
- Added RFC 8841 SCTP-over-DTLS media validation: `application` media type,
  exactly one `fmt`, required `sctp-port`, and `sctp-port`/`max-message-size`
  restricted to SCTP protocols.
- Added RFC 6544 candidate `tcptype` validation, treated candidate `ufrag`/
  `generation`/`network-cost` as generic VCHAR extension views, rejected
  multicast candidate literals, and added RFC 8851 `max-bpp` range/precision
  validation (`0.0001-48.0`, at most four fractional digits).
- Removed duplicate lenient diagnostics for empty fields by centralizing field
  token validation in callers and deduplicating identical diagnostics.
- Rejected duplicate `rid-id` values anywhere within a single `a=simulcast`
  line and rejected duplicate `extmap` URI plus identical extension attributes
  within the same scope while allowing different attributes and negotiation-ID
  alternatives.
- Mirrored RFC 4566 compatibility global `z=` adjustments into every time
  description, enforced `tcptype` before other candidate extensions, and
  documented that `rtcp-fb` AVPF-profile applicability remains a protocol-layer
  concern.
- Required every `a=simulcast` reference to match a same-media `a=rid` with
  the same direction in both parsing and `renderModel`, and restricted
  media-level `rtpmap`, `extmap`, `rtcp-fb`, `rid` and `simulcast` attributes
  to RTP-based media while preserving RFC 8843 BUNDLE-tagged
  `rtcp-mux`/`rtcp-mux-only` and generic `fmtp` behavior.
- Documented that RFC 4566 compatibility global `z=` without a preceding `r=`
  remains parseable and raw-renderable but is rejected by strict RFC 8866
  `renderModel`, and documented the intentional strict treatment of
  session-level `a=simulcast` plus deferred ICE credential pairing and RID
  `depend=` resolution.
- Clarified structural ownership for session-level `extmap`, BUNDLE-sensitive
  transport attributes, unknown candidate extensions and overflowing
  `generation`/`network-cost` values; added raw-preservation and
  session-level `extmap` regression coverage.
- Enforced RFC 8285 Section 7 explicit `extmap` direction compatibility
  against each media section's effective direction in both parsing and
  `renderModel`, including session-direction inheritance, media overrides and
  the inactive-stream matrix; documented that RFC 8285 Section 5 duplicate
  URI identity excludes the direction qualifier.
