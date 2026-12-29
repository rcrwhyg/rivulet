# rivulet_sdp

`rivulet-sdp` is a standalone pure-Zig, sans-I/O SDP package. It provides a
structured RFC 8866 session/media parser and renderer alongside the constrained
WebRTC and RTSP SDP codecs used by Rivulet.

## Scope

### Structured SDP (`sdp.structured`)

- Parses RFC 8866 session descriptions with `v`, `o`, `s`, `i`, `u`, `e`, `p`,
  `c`, `b`, repeated `t`/`r`/`z` time descriptions, `k` and `a` fields, plus
  media sections with `m`, `i`, `c`, `b`, `k` and `a` fields.
- Preserves every physical line in `Document.lines`, including unknown
  top-level field letters, unknown attributes, invalid lines and blank lines,
  together with exact input spans and line order.
- Exposes structured, read-only views for directions, `rtpmap`, `fmtp`,
  `rtcp-mux`, `rtcp-mux-only`, `extmap`, `extmap-allow-mixed`, ICE
  `ufrag`/`pwd`/`options`/`lite`/`candidate`, DTLS `fingerprint`/`setup`,
  `mid`, `group`, `rtcp-fb`, `rid`, `simulcast`, `sctp-port`,
  `max-message-size` and RTSP `control` attributes.
- Supports strict RFC 8866 parsing and a recoverable lenient mode with bounded
  diagnostics. Both modes require the core `v`, `o`, `s` and `t` fields and
  enforce hard resource limits.
- Selects RFC 8866 by default. The explicit `.rfc4566_compat` specification
  accepts the legacy global `z=` placement, including `z=` without a preceding
  `r=`, and RFC 4566 `hexpart` IPv6 literals (including legacy extra hex
  groups such as `1:2:3:4:5:6:7:8:9`) consistently for `o=`, `c=` and
  candidate/`raddr` addresses. Invalid hex text and IPv4 literals under IP6
  remain rejected; IPv4 and modern IPv6 connection suffix rules remain
  validated. A legacy global `z=` is mirrored into every
  `TimeDescription.zones` because RFC 4566 adjustments apply to all `t=`/`r=`
  descriptions. `Document.render` preserves the original legacy sequence;
  `renderModel` emits RFC 8866 only and requires at least one `r=` before
  `z=` in each time description, so a legacy global `z=` without repeats must
  be repaired before model rendering or rendered through `Document.render`.
- Exposes `Span` offsets into the borrowed input, plus line, scope, kind,
  terminator and diagnostic code metadata on each `Line`.
- Provides `Document.render`, which preserves the physical line content and
  order while normalizing every line ending to CRLF, and `renderModel`, which
  serializes a caller-built structured session/media model in canonical
  RFC 8866 field order and validates its core fields, connections, time
  descriptions and known attributes.

The RFC 8866 grammar marks `k=` as obsolete and requires new session
descriptions not to include it. The structured parser and `renderModel` still
preserve `k=` when supplied so legacy inputs can be inspected and round-tripped
without data loss; new RFC 8866 session descriptions should omit it. Callers
that require strict RFC 8866 emission should leave `Session.key` unset.

This codec is a structural parser and serializer. It does not perform SDP
offer/answer negotiation or enforce higher-level policy such as BUNDLE
membership, group-tag references, codec/payload-type consistency, ICE candidate
type-specific related-address presence, ICE `ufrag`/`pwd` pairing or offer/
answer profile selection. Those checks belong to negotiation and protocol
layers. It does enforce RFC 5888 `mid` uniqueness across media sections,
RFC 8285's prohibition on mixing session-level and media-level `extmap`
declarations, and RFC 8853 `simulcast` references against same-media `rid`
declarations with matching `send`/`recv` directions (including in
`renderModel`). RFC 8851 `depend=` lists are syntax-checked only; resolving
them and applying offer/answer discard rules remain negotiation-layer work.

Media-level transport scope is also checked where the attribute definition is
bound to a transport: `rtpmap`, `extmap`, `rtcp-fb`, `rid` and `simulcast`
require an RTP-based protocol (a `<proto>` path component exactly `RTP`, such
as `RTP/AVP` or `UDP/TLS/RTP/SAVPF`), while `sctp-port` and
`max-message-size` require `UDP/DTLS/SCTP` or `TCP/DTLS/SCTP`. This check is
deliberately not applied to `rtcp-mux`, `rtcp-mux-only` or
`extmap-allow-mixed`: RFC 8843 §7.1.3 and §9.3.1 allow transport-multiplexing
attributes on a non-RTP BUNDLE tagged `m=` section, and RFC 8285 §6 classifies
`extmap-allow-mixed` as BUNDLE `IDENTICAL`. `fmtp` is also not restricted to
RTP because RFC 8866 §6.15 defines it for any protocol and format. Whether
`rtcp-fb` selects an AVPF profile (RFC 4585 §4.2), payload/codec consistency,
BUNDLE membership and ICE credential pairing remain protocol-layer checks.
Session-level `extmap` is not transport-gated by this structural layer because
it applies across the session; deciding whether any RTP media uses it remains
a protocol-layer concern. Likewise, the BUNDLE-sensitive attributes above are
accepted without requiring or validating an `a=group:BUNDLE` declaration or
identifying its tagged section; a BUNDLE-aware layer must perform that check.

RFC 8285 §7 `extmap` direction compatibility is enforced by both the parser
and `renderModel`. A media section's effective direction is its media-level
direction, otherwise the session-level direction, otherwise `sendrecv`. An
`inactive` stream may carry any explicit extension direction, an `inactive`
extension is compatible with every stream direction, and a `sendrecv`
extension is compatible with either active one-way stream; `sendonly` and
`recvonly` extensions conflict with the opposite one-way stream. Omitted
extension directions inherit the stream direction (or default to `sendrecv`
for session-level or inactive-stream declarations). Explicit session-level
`extmap` directions are checked against every RTP-based media section to which
they apply; non-RTP media are unaffected.

Strict validation also covers:

- RFC 8866 connection addresses: IPv4 multicast (`224.0.0.0`-`239.255.255.255`)
  requires `/ttl`; media-level multicast accepts an optional nonzero `/count`,
  while session-level `c=` rejects every `/count`. IPv6 multicast (`ff00::/8`)
  accepts a media-level optional nonzero `/count`; IPv4 unicast, FQDN and IPv6
  unicast/FQDN addresses reject suffixes. TTL text is `0` or a
  one-to-three-digit number without leading zeroes. A media description may
  contain multiple `c=` lines only when every address is multicast; session
  level allows exactly one `c=` line.
- Origin `o=` requires a unicast address: IPv4 multicast/240+, IPv6 multicast,
  slash suffixes, and IPv4 literals under IP6 are rejected in both RFC 8866
  and compatibility modes, including by `renderModel`.
- SCTP-over-DTLS media (`UDP/DTLS/SCTP` or `TCP/DTLS/SCTP`) must use media
  type `application`, exactly one `fmt`, and a valid `a=sctp-port`.
  `sctp-port` and `max-message-size` are rejected on non-SCTP media.
- Media-level RTP-scoped attributes (`rtpmap`, `extmap`, `rtcp-fb`, `rid` and
  `simulcast`) are rejected on non-RTP media. `rtcp-mux`, `rtcp-mux-only` and
  `extmap-allow-mixed` remain structurally checked because a non-RTP BUNDLE
  tagged section may carry them under RFC 8843 and RFC 8285.
- RFC 8866 `rtpmap`: zero-based payload type, token encoding name, positive
  integer clock rate and optional positive channel count, with no leading
  zeroes. The shared `parseRtpMap` helper uses the same rules.
- RFC 8851 `max-bpp` RID restrictions validate the `0.0001-48.0` range with
  at most four fractional digits.
- `rtcp-fb` parameter token/byte-string structure, ordered single `raddr` then
  `rport` candidate options plus literal IP validation, non-empty VCHAR
  candidate extension values, ICE `ice-ufrag`/`ice-pwd` `ice-char` lengths
  `4-256`/`22-256`, `extmap` identifier `1-256` or RFC 8285 negotiation range
  `4096-4351` (same negotiation ID may appear multiple times as mutually
  exclusive candidates; within a scope the same URI with identical extension
  attributes is rejected while the same URI with different attributes is
  allowed; direction is not part of the RFC 8285 §5 duplicate identity),
  absolute URI and byte-string extension attributes (including internal/
  trailing spaces), explicit `extmap` direction compatibility with the
  effective stream direction, and RFC 8122 fingerprint uppercase hex with
  known hash byte lengths.
- `simulcast` rejects any `rid-id` appearing more than once within a single
  line, including across streams, alternatives, and `send`/`recv`; every
  referenced `rid-id` must exist as a same-media `a=rid` declaration with a
  matching direction. `renderModel` applies the same cross-attribute check.
  RFC 8853's receive-side instruction to ignore session-level `simulcast` is
  intentionally stricter here: a session-level `simulcast` is an
  `InvalidAttribute` in strict mode, while lenient mode records a diagnostic
  and preserves the raw line.

Documented tolerances and model bounds:

- Lenient mode also accepts lowercase fingerprint hex for interoperability while
  still checking known hash byte lengths. Unknown hash-function tokens accept
  any positive number of colon-separated hex bytes.
- `max-message-size` is stored as `u32`; decimal text above `4294967295` is
  rejected as `InvalidNumericAttribute`.
- URI-bearing fields require a non-empty, whitespace-free value. Empty relative
  references are deliberately rejected even though RFC 3986's relative-ref ABNF
  permits them.
- Zero-length candidate extension values (`*VCHAR`) are not represented by the
  tokenized candidate model; non-empty extension values must be VCHAR.
- Candidate `tcptype` follows RFC 6544 (`active`, `passive`, `so`): it is
  required on TCP candidates, rejected on UDP/other transports and must appear
  before any other candidate extension. Candidate `ufrag`, `generation` and
  `network-cost` are treated as generic VCHAR extension views rather than
  RFC 8839 attributes. `ufrag` populates its string view; `generation` and
  `network-cost` populate their typed `u32` fields only for decimal values
  representable as `u32`, while non-decimal or overflowing decimal values
  leave the typed fields `null` and keep the exact text in `Attribute.value`.
  Candidate extension pairs without a dedicated `IceCandidate` field,
  including unknown extensions, are preserved only in `Attribute.value`.
- Candidate and `raddr` IP literals are unicast-only: IPv4 multicast/240+
  and IPv6 multicast are rejected.

The following fields intentionally use bounded heuristic checks rather than
full external grammars: `u=`/`k=uri:`/`extmap` URI character checks do not
implement all RFC 3986 path/authority rules; `e=` requires a non-empty byte
string containing `@`; `p=` requires a non-empty byte string containing a
digit; non-IP address/FQDN branches accept visible non-whitespace strings
without full DNS/IANA validation. Offer/answer semantics, codec/payload-type
cross-checks and candidate type-specific related-address presence remain
outside the codec. `rtcp-fb` media-level placement and parameter grammar are
checked, but whether the `m=` protocol selects an AVPF profile is left to the
protocol layer.

### Constrained codecs

- Shared SDP primitives: media kinds, directions, SHA-256 fingerprints, RTP
  maps, ICE candidate types and transport-neutral IP endpoints.
- Constrained WebRTC WHIP/WHEP offer parsing for RTP/SAVPF media sections,
  session and media-level ICE/DTLS attributes, RTP header extensions, `fmtp`,
  `rtcp-mux` and SCTP DataChannel sections.
- Constrained WebRTC answer generation with BUNDLE grouping, fingerprint and
  setup attributes, selected payload types and optional candidates.
- Constrained RTSP session description build/parse for `RTP/AVP` media lines,
  control attributes, `rtpmap` and bounded media counts.

The package does not own sockets, timers, ICE state, DTLS state, media
pipelines, control APIs or configuration. `Address` and `Endpoint` are plain
data structures and do not depend on the STUN wire package.

Shared SDP types and `parseRtpMap` are exposed at the package root. Generic
structured SDP lives in `rivulet_sdp.structured`; WebRTC offer/answer operations
live in `rivulet_sdp.webrtc`; RTSP session description operations live in
`rivulet_sdp.rtsp`.

## Modes and limits

`ParseOptions` selects the specification (`rfc8866` by default, or
`rfc4566_compat`) and the mode (`strict` by default, or `lenient`).

- `strict` requires CRLF line endings, exact field ordering, rejects duplicate
  fields and validates field syntax plus known-attribute syntax, value, scope
  and uniqueness, including cross-media `mid` uniqueness and `extmap` scope
  separation.
- `lenient` accepts LF or a missing final CRLF, blank and invalid lines,
  out-of-order or duplicate fields and malformed known attributes. Recoverable
  issues are recorded in `Document.diagnostics` and on the affected `Line`,
  while raw lines and unknown content remain available. Identical diagnostic
  entries (same code, line and span) are deduplicated.
- Lenient spacing handling is intentionally silent normalization for
  token-separated core fields (`o`, `c`, `m`, and similar) and tokenized known
  attributes (`group`, `ice-options`, `candidate`, `fingerprint`, `simulcast`,
  leading separators in `extmap`/`rtcp-fb`, and `rid`): recovered views are
  normalized without a `Diagnostic`, while `Line.raw` and `Attribute.value`
  keep the exact input bytes. `ExtmapAttribute.attributes` keeps bytes after
  the URI separator consistently with strict mode. Diagnostics remain
  reserved for structural or semantic errors; fixed-single-space attributes
  such as `rtpmap` and `fmtp` may still be rejected when spacing violates
  their grammar.
- Both modes require the core `v`, `o`, `s` and `t` field lines. In lenient
  mode, a present required line still satisfies this presence requirement when
  its value is malformed: the line and raw bytes are preserved with a
  diagnostic, and the structured model retains recovered values where
  representable (otherwise defaults or an omitted time entry). Session-only
  lines after the first `m=` are out-of-section `UnexpectedField` diagnostics
  and do not satisfy or modify session state. A recovered document may still
  require repair before `renderModel` accepts it.
- Resource limits are hard errors in both modes. Defaults are 64 KiB total
  input, 512 lines, 256 attributes, 32 media sections, 1024 bytes per field
  and 64 stored diagnostics; all are configurable through `Limits`.

## Ownership

- `Document` owns its parsed arrays and nested views through an internal arena.
  Call `deinit()` without an allocator.
- Parsed strings, spans and `Document.rawInput()` borrow the caller's input
  buffer, which must remain valid for the lifetime of the `Document`.
- `Document.render` and `renderModel` return caller-owned SDP bytes; free them
  with the allocator passed to the function.

## API

```zig
const sdp = @import("rivulet_sdp");

var document = try sdp.structured.parseWithOptions(allocator, input, .{
    .spec = .rfc8866,
    .mode = .strict,
});
defer document.deinit();

const raw = document.session.origin.value_span.slice(document.rawInput()).?;
_ = raw;
for (document.diagnostics) |diagnostic| {
    _ = diagnostic.code;
}

const normalized = try document.render(allocator);
defer allocator.free(normalized);
```

```zig
const sdp = @import("rivulet_sdp");

var remote = try sdp.webrtc.parseOffer(offer_bytes, allocator);
defer remote.deinit(allocator);

const answer = try sdp.webrtc.buildAnswer(allocator, &remote, .{
    .local_ice_ufrag = "local-ufrag",
    .local_ice_password = "local-ice-password",
    .local_fingerprint = fingerprint,
    .session_id = "1234567890",
    .role = .publish,
});
defer allocator.free(answer);
```

```zig
const session = try sdp.rtsp.parse(allocator, description_bytes);
defer session.deinit(allocator);
```

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
