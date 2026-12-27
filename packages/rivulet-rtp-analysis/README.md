# rivulet_rtp_analysis

`rivulet-rtp-analysis` is a standalone pure-Zig, sans-I/O RTP/RTCP analysis
package. It depends only on the Zig standard library and the approved
`rivulet-rtp` packet codec.

## Scope

- RFC 4585/5104 RTCP feedback codecs for Generic NACK, PLI, FIR and REMB;
- RFC 5285 one-byte and two-byte RTP header extensions and extension maps;
- RFC 8888 TWCC feedback parsing, run-length encoding and bandwidth control;
- RTCP sender/receiver report scheduling with deterministic NTP timestamps;
- keyframe request throttling with PLI/FIR fallback;
- bounded RTX request suppression and RFC 4588 RTX encapsulation/decapsulation;
- bounded sequence-aware state owners with no sockets, timers or event loop.

Parsed feedback and extension data borrow caller-owned wire buffers. Stateful
controllers own only bounded bookkeeping; callers retain network, media
pipeline, configuration, metrics and product responsibilities.

## Dependency status

`rivulet-rtp-analysis` is at development version `0.0.0-dev`. Its manifest uses
the canonical workspace path `../rivulet-rtp`, which is accepted only by the
development dependency audit. The release audit rejects all `.path`
dependencies; a formal release requires an approved immutable URL plus fixed
Zig package hash for `rivulet-rtp`. No tag or release exists.

## API

```zig
const analysis = @import("rivulet_rtp_analysis");

const feedback = try analysis.rtcp_feedback.encodePli(
    allocator,
    sender_ssrc,
    media_ssrc,
);
defer allocator.free(feedback);
```

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
