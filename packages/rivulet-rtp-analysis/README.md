# rivulet_rtp_analysis

`rivulet-rtp-analysis` is a standalone pure-Zig, sans-I/O stateful RTP/RTCP
control package. It depends only on the Zig standard library and the approved
`rivulet-rtcp` wire codec.

## Scope

- RTCP sender/receiver report scheduling with deterministic NTP timestamps;
- bandwidth control driven by RTCP REMB and TWCC summaries;
- keyframe request throttling with PLI/FIR fallback from RTCP feedback;
- bounded RTX request suppression;
- bounded sequence-aware state owners with no sockets, timers or event loop.

Wire codecs live in `rivulet-rtp` (header extensions and RTX) and
`rivulet-rtcp` (feedback and TWCC). Stateful controllers own only bounded
bookkeeping; callers retain network, media pipeline, configuration, metrics and
product responsibilities.

## Dependency status

`rivulet-rtp-analysis` is at development version `0.0.0-dev`. Its manifest uses
the canonical workspace path `../rivulet-rtcp`, which is accepted only by the
development dependency audit. The release audit rejects all `.path`
dependencies; a formal release requires an approved immutable URL plus fixed
Zig package hash for `rivulet-rtcp`. No tag or release exists.

## API

```zig
const analysis = @import("rivulet_rtp_analysis");

var scheduler = try analysis.rtcp_schedule.Scheduler.init(.{});
scheduler.start(unix_ns);
const due = scheduler.poll(now_us);
```

## Version and licensing

This package is in the `0.0.0-dev` development state and is not published.
Rivulet package versions remain in the `0.x.y` line. The package is licensed
under `Apache-2.0 OR MIT`.
