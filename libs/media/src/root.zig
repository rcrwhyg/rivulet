const std = @import("std");
const core = @import("rivulet-core");

pub const version = "0.1.0-phase1";
pub const Clock = @import("clock.zig").MediaClock;
pub const Frame = @import("frame.zig").Frame;
pub const FrameFlags = @import("frame.zig").FrameFlags;
pub const GopCache = @import("gop_cache.zig").GopCache;
pub const MediaStream = @import("pipeline.zig").MediaStream;
pub const Pipeline = @import("pipeline.zig").Producer;
pub const Consumer = @import("pipeline.zig").Consumer;
pub const StreamKey = @import("pipeline.zig").StreamKey;
pub const StreamState = @import("pipeline.zig").StreamState;
pub const RingBuffer = @import("ring_buffer.zig").RingBuffer;
pub const Codec = @import("track.zig").Codec;
pub const PayloadFormat = @import("track.zig").PayloadFormat;
pub const Timestamp = @import("clock.zig").Timestamp;
pub const Track = @import("track.zig").Track;
pub const TrackKind = @import("track.zig").TrackKind;

comptime {
    // Keep stress coverage linked into module tests.
    _ = @import("stress_test.zig");
    _ = Clock;
    _ = Frame;
    _ = FrameFlags;
    _ = GopCache;
    _ = MediaStream;
    _ = Pipeline;
    _ = Consumer;
    _ = StreamKey;
    _ = StreamState;
    _ = RingBuffer;
    _ = Codec;
    _ = PayloadFormat;
    _ = Timestamp;
    _ = Track;
    _ = TrackKind;
}

test "media module version follows core phase policy" {
    try std.testing.expectEqualStrings(core.version, version);
}
