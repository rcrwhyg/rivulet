const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const net = @import("rivulet-net");

pub const version = "0.4.0-phase4";
pub const flv = @import("flv.zig");
pub const http_flv = @import("http_flv.zig");
pub const mp4 = @import("mp4.zig");
pub const mpeg_ts = @import("mpeg_ts.zig");
pub const hls = @import("hls.zig");
pub const recording = @import("recording.zig");
pub const container_bridge = @import("container_bridge.zig");
pub const fuzz = @import("fuzz.zig");
pub const HttpFlvDelivery = @import("http_flv.zig").HttpFlvDelivery;
pub const TrackConfig = @import("http_flv.zig").TrackConfig;

comptime {
    _ = flv;
    _ = http_flv;
    _ = mp4;
    _ = mpeg_ts;
    _ = hls;
    _ = recording;
    _ = container_bridge;
    _ = fuzz;
    _ = HttpFlvDelivery;
    _ = TrackConfig;
}

test "formats exposes Phase 4 container and delivery cores" {
    try std.testing.expectEqualStrings("0.4.0-phase4", version);
    try std.testing.expectEqualStrings(media.version, "0.1.0-phase1");
    try std.testing.expectEqualStrings(net.version, "0.1.0-phase1");
    try std.testing.expect(flv.Tag != void);
    try std.testing.expect(HttpFlvDelivery != void);
    try std.testing.expect(mp4.Box != void);
    try std.testing.expect(mpeg_ts.Packet != void);
    try std.testing.expect(hls.MediaPlaylist != void);
    try std.testing.expect(recording.RecordingIndex != void);
    try std.testing.expect(container_bridge.CmafFrameWriter != void);
}
