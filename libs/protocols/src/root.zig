const std = @import("std");

pub const version = "0.3.0";
pub const bridge = @import("bridge.zig");
pub const codec_conformance = @import("codec_conformance.zig");
pub const conformance = @import("rtsp/conformance.zig");
pub const gb28181 = @import("gb28181/media.zig");
pub const rtmp_media = @import("rtmp/media.zig");

comptime {
    _ = bridge;
    _ = codec_conformance;
    _ = conformance;
    _ = gb28181;
    _ = rtmp_media;
}

test {
    _ = @import("fuzz.zig");
    _ = @import("soak.zig");
}

test "protocol adapters expose product media bridges" {
    try std.testing.expectEqualStrings("0.3.0", version);
    try std.testing.expect(bridge.RtmpProducerBridge != void);
    try std.testing.expect(bridge.RtpProducerBridge != void);
    try std.testing.expect(rtmp_media.Demuxer != void);
    try std.testing.expect(gb28181.PsDemuxer != void);
    try std.testing.expect(gb28181.RtpReceiver != void);
    try std.testing.expect(gb28181.MediaBridge != void);
    try std.testing.expect(@TypeOf(conformance.udpPlaybackConformance) != void);
    try std.testing.expect(@TypeOf(codec_conformance.parseAvcDecoderRecord) != void);
    try std.testing.expect(@TypeOf(codec_conformance.parseAacAudioSpecificConfig) != void);
}
