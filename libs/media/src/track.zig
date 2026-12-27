const std = @import("std");

pub const TrackKind = enum(u8) {
    video,
    audio,
    data,
    metadata,
};

pub const Codec = enum(u8) {
    unknown,
    h264,
    h265,
    av1,
    vp8,
    vp9,
    aac,
    opus,
    pcm_s16le,
};

/// A payload format names the packetization/container mapping used by an
/// adapter. Media core never parses codec-specific payload bytes.
pub const PayloadFormat = enum(u8) {
    unknown,
    rtp_h264,
    rtp_h265,
    rtp_opus,
    rtp_aac,
    flv_tag,
    annexb_elementary,
    samples,
};

pub const Track = struct {
    id: u16,
    kind: TrackKind,
    codec: Codec,
    payload_format: PayloadFormat,
    clock_rate: u32,
    enabled: bool = true,

    pub fn init(id: u16, kind: TrackKind, codec: Codec, payload_format: PayloadFormat, clock_rate: u32) Track {
        std.debug.assert(clock_rate != 0);
        return .{
            .id = id,
            .kind = kind,
            .codec = codec,
            .payload_format = payload_format,
            .clock_rate = clock_rate,
        };
    }

    pub fn expectsKeyframes(self: *const Track) bool {
        return self.kind == .video;
    }
};

test "track model preserves explicit codec and clock metadata" {
    const video = Track.init(1, .video, .h264, .annexb_elementary, 90_000);
    try std.testing.expect(video.expectsKeyframes());
    try std.testing.expectEqual(Codec.h264, video.codec);
    try std.testing.expectEqual(@as(u32, 90_000), video.clock_rate);

    const audio = Track.init(2, .audio, .opus, .rtp_opus, 48_000);
    try std.testing.expect(!audio.expectsKeyframes());
}
