const std = @import("std");
const net = @import("rivulet-net");
const track_mod = @import("track.zig");
const clock_mod = @import("clock.zig");

pub const Packet = net.Packet;
pub const Timestamp = clock_mod.Timestamp;
pub const Track = track_mod.Track;

pub const FrameFlags = packed struct(u16) {
    keyframe: bool = false,
    dropped: bool = false,
    discontinuity: bool = false,
    ends_access_unit: bool = true,
    recoverable: bool = true,
    _: u11 = 0,
};

/// A frame is a borrowed payload view with explicit presentation metadata.
///
/// Ownership contract:
/// * A callee may retain a frame with `retain`.
/// * A producer/pipeline temporarily retains before invoking each consumer.
/// * Every retain call must be balanced by exactly one release call.
pub const Frame = struct {
    track_id: u16,
    sequence: u64,
    presentation: Timestamp,
    duration_ticks: u64,
    wallclock_ns: u64,
    flags: FrameFlags,
    payload: Packet,

    pub fn retain(self: *const Frame) void {
        self.payload.retain();
    }

    pub fn release(self: *const Frame) void {
        self.payload.release();
    }

    pub fn bytes(self: *const Frame) []u8 {
        return self.payload.bytes();
    }

    pub fn endPresentation(self: *const Frame) Timestamp {
        return .{
            .ticks = std.math.add(u64, self.presentation.ticks, self.duration_ticks) catch
                std.math.maxInt(u64),
            .clock_rate = self.presentation.clock_rate,
        };
    }
};

test "frame ownership and end timestamps are explicit" {
    var payload = try Packet.allocate(std.testing.allocator, 5);
    defer payload.release();
    @memcpy(payload.bytes(), "frame");

    var frame: Frame = .{
        .track_id = 1,
        .sequence = 7,
        .presentation = .{ .ticks = 45_000, .clock_rate = 90_000 },
        .duration_ticks = 3_000,
        .wallclock_ns = 1,
        .flags = .{ .keyframe = true },
        .payload = payload,
    };
    var retained = frame;
    retained.retain();
    defer retained.release();
    try std.testing.expectEqual(@as(u32, 2), frame.payload.buffer.referenceCount());
    try std.testing.expectEqualStrings("frame", frame.bytes());
    try std.testing.expectEqual(@as(u64, 48_000), frame.endPresentation().ticks);
}
