const std = @import("std");
const core = @import("rivulet-core");
const net = @import("rivulet-net");
const pipeline_mod = @import("pipeline.zig");
const frame_mod = @import("frame.zig");
const track_mod = @import("track.zig");

const Consumer = pipeline_mod.Consumer;
const CountingConsumer = struct {
    frames: usize = 0,

    fn consumer(self: *CountingConsumer) Consumer {
        return .{
            .id = 1,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = accepts,
                .onFrame = consume,
            },
        };
    }

    fn accepts(_: *anyopaque, _: *const track_mod.Track) bool {
        return true;
    }

    fn consume(pointer: *anyopaque, _: *const frame_mod.Frame) core.Error!void {
        const self: *CountingConsumer = @ptrCast(@alignCast(pointer));
        self.frames += 1;
    }
};

test "1000 mock stream sessions publish and drain without leaks" {
    const allocator = std.testing.allocator;
    const session_count = 1000;
    const frames_per_session = 3;
    var streams = try allocator.alloc(pipeline_mod.MediaStream, session_count);
    defer allocator.free(streams);

    var initialized: usize = 0;
    defer {
        for (streams[0..initialized]) |*stream| stream.deinit();
    }

    var prng = std.Random.DefaultPrng.init(0x524956554c4554);
    const id = core.StableId.generate(prng.random());
    const key: pipeline_mod.StreamKey = .{ .tenant = "test", .namespace = "live", .stream_id = "stress" };

    for (streams) |*stream| {
        stream.* = try pipeline_mod.MediaStream.init(allocator, key, id, .{
            .ring_capacity = 8,
            .gop_capacity = 8,
            .max_consumers = 1,
            .timescale = 90_000,
        });
        initialized += 1;
        try stream.addTrack(track_mod.Track.init(1, .video, .h264, .annexb_elementary, 90_000));
        try stream.makeReady();

        var counting: CountingConsumer = .{};
        var consumer = counting.consumer();
        try stream.producer.subscribe(&consumer);

        var sequence: u64 = 1;
        while (sequence <= frames_per_session) : (sequence += 1) {
            const payload = try net.Packet.allocate(allocator, 16);
            defer payload.release();
            @memset(payload.bytes(), @intCast(sequence & 0xff));
            const frame: frame_mod.Frame = .{
                .track_id = 1,
                .sequence = sequence,
                .presentation = .{ .ticks = sequence * 3_000, .clock_rate = 90_000 },
                .duration_ticks = 3_000,
                .wallclock_ns = sequence * 33 * std.time.ns_per_ms,
                .flags = .{ .keyframe = sequence == 1 },
                .payload = payload,
            };
            try stream.publish(frame);
        }

        try std.testing.expectEqual(frames_per_session, counting.frames);
        try std.testing.expectEqual(@as(usize, frames_per_session), stream.ring.len());
        try std.testing.expectEqual(@as(usize, frames_per_session), stream.gop_cache.len());
    }

    try std.testing.expectEqual(@as(usize, session_count), initialized);
}
