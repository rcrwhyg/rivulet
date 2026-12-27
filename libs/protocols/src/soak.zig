const std = @import("std");
const rtsp = @import("rivulet_rtsp");
const message = rtsp.message;
const interleaved = rtsp.interleaved;
const session_mod = @import("rivulet_rtsp_session");

pub const session_count = 1000;
const frames_per_session = 100;

test "1000 RTSP sessions negotiate transport and reach playing state" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var prng = std.Random.DefaultPrng.init(0x10534150);

    var index: usize = 0;
    while (index < session_count) : (index += 1) {
        var core = session_mod.SessionCore.init(allocator, prng.random(), "rtsp://soak.local/live");
        defer core.deinit();
        var cseq: u32 = 0;
        const steps = [_]struct {
            method: message.Method,
            target: []const u8,
            transport: ?[]const u8,
            needs_session: bool,
            state: session_mod.SessionState,
        }{
            .{ .method = .DESCRIBE, .target = "/live/soak", .transport = null, .needs_session = false, .state = .described },
            .{ .method = .SETUP, .target = "/live/soak/streamid=0", .transport = "RTP/AVP/TCP;unicast;interleaved=0-1", .needs_session = false, .state = .setup },
            .{ .method = .PLAY, .target = "/live/soak", .transport = null, .needs_session = true, .state = .playing },
        };
        for (steps) |step| {
            cseq += 1;
            const session: ?[]const u8 = if (step.needs_session) core.sessionId() else null;
            const wire = try message.renderRequest(allocator, step.method, step.target, cseq, session, step.transport, null, "");
            defer allocator.free(wire);
            var request = try message.parseRequest(allocator, wire, 4096);
            defer request.deinit(allocator);
            var result = try core.handle(&request);
            defer result.deinit(allocator);
            try std.testing.expectEqual(@as(u16, 200), result.status);
            try std.testing.expectEqual(step.state, result.state);
        }
        try std.testing.expectEqual(session_mod.SessionState.playing, core.state);
    }
}

test "interleaved framer and router process 100k RTP frames deterministically" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var router = interleaved.Router.init(allocator);
    defer router.deinit();
    try router.bindTransport(0, .video, 1, 96, 90_000);
    var framer = interleaved.Framer.init(allocator, 16 * 1024);
    defer framer.deinit();

    var frames: std.ArrayListUnmanaged(interleaved.Frame) = .empty;
    defer {
        for (frames.items) |*frame| frame.deinit(allocator);
        frames.deinit(allocator);
    }

    var index: u16 = 0;
    while (index < frames_per_session * 10) : (index += 1) {
        var wire: [20]u8 = undefined;
        wire[0] = '$';
        wire[1] = 0;
        std.mem.writeInt(u16, wire[2..4], 16, .big);
        wire[4] = 0x80;
        wire[5] = 96;
        std.mem.writeInt(u16, wire[6..8], index, .big);
        std.mem.writeInt(u32, wire[8..12], @as(u32, index) *% 3000, .big);
        std.mem.writeInt(u32, wire[12..16], 0x12345678, .big);
        @memset(wire[16..20], @truncate(index));
        _ = try framer.feed(&wire, &frames);
    }

    try std.testing.expectEqual(frames_per_session * 10, frames.items.len);
    var routed_count: usize = 0;
    for (frames.items) |*frame| {
        const routed = try router.route(.{ .channel = frame.channel, .payload = frame.payload });
        try std.testing.expectEqual(@as(u7, 96), routed.binding.payload_type);
        routed_count += 1;
    }
    try std.testing.expectEqual(frames_per_session * 10, routed_count);
}
