const std = @import("std");
const rtsp = @import("rivulet_rtsp");
const message = rtsp.message;
const sdp = @import("sdp.zig");
const transport = rtsp.transport;
const interleaved = rtsp.interleaved;
const session_mod = @import("rivulet_rtsp_session");

pub const ConformanceError = message.RtspError || sdp.SdpError || std.mem.Allocator.Error || error{ WriteFailed, UnexpectedState, UnexpectedStatus, TestExpectedEqual };

const ExpectedStep = struct {
    method: message.Method,
    target: []const u8,
    transport: ?[]const u8 = null,
    needs_session: bool = false,
    expected_status: u16,
    expected_state: session_mod.SessionState,
};

fn runSequence(allocator: std.mem.Allocator, steps: []const ExpectedStep, max_channels: ?u8) ConformanceError!session_mod.SessionCore {
    var prng = std.Random.DefaultPrng.init(0x52545350);
    var core = session_mod.SessionCore.init(allocator, prng.random(), "rtsp://rivulet.local/live");
    core.transport_policy = .{ .allow_udp = true, .allow_tcp = true, .server_ports = .{ .rtp = 50000, .rtcp = 50001 }, .channel_base = max_channels orelse 0 };
    errdefer core.deinit();

    var cseq: u32 = 0;
    for (steps) |step| {
        cseq += 1;
        const session: ?[]const u8 = if (step.needs_session and core.sessionId().len != 0) core.sessionId() else null;
        const wire = try message.renderRequest(allocator, step.method, step.target, cseq, session, step.transport, null, "");
        defer allocator.free(wire);
        var request = try message.parseRequest(allocator, wire, 4096);
        defer request.deinit(allocator);
        var result = try core.handle(&request);
        defer result.deinit(allocator);
        if (result.status != step.expected_status) return error.UnexpectedStatus;
        if (result.state != step.expected_state) return error.UnexpectedState;
    }
    return core;
}

/// Canonical UDP playback conformance: DESCRIBE -> SETUP -> PLAY -> TEARDOWN.
pub fn udpPlaybackConformance(allocator: std.mem.Allocator) ConformanceError!void {
    const steps = [_]ExpectedStep{
        .{ .method = .OPTIONS, .target = "*", .expected_status = 200, .expected_state = .idle },
        .{ .method = .DESCRIBE, .target = "/live/camera", .expected_status = 200, .expected_state = .described },
        .{ .method = .SETUP, .target = "/live/camera/streamid=0", .transport = "RTP/AVP/UDP;unicast;client_port=40000-40001", .expected_status = 200, .expected_state = .setup },
        .{ .method = .PLAY, .target = "/live/camera", .needs_session = true, .expected_status = 200, .expected_state = .playing },
        .{ .method = .TEARDOWN, .target = "/live/camera", .needs_session = true, .expected_status = 200, .expected_state = .closed },
    };
    var core = try runSequence(allocator, &steps, null);
    defer core.deinit();
    const terms = core.negotiated_transport orelse return error.UnexpectedState;
    try std.testing.expectEqual(transport.Protocol.rtp_avp_udp, terms.protocol);
    try std.testing.expectEqual(@as(u16, 40000), terms.client_ports.?.rtp);
    try std.testing.expectEqual(@as(u16, 50001), terms.server_ports.?.rtcp);
}

/// Canonical TCP interleaved playback conformance.
pub fn tcpInterleavedConformance(allocator: std.mem.Allocator) ConformanceError!void {
    const steps = [_]ExpectedStep{
        .{ .method = .DESCRIBE, .target = "/live/camera", .expected_status = 200, .expected_state = .described },
        .{ .method = .SETUP, .target = "/live/camera/streamid=0", .transport = "RTP/AVP/TCP;unicast;interleaved=0-1", .expected_status = 200, .expected_state = .setup },
        .{ .method = .PLAY, .target = "/live/camera", .needs_session = true, .expected_status = 200, .expected_state = .playing },
        .{ .method = .PAUSE, .target = "/live/camera", .needs_session = true, .expected_status = 200, .expected_state = .paused },
        .{ .method = .TEARDOWN, .target = "/live/camera", .needs_session = true, .expected_status = 200, .expected_state = .closed },
    };
    var core = try runSequence(allocator, &steps, null);
    defer core.deinit();
    if (core.negotiated_transport.?.interleaved.?.rtp != 0) return error.UnexpectedState;
}

/// Ensures invalid order and session mismatch are stable protocol failures.
pub fn invalidOrderConformance(allocator: std.mem.Allocator) ConformanceError!void {
    var prng = std.Random.DefaultPrng.init(0x1234);
    var core = session_mod.SessionCore.init(allocator, prng.random(), "rtsp://rivulet.local/live");
    defer core.deinit();
    const wire = try message.renderRequest(allocator, .PLAY, "/live/camera", 1, "not-established", null, null, "");
    defer allocator.free(wire);
    var request = try message.parseRequest(allocator, wire, 4096);
    defer request.deinit(allocator);
    var result = try core.handle(&request);
    defer result.deinit(allocator);
    if (result.status != 455) return error.UnexpectedStatus;
}

test "RTSP UDP and TCP wire sequences conform to the Phase 3 state machine" {
    const allocator = std.testing.allocator;
    try udpPlaybackConformance(allocator);
    try tcpInterleavedConformance(allocator);
    try invalidOrderConformance(allocator);
}
