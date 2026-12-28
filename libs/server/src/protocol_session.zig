const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const rtsp = @import("rivulet_rtsp");
const registry_mod = @import("registry.zig");

pub const BindingError = rtsp.session.SessionError || registry_mod.PolicyHookError || core.Error || error{
    UnexpectedState,
    InvalidRequest,
};

/// Composes a sans-I/O RTSP session state machine with the Rivulet registry.
///
/// The adapter owns lifecycle mapping only. It does not own sockets and does not
/// parse codec payloads. SETUP performs policy preflight before the protocol
/// state changes; successful SETUP opens a registry consumer session, PLAY
/// promotes it to live, and TEARDOWN closes it.
pub const RtspRegistryBinding = struct {
    allocator: std.mem.Allocator,
    core: *rtsp.session.SessionCore,
    registry: *registry_mod.Registry,
    stream_id: core.StableId,
    registry_session_id: ?core.StableId = null,
    registry_session_open: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        core: *rtsp.session.SessionCore,
        registry: *registry_mod.Registry,
        stream_id: core.StableId,
    ) RtspRegistryBinding {
        return .{
            .allocator = allocator,
            .core = core,
            .registry = registry,
            .stream_id = stream_id,
        };
    }

    pub fn handleRequest(self: *RtspRegistryBinding, request: *const rtsp.message.Request) BindingError!rtsp.session.HandleResult {
        const result: BindingError!rtsp.session.HandleResult = switch (request.method) {
            .SETUP => try self.setup(request),
            .PLAY => try self.play(request),
            .PAUSE => try self.pause(request),
            .TEARDOWN => try self.teardown(request),
            else => try self.core.handle(request),
        };
        return result;
    }

    fn setup(self: *RtspRegistryBinding, request: *const rtsp.message.Request) BindingError!rtsp.session.HandleResult {
        try self.registry.authorizeSession(.{
            .stream_id = self.stream_id,
            .role = .consumer,
            .protocol = .rtsp,
        }, logicalNow());
        const result = try self.core.handle(request);
        if (result.status / 100 != 2) return result;
        if (self.registry_session_open) return result;

        const terms = self.core.negotiated_transport orelse return error.UnexpectedState;
        const session = try self.registry.openSession(.{
            .stream_id = self.stream_id,
            .role = .consumer,
            .protocol = .rtsp,
        }, logicalNow());
        self.registry_session_id = session.id;
        self.registry_session_open = true;
        const media_kind: media.TrackKind = if (std.mem.indexOf(u8, request.target, "streamid=1") != null or
            std.mem.indexOf(u8, request.target, "audio") != null) .audio else .video;
        const channel = terms.interleaved orelse return error.UnexpectedState;
        const payload_type: u7 = if (media_kind == .audio) 97 else 96;
        _ = try self.registry.bindTransportMetadata(
            session.id,
            media_kind,
            @intCast(channel.rtp),
            payload_type,
            null,
            logicalNow(),
        );
        return result;
    }

    fn play(self: *RtspRegistryBinding, request: *const rtsp.message.Request) BindingError!rtsp.session.HandleResult {
        const result = try self.core.handle(request);
        if (result.status / 100 != 2) return result;
        const registry_session = self.registrySession() orelse return error.UnexpectedState;
        try self.registry.setSessionState(registry_session.id, .live, logicalNow());
        return result;
    }

    fn pause(self: *RtspRegistryBinding, request: *const rtsp.message.Request) BindingError!rtsp.session.HandleResult {
        const result = try self.core.handle(request);
        if (result.status / 100 != 2) return result;
        const registry_session = self.registrySession() orelse return error.UnexpectedState;
        try self.registry.setSessionState(registry_session.id, .ready, logicalNow());
        return result;
    }

    fn teardown(self: *RtspRegistryBinding, request: *const rtsp.message.Request) BindingError!rtsp.session.HandleResult {
        const result = try self.core.handle(request);
        if (result.status / 100 != 2) return result;
        if (self.registry_session_open) {
            const registry_session = self.registrySession() orelse return error.UnexpectedState;
            try self.registry.closeSession(registry_session.id, logicalNow());
            self.registry_session_open = false;
            self.registry_session_id = null;
        }
        return result;
    }

    fn registrySession(self: *const RtspRegistryBinding) ?*const registry_mod.SessionRecord {
        const id = self.registry_session_id orelse return null;
        return self.registry.sessionById(id);
    }
};

fn logicalNow() u64 {
    // Registry binding is deterministic and sans-I/O. A runner can later inject
    // its monotonic clock by extending this adapter.
    return 0;
}

fn renderRequest(
    allocator: std.mem.Allocator,
    method: rtsp.message.Method,
    target: []const u8,
    cseq: u32,
    session: ?[]const u8,
    transport: ?[]const u8,
) std.mem.Allocator.Error![]u8 {
    return rtsp.message.renderRequest(allocator, method, target, cseq, session, transport, null, "");
}

test "RTSP session binding maps lifecycle and transport metadata to registry" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var prng = std.Random.DefaultPrng.init(0x52545350);
    var registry = registry_mod.Registry.init(allocator, 8, 8, 4, prng.random(), undefined);
    defer registry.deinit();
    const key: media.StreamKey = .{ .tenant = "tenant", .namespace = "live", .stream_id = "camera" };
    const tracks = [_]registry_mod.TrackInput{
        .{ .id = "v0", .kind = .video, .codec = .h264, .clock_rate = 90_000, .payload_format = "rtp-h264" },
        .{ .id = "a0", .kind = .audio, .codec = .aac, .clock_rate = 48_000, .payload_format = "rtp-aac" },
    };
    const stream = try registry.createStream(.{ .key = key, .tracks = &tracks }, 0);

    const core = try allocator.create(rtsp.session.SessionCore);
    core.* = rtsp.session.SessionCore.init(allocator, prng.random(), "rtsp://rivulet.local/live");
    defer {
        core.deinit();
        allocator.destroy(core);
    }
    var binding = RtspRegistryBinding.init(allocator, core, &registry, stream.id);

    const sequence = [_]struct {
        method: rtsp.message.Method,
        target: []const u8,
        transport: ?[]const u8,
        needs_session: bool,
        expected_state: rtsp.session.SessionState,
    }{
        .{ .method = .DESCRIBE, .target = "/live/camera", .transport = null, .needs_session = false, .expected_state = .described },
        .{ .method = .SETUP, .target = "/live/camera/streamid=0", .transport = "RTP/AVP/TCP;unicast;interleaved=0-1", .needs_session = false, .expected_state = .setup },
        .{ .method = .PLAY, .target = "/live/camera", .transport = null, .needs_session = true, .expected_state = .playing },
        .{ .method = .PAUSE, .target = "/live/camera", .transport = null, .needs_session = true, .expected_state = .paused },
        .{ .method = .TEARDOWN, .target = "/live/camera", .transport = null, .needs_session = true, .expected_state = .closed },
    };
    var cseq: u32 = 0;
    for (sequence) |step| {
        cseq += 1;
        const session: ?[]const u8 = if (step.needs_session) core.sessionId() else null;
        const wire = try renderRequest(allocator, step.method, step.target, cseq, session, step.transport);
        defer allocator.free(wire);
        var request = try rtsp.message.parseRequest(allocator, wire, 4096);
        defer request.deinit(allocator);
        var result = try binding.handleRequest(&request);
        defer result.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), result.status);
        try std.testing.expectEqual(step.expected_state, result.state);
        if (step.method == .SETUP) {
            try std.testing.expect(binding.registry_session_open);
            const registry_session = binding.registrySession().?;
            try std.testing.expectEqual(registry_mod.SessionState.ready, registry_session.state);
            const stored_stream = registry.streamById(stream.id).?;
            const video = stored_stream.trackById("v0").?;
            try std.testing.expectEqual(@as(?u8, 0), video.rtp_channel);
            try std.testing.expectEqual(@as(?u7, 96), video.rtp_payload_type);
        } else if (step.method == .PLAY) {
            const registry_session = binding.registrySession().?;
            try std.testing.expectEqual(registry_mod.SessionState.live, registry_session.state);
        } else if (step.method == .PAUSE) {
            const registry_session = binding.registrySession().?;
            try std.testing.expectEqual(registry_mod.SessionState.ready, registry_session.state);
        }
    }
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    try std.testing.expect(!binding.registry_session_open);
}

test "RTSP setup policy preflight happens before protocol mutation" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var prng = std.Random.DefaultPrng.init(7);
    var registry = registry_mod.Registry.init(allocator, 8, 8, 4, prng.random(), undefined);
    defer registry.deinit();
    const key: media.StreamKey = .{ .tenant = "tenant", .namespace = "live", .stream_id = "camera" };
    const stream = try registry.createStream(.{ .key = key }, 0);

    const Context = struct {
        fn hook(_: *anyopaque, request: *const registry_mod.PolicyRequest) registry_mod.PolicyDecision {
            return if (request.action == .play_session) .deny else .allow;
        }
    };
    registry.policy_context = @ptrCast(&registry);
    registry.policy_hook = Context.hook;

    const core = try allocator.create(rtsp.session.SessionCore);
    core.* = rtsp.session.SessionCore.init(allocator, prng.random(), "rtsp://rivulet.local/live");
    defer {
        core.deinit();
        allocator.destroy(core);
    }
    var binding = RtspRegistryBinding.init(allocator, core, &registry, stream.id);
    const wire = try renderRequest(allocator, .SETUP, "/live/camera/streamid=0", 1, null, "RTP/AVP/TCP;unicast;interleaved=0-1");
    defer allocator.free(wire);
    var request = try rtsp.message.parseRequest(allocator, wire, 4096);
    defer request.deinit(allocator);
    try std.testing.expectError(error.PolicyDenied, binding.handleRequest(&request));
    try std.testing.expectEqual(rtsp.session.SessionState.idle, core.state);
    try std.testing.expect(core.negotiated_transport == null);
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
}
