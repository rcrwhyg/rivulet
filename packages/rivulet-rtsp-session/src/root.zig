const std = @import("std");
const rtsp = @import("rivulet_rtsp");
const sdp = @import("rivulet_sdp");
const message = rtsp.message;
const transport_mod = rtsp.transport;
const interleaved = rtsp.interleaved;
const Method = message.Method;
const Request = message.Request;

pub const SessionState = enum(u8) {
    idle,
    described,
    setup,
    playing,
    paused,
    closed,

    pub fn label(self: SessionState) []const u8 {
        return @tagName(self);
    }
};

pub const SessionError = message.RtspError || sdp.SdpError ||
    std.mem.Allocator.Error || error{WriteFailed};
pub const SessionTransport = transport_mod.Negotiated;
pub const TransportPolicy = transport_mod.Policy;
pub const MediaRouter = interleaved.Router;

pub const HandleResult = struct {
    status: u16,
    response: []u8,
    state: SessionState,
    closed: bool,

    pub fn deinit(self: *HandleResult, allocator: std.mem.Allocator) void {
        allocator.free(self.response);
        self.* = undefined;
    }
};

/// Server-side RTSP session state machine.
///
/// It maps standard RTSP methods to explicit state transitions and emits wire
/// responses. It does not create RTP transports, parse codec payloads, or touch
/// Rivulet media streams; adapters will bind those capabilities in the next
/// Phase 3 milestone.
pub const SessionCore = struct {
    allocator: std.mem.Allocator,
    random: std.Random,
    state: SessionState = .idle,
    session_id: [32]u8 = @splat(0),
    session_id_len: u8 = 0,
    last_cseq: u32 = 0,
    transport: []u8 = &.{},
    negotiated_transport: ?transport_mod.Negotiated = null,
    transport_policy: TransportPolicy = .{},
    router: ?*MediaRouter = null,
    control_base: []const u8 = "rtsp://rivulet.local/live",

    pub fn init(
        allocator: std.mem.Allocator,
        random: std.Random,
        control_base: []const u8,
    ) SessionCore {
        std.debug.assert(control_base.len != 0);
        return .{
            .allocator = allocator,
            .random = random,
            .control_base = control_base,
        };
    }

    pub fn deinit(self: *SessionCore) void {
        if (self.transport.len != 0) self.allocator.free(self.transport);
        if (self.router) |router| {
            router.deinit();
            self.allocator.destroy(router);
        }
        self.* = undefined;
    }

    pub fn sessionId(self: *const SessionCore) []const u8 {
        return self.session_id[0..self.session_id_len];
    }

    pub fn handle(self: *SessionCore, request: *const Request) SessionError!HandleResult {
        if (request.cseq() == 0 or request.cseq() == self.last_cseq) {
            return self.errorResponse(
                request.cseq(),
                400,
                "Bad Request",
                "missing or duplicate CSeq",
            );
        }
        const result: SessionError!HandleResult = switch (request.method) {
            .OPTIONS => self.options(request),
            .DESCRIBE => self.describe(request),
            .SETUP => self.setup(request),
            .PLAY => self.play(request),
            .PAUSE => self.pause(request),
            .TEARDOWN => self.teardown(request),
            else => self.errorResponse(
                request.cseq(),
                501,
                "Not Implemented",
                "method not enabled in Phase 3 core",
            ),
        };
        return result;
    }

    fn options(self: *SessionCore, request: *const Request) SessionError!HandleResult {
        const wire = try message.renderResponse(
            self.allocator,
            200,
            "OK",
            request.cseq(),
            null,
            null,
            null,
            "",
        );
        return .{ .status = 200, .response = wire, .state = self.state, .closed = false };
    }

    fn describe(self: *SessionCore, request: *const Request) SessionError!HandleResult {
        if (self.state == .closed) {
            return self.errorResponse(
                request.cseq(),
                454,
                "Session Not Found",
                "session is closed",
            );
        }
        const media = [_]sdp.rtsp.MediaDescription{
            .{
                .kind = .video,
                .port = 0,
                .payload_type = 96,
                .control = "streamid=0",
                .rtp_map = .{ .payload_type = 96, .codec = "H264", .clock_rate = 90_000 },
            },
            .{
                .kind = .audio,
                .port = 0,
                .payload_type = 97,
                .control = "streamid=1",
                .rtp_map = .{
                    .payload_type = 97,
                    .codec = "MPEG4-GENERIC",
                    .clock_rate = 48_000,
                    .encoding_parameters = "2",
                },
            },
        };
        const body = try sdp.rtsp.build(self.allocator, .{
            .origin_session_id = if (self.session_id_len == 0) "rivulet" else self.sessionId(),
            .origin_address = "0.0.0.0",
            .session_name = "Rivulet RTSP",
            .media = &media,
        });
        defer self.allocator.free(body);
        const wire = try message.renderResponse(
            self.allocator,
            200,
            "OK",
            request.cseq(),
            null,
            null,
            "application/sdp",
            body,
        );
        self.state = .described;
        self.last_cseq = request.cseq();
        return .{ .status = 200, .response = wire, .state = self.state, .closed = false };
    }

    fn setup(self: *SessionCore, request: *const Request) SessionError!HandleResult {
        if (self.state == .closed) {
            return self.errorResponse(
                request.cseq(),
                454,
                "Session Not Found",
                "session is closed",
            );
        }
        const transport_header = request.header("Transport") orelse
            return self.errorResponse(
                request.cseq(),
                461,
                "Unsupported Transport",
                "Transport header required",
            );
        const offer = transport_mod.Offer.parse(transport_header) catch |err| switch (err) {
            error.UnsupportedTransport => return self.errorResponse(
                request.cseq(),
                461,
                "Unsupported Transport",
                "only RTP/AVP transports are enabled",
            ),
            else => return self.errorResponse(
                request.cseq(),
                400,
                "Bad Request",
                "invalid Transport header",
            ),
        };
        const audio_track = std.mem.indexOf(u8, request.target, "streamid=1") != null or
            std.mem.indexOf(u8, request.target, "audio") != null;
        var policy = self.transport_policy;
        policy.channel_base = if (audio_track) 2 else 0;
        const negotiated = transport_mod.negotiate(offer, policy) catch |err| switch (err) {
            error.ProtocolDenied => return self.errorResponse(
                request.cseq(),
                461,
                "Unsupported Transport",
                "transport is denied by policy",
            ),
            error.ServerPortsUnavailable => return self.errorResponse(
                request.cseq(),
                461,
                "Unsupported Transport",
                "no UDP server ports configured",
            ),
            error.MissingClientPorts => return self.errorResponse(
                request.cseq(),
                461,
                "Unsupported Transport",
                "client ports are required",
            ),
            error.InvalidChannelPair => return self.errorResponse(
                request.cseq(),
                400,
                "Bad Request",
                "invalid interleaved channel pair",
            ),
            error.InvalidPort, error.InvalidPortPair => return self.errorResponse(
                request.cseq(),
                400,
                "Bad Request",
                "invalid transport ports",
            ),
            else => return self.errorResponse(
                request.cseq(),
                400,
                "Bad Request",
                "invalid transport negotiation",
            ),
        };
        if (self.session_id_len == 0) {
            self.random.bytes(self.session_id[0..16]);
            var hex: [32]u8 = undefined;
            const digits = "0123456789abcdef";
            for (self.session_id[0..16], 0..) |byte, index| {
                hex[index * 2] = digits[byte >> 4];
                hex[index * 2 + 1] = digits[byte & 0x0f];
            }
            @memcpy(self.session_id[0..32], &hex);
            self.session_id_len = 32;
        }
        if (self.negotiated_transport) |existing| {
            if (existing.interleaved) |existing_channels| {
                if (negotiated.interleaved) |channels| {
                    if (existing_channels.rtp == channels.rtp) {
                        return self.errorResponse(
                            request.cseq(),
                            400,
                            "Bad Request",
                            "interleaved channels already in use",
                        );
                    }
                }
            }
        }
        const owned_transport = try self.allocator.dupe(u8, negotiated.responseSlice());
        errdefer self.allocator.free(owned_transport);
        const wire = try message.renderResponse(
            self.allocator,
            200,
            "OK",
            request.cseq(),
            self.sessionId(),
            negotiated.responseSlice(),
            null,
            "",
        );
        defer self.allocator.free(wire);
        if (self.router) |router| {
            const channel: u8 = @intCast(negotiated.interleaved.?.rtp);
            const media_kind: interleaved.MediaKind = if (audio_track)
                .audio
            else
                .video;
            const track_id: u16 = if (audio_track) 2 else 1;
            const payload_type: u7 = if (audio_track) 97 else 96;
            const clock_rate: u32 = if (audio_track) 48_000 else 90_000;
            router.bindTransport(
                channel,
                media_kind,
                track_id,
                payload_type,
                clock_rate,
            ) catch |err| switch (err) {
                error.InvalidChannel => return self.errorResponse(
                    request.cseq(),
                    400,
                    "Bad Request",
                    "interleaved channels already in use",
                ),
                else => return error.OutOfMemory,
            };
        }
        if (self.transport.len != 0) self.allocator.free(self.transport);
        self.transport = owned_transport;
        self.negotiated_transport = negotiated;
        self.state = .setup;
        self.last_cseq = request.cseq();
        const owned_wire = try self.allocator.dupe(u8, wire);
        return .{ .status = 200, .response = owned_wire, .state = self.state, .closed = false };
    }

    fn play(self: *SessionCore, request: *const Request) SessionError!HandleResult {
        if (self.state != .setup and self.state != .paused) {
            return self.errorResponse(
                request.cseq(),
                455,
                "Method Not Valid In This State",
                "SETUP is required before PLAY",
            );
        }
        if (!self.sessionMatches(request)) {
            return self.errorResponse(
                request.cseq(),
                454,
                "Session Not Found",
                "session id mismatch",
            );
        }
        const wire = try message.renderResponse(
            self.allocator,
            200,
            "OK",
            request.cseq(),
            self.sessionId(),
            if (self.negotiated_transport) |*value| value.responseSlice() else null,
            null,
            "",
        );
        self.state = .playing;
        self.last_cseq = request.cseq();
        return .{ .status = 200, .response = wire, .state = self.state, .closed = false };
    }

    fn pause(self: *SessionCore, request: *const Request) SessionError!HandleResult {
        if (self.state != .playing) {
            return self.errorResponse(
                request.cseq(),
                455,
                "Method Not Valid In This State",
                "PLAY is required before PAUSE",
            );
        }
        if (!self.sessionMatches(request)) {
            return self.errorResponse(
                request.cseq(),
                454,
                "Session Not Found",
                "session id mismatch",
            );
        }
        const wire = try message.renderResponse(
            self.allocator,
            200,
            "OK",
            request.cseq(),
            self.sessionId(),
            if (self.negotiated_transport) |*value| value.responseSlice() else null,
            null,
            "",
        );
        self.state = .paused;
        self.last_cseq = request.cseq();
        return .{ .status = 200, .response = wire, .state = self.state, .closed = false };
    }

    fn teardown(self: *SessionCore, request: *const Request) SessionError!HandleResult {
        if (self.state == .idle or self.state == .closed) {
            return self.errorResponse(
                request.cseq(),
                454,
                "Session Not Found",
                "no active RTSP session",
            );
        }
        if (!self.sessionMatches(request)) {
            return self.errorResponse(
                request.cseq(),
                454,
                "Session Not Found",
                "session id mismatch",
            );
        }
        const wire = try message.renderResponse(
            self.allocator,
            200,
            "OK",
            request.cseq(),
            self.sessionId(),
            if (self.negotiated_transport) |*value| value.responseSlice() else null,
            null,
            "",
        );
        self.state = .closed;
        self.last_cseq = request.cseq();
        return .{ .status = 200, .response = wire, .state = self.state, .closed = true };
    }

    fn sessionMatches(self: *const SessionCore, request: *const Request) bool {
        const requested = request.header("Session") orelse return false;
        return std.mem.eql(u8, requested, self.sessionId());
    }

    fn errorResponse(
        self: *SessionCore,
        cseq: u32,
        status: u16,
        reason: []const u8,
        detail: []const u8,
    ) SessionError!HandleResult {
        const session: ?[]const u8 = if (self.session_id_len != 0) self.sessionId() else null;
        const transport = if (self.negotiated_transport) |*value|
            value.responseSlice()
        else
            null;
        const wire = try message.renderResponse(
            self.allocator,
            status,
            reason,
            cseq,
            session,
            transport,
            null,
            detail,
        );
        return .{
            .status = status,
            .response = wire,
            .state = self.state,
            .closed = self.state == .closed,
        };
    }
};

fn makeRequest(
    allocator: std.mem.Allocator,
    method: Method,
    target: []const u8,
    cseq: u32,
    session: ?[]const u8,
    transport: ?[]const u8,
) std.mem.Allocator.Error!Request {
    var headers: std.ArrayListUnmanaged(message.Header) = .empty;
    errdefer headers.deinit(allocator);
    const cseq_value = try std.fmt.allocPrint(allocator, "{d}", .{cseq});
    errdefer allocator.free(cseq_value);
    try headers.append(allocator, .{ .name = "CSeq", .value = cseq_value });
    if (session) |value| try headers.append(allocator, .{ .name = "Session", .value = value });
    if (transport) |value| try headers.append(allocator, .{ .name = "Transport", .value = value });
    return .{
        .method = method,
        .target = target,
        .headers = try headers.toOwnedSlice(allocator),
        .body = "",
    };
}

fn freeRequest(allocator: std.mem.Allocator, request: *Request) void {
    // makeRequest allocates only the CSeq value; all protocol header values
    // passed by tests are borrowed literals.
    for (request.headers) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "CSeq")) allocator.free(header.value);
    }
    allocator.free(request.headers);
    request.* = undefined;
}

test "RTSP session core handles describe setup play pause teardown" {
    var prng = std.Random.DefaultPrng.init(0x52545350);
    var core = SessionCore.init(std.testing.allocator, prng.random(), "rtsp://rivulet.local/live");
    defer core.deinit();

    const steps = [_]struct {
        method: Method,
        session: ?[]const u8,
        transport: ?[]const u8,
    }{
        .{ .method = .OPTIONS, .session = null, .transport = null },
        .{ .method = .DESCRIBE, .session = null, .transport = null },
        .{
            .method = .SETUP,
            .session = null,
            .transport = "RTP/AVP/UDP;unicast;client_port=40000-40001",
        },
        .{ .method = .PLAY, .session = null, .transport = null },
        .{ .method = .PAUSE, .session = null, .transport = null },
        .{ .method = .TEARDOWN, .session = null, .transport = null },
    };
    for (steps, 0..) |step, index| {
        const session: ?[]const u8 = if (step.session) |value|
            (if (std.mem.eql(u8, value, "core")) core.sessionId() else value)
        else if (core.session_id_len != 0) core.sessionId() else null;
        const target = if (step.method == .SETUP) "/live/streamid=0" else "*";
        const wire = try message.renderRequest(
            std.testing.allocator,
            step.method,
            target,
            @intCast(index + 1),
            session,
            step.transport,
            null,
            "",
        );
        defer std.testing.allocator.free(wire);
        var request = try message.parseRequest(std.testing.allocator, wire, 1024);
        defer request.deinit(std.testing.allocator);
        var result = try core.handle(&request);
        defer result.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(u16, 200), result.status);
    }
    try std.testing.expectEqual(SessionState.closed, core.state);
    try std.testing.expectEqual(@as(usize, 32), core.sessionId().len);
}

test "RTSP session core rejects invalid transitions and mismatched sessions" {
    var prng = std.Random.DefaultPrng.init(7);
    var core = SessionCore.init(std.testing.allocator, prng.random(), "rtsp://rivulet.local/live");
    defer core.deinit();

    var play = try makeRequest(std.testing.allocator, .PLAY, "*", 1, "invalid", null);
    defer freeRequest(std.testing.allocator, &play);
    var rejected = try core.handle(&play);
    defer rejected.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 455), rejected.status);

    var setup = try makeRequest(
        std.testing.allocator,
        .SETUP,
        "/live/video",
        2,
        null,
        "RTP/AVP/UDP;client_port=50000-50001",
    );
    defer freeRequest(std.testing.allocator, &setup);
    var accepted = try core.handle(&setup);
    defer accepted.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), accepted.status);
    var duplicate = try core.handle(&setup);
    defer duplicate.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 400), duplicate.status);
}
