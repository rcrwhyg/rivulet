const std = @import("std");
const core = @import("rivulet-core");
const sdp_mod = @import("rivulet_sdp");

/// Sans-I/O WHIP/WHEP resource lifecycle. An HTTP adapter maps POST/DELETE
/// requests to `handleOffer` and `close`; this core owns no HTTP or sockets.
pub const SignalingError = sdp_mod.SdpError || core.Error || error{WriteFailed} || error{
    UnexpectedState,
    ResourceNotFound,
};

pub const SignalingRole = sdp_mod.SessionRole;

pub const SignalingState = enum(u8) {
    created,
    answered,
    ready,
    closed,
};

pub const Config = struct {
    local_ice_ufrag: []const u8,
    local_ice_password: []const u8,
    local_fingerprint: sdp_mod.Fingerprint,
    local_candidates: []const sdp_mod.Candidate = &.{},
    codec_preference: sdp_mod.CodecPreference = .{},
    session_name: []const u8 = "Rivulet WebRTC",
    sctp_port: u16 = 5000,
    max_message_size: ?u32 = null,
    maximum_media_tracks: usize = 1,

    pub fn validate(self: *const Config) SignalingError!void {
        if (self.local_ice_ufrag.len == 0 or self.local_ice_ufrag.len > sdp_mod.max_ice_ufrag) {
            return error.InvalidArgument;
        }
        if (self.local_ice_password.len == 0 or self.local_ice_password.len > sdp_mod.max_ice_password) {
            return error.InvalidArgument;
        }
        if (self.session_name.len == 0 or self.session_name.len > 128) return error.InvalidArgument;
        if (self.codec_preference.payload_type) |payload_type| {
            if (payload_type > 127) return error.InvalidArgument;
        }
        if (self.codec_preference.codec) |codec| {
            if (codec.len == 0 or codec.len > 32) return error.InvalidArgument;
        }
        if (self.sctp_port == 0) return error.InvalidArgument;
        if (self.maximum_media_tracks == 0 or
            self.maximum_media_tracks > sdp_mod.max_tracks)
        {
            return error.InvalidArgument;
        }
    }
};

fn sampleFingerprint() sdp_mod.Fingerprint {
    var bytes: [sdp_mod.sha256_fingerprint_length]u8 = undefined;
    for (&bytes, 0..) |*byte, index| byte.* = @intCast(index);
    return .{ .bytes = bytes };
}

const offer = "v=0\r\n" ++
    "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
    "s=WebRTC\r\n" ++
    "t=0 0\r\n" ++
    "a=ice-ufrag:remoteufrag\r\n" ++
    "a=ice-pwd:remoteicepassword\r\n" ++
    "a=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\n" ++
    "a=setup:actpass\r\n" ++
    "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
    "c=IN IP4 0.0.0.0\r\n" ++
    "a=mid:0\r\n" ++
    "a=sendrecv\r\n" ++
    "a=rtcp-mux\r\n" ++
    "a=rtpmap:96 H264/90000\r\n";

pub const AnsweredResource = struct {
    state: SignalingState,
    resource_id: core.StableId,
    answer: []u8,

    pub fn deinit(self: *AnsweredResource, allocator: std.mem.Allocator) void {
        allocator.free(self.answer);
        self.* = undefined;
    }
};

pub const WebRtcSignalingSession = struct {
    allocator: std.mem.Allocator,
    random: std.Random,
    config: Config,
    role: SignalingRole,
    state: SignalingState = .created,
    resource_id: core.StableId,
    remote_ice_ufrag: []u8 = &.{},
    remote_ice_password: []u8 = &.{},

    pub fn init(
        allocator: std.mem.Allocator,
        random: std.Random,
        config: Config,
        role: SignalingRole,
    ) SignalingError!WebRtcSignalingSession {
        try config.validate();
        return .{
            .allocator = allocator,
            .random = random,
            .config = config,
            .role = role,
            .resource_id = core.StableId.generate(random),
        };
    }

    pub fn deinit(self: *WebRtcSignalingSession) void {
        if (self.remote_ice_ufrag.len != 0) self.allocator.free(self.remote_ice_ufrag);
        if (self.remote_ice_password.len != 0) {
            self.allocator.free(self.remote_ice_password);
        }
        self.* = undefined;
    }

    pub fn resourceId(self: *const WebRtcSignalingSession) core.StableId {
        return self.resource_id;
    }

    pub fn handleOffer(self: *WebRtcSignalingSession, offer_sdp: []const u8) SignalingError!AnsweredResource {
        if (self.state != .created) return error.UnexpectedState;
        var remote = try sdp_mod.webrtc.parseOfferWithOptions(
            offer_sdp,
            self.allocator,
            .{
                .codec_preference = self.config.codec_preference,
                .allow_partial_media = true,
                .maximum_media_tracks = self.config.maximum_media_tracks,
            },
        );
        defer remote.deinit(self.allocator);
        if (remote.setup != .actpass and remote.setup != .active) return error.ProtocolViolation;
        const remote_ice_ufrag = try self.allocator.dupe(u8, remote.ice_ufrag);
        errdefer self.allocator.free(remote_ice_ufrag);
        const remote_ice_password = try self.allocator.dupe(
            u8,
            remote.ice_password,
        );
        errdefer self.allocator.free(remote_ice_password);

        const numeric_low: u64 = self.resource_id.low % 100_000_000_000_000_000;
        const numeric_high: u64 = self.resource_id.high % 100_000_000_000_000_000;
        var numeric_session: [40]u8 = undefined;
        const numeric_session_id = std.fmt.bufPrint(&numeric_session, "{d}{d:0>17}", .{
            numeric_high, numeric_low,
        }) catch return error.InvalidArgument;

        const answer = try sdp_mod.webrtc.buildAnswer(self.allocator, &remote, .{
            .local_ice_ufrag = self.config.local_ice_ufrag,
            .local_ice_password = self.config.local_ice_password,
            .local_fingerprint = self.config.local_fingerprint,
            .local_setup = .passive,
            .session_id = numeric_session_id,
            .session_name = self.config.session_name,
            .candidates = self.config.local_candidates,
            .role = self.role,
            .sctp_port = self.config.sctp_port,
            .max_message_size = self.config.max_message_size,
        });
        errdefer self.allocator.free(answer);
        self.remote_ice_ufrag = remote_ice_ufrag;
        self.remote_ice_password = remote_ice_password;
        self.state = .answered;
        return .{
            .state = self.state,
            .resource_id = self.resource_id,
            .answer = answer,
        };
    }

    pub fn applyTrickleIce(
        self: *WebRtcSignalingSession,
        fragment: []const u8,
    ) SignalingError!void {
        if (self.state != .answered and self.state != .ready) {
            return error.UnexpectedState;
        }
        if (self.remote_ice_ufrag.len == 0 or
            self.remote_ice_password.len == 0)
        {
            return error.UnexpectedState;
        }
        try sdp_mod.webrtc.validateTrickleIceFragment(
            fragment,
            self.remote_ice_ufrag,
            self.remote_ice_password,
        );
    }

    pub fn markReady(self: *WebRtcSignalingSession) SignalingError!void {
        if (self.state != .answered) return error.UnexpectedState;
        self.state = .ready;
    }

    pub fn close(self: *WebRtcSignalingSession, resource_id: core.StableId) SignalingError!void {
        if (self.state == .closed) return error.UnexpectedState;
        if (!self.resource_id.eql(resource_id)) return error.ResourceNotFound;
        self.state = .closed;
    }
};

fn makeRandom() std.Random.DefaultPrng {
    return std.Random.DefaultPrng.init(0x57484950);
}

test "WHIP publishing offer creates and closes a resource" {
    const allocator = std.testing.allocator;
    var random = makeRandom();
    var session = try WebRtcSignalingSession.init(
        allocator,
        random.random(),
        .{
            .local_ice_ufrag = "localufrag",
            .local_ice_password = "localicepassword",
            .local_fingerprint = sampleFingerprint(),
        },
        .publish,
    );
    defer session.deinit();
    try std.testing.expectEqual(SignalingState.created, session.state);

    var outcome = try session.handleOffer(offer);
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(SignalingState.answered, outcome.state);
    try std.testing.expect(session.resourceId().eql(outcome.resource_id));
    try std.testing.expect(std.mem.indexOf(u8, outcome.answer, "a=recvonly\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.answer, "a=fingerprint:sha-256 00") != null);
    try session.markReady();
    try std.testing.expectEqual(SignalingState.ready, session.state);
    try session.close(session.resourceId());
    try std.testing.expectEqual(SignalingState.closed, session.state);
    try std.testing.expectError(error.UnexpectedState, session.handleOffer(offer));
}

test "WHEP playback offer uses sendonly answer and validates resource id" {
    const allocator = std.testing.allocator;
    var random = makeRandom();
    var session = try WebRtcSignalingSession.init(
        allocator,
        random.random(),
        .{
            .local_ice_ufrag = "localufrag",
            .local_ice_password = "localicepassword",
            .local_fingerprint = sampleFingerprint(),
        },
        .play,
    );
    defer session.deinit();
    var outcome = try session.handleOffer(offer);
    defer outcome.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(u8, outcome.answer, "a=sendonly\r\n") != null);
    try session.markReady();
    try std.testing.expectError(error.ResourceNotFound, session.close(core.StableId.zero));
    try session.close(session.resourceId());
}

test "signaling accepts a DataChannel-only offer" {
    const allocator = std.testing.allocator;
    const data_channel_offer =
        "v=0\r\n" ++
        "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
        "s=Rivulet DataChannel\r\n" ++
        "t=0 0\r\n" ++
        "a=ice-ufrag:remoteufrag\r\n" ++
        "a=ice-pwd:remoteicepassword\r\n" ++
        "a=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\n" ++
        "a=setup:actpass\r\n" ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=mid:data-0\r\n" ++
        "a=sctp-port:5000\r\n" ++
        "a=max-message-size:262144\r\n";
    var random = makeRandom();
    var session = try WebRtcSignalingSession.init(
        allocator,
        random.random(),
        .{
            .local_ice_ufrag = "localufrag",
            .local_ice_password = "localicepassword",
            .local_fingerprint = sampleFingerprint(),
            .sctp_port = 5001,
            .max_message_size = 65_536,
        },
        .publish,
    );
    defer session.deinit();
    var outcome = try session.handleOffer(data_channel_offer);
    defer outcome.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(
        u8,
        outcome.answer,
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.answer, "a=sctp-port:5001\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.answer, "a=max-message-size:65536\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.answer, "a=mid:data-0\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.answer, "m=video") == null);
    try session.markReady();
    try session.close(session.resourceId());
}
