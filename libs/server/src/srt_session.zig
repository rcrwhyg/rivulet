const std = @import("std");
const core = @import("rivulet-core");
const registry_mod = @import("registry.zig");
const model = @import("model.zig");
const srt_adapter = @import("rivulet-crypto-transport").srt_stream_id;
const rivulet_srt = @import("rivulet_srt");

pub const AdmissionError = model.PolicyHookError || core.Error || error{SourceAlreadyActive};

pub const SrtHandshakeError = rivulet_srt.handshake.HandshakeError || AdmissionError ||
    std.mem.Allocator.Error || error{MissingStreamId};

/// Maps an accepted SRT stream-id handshake to registry lifecycle. This adapter
/// owns lifecycle mapping only; it does not own UDP or event-loop state.
pub const SrtRegistryBinding = struct {
    registry: *registry_mod.Registry,
    stream_id: ?core.StableId = null,
    registry_session_id: ?core.StableId = null,
    role: ?registry_mod.SessionRole = null,

    pub fn init(registry: *registry_mod.Registry) SrtRegistryBinding {
        return .{ .registry = registry };
    }

    pub fn admit(
        self: *SrtRegistryBinding,
        parsed_stream_id: *const srt_adapter.ParsedStreamId,
        now_ns: u64,
    ) AdmissionError!*const registry_mod.SessionRecord {
        if (self.registry_session_id != null) return error.InvalidState;
        const stream = self.registry.streamByKey(&parsed_stream_id.key) orelse
            return error.StreamNotFound;
        const role: registry_mod.SessionRole = switch (parsed_stream_id.role) {
            .publisher => .source,
            .subscriber => .consumer,
        };
        if (role == .source and
            self.registry.sessionCountForStreamRole(stream.id, .source) != 0)
        {
            return error.SourceAlreadyActive;
        }
        const session = try self.registry.openSession(.{
            .stream_id = stream.id,
            .role = role,
            .protocol = .srt,
        }, now_ns);
        errdefer {
            const rolled_back = self.registry.rollbackSessionOpen(session.id);
            std.debug.assert(rolled_back);
        }
        if (stream.state != .live) {
            try self.registry.setStreamState(stream.id, .ready, now_ns);
        }
        self.stream_id = stream.id;
        self.registry_session_id = session.id;
        self.role = role;
        return session;
    }

    pub fn markLive(self: *SrtRegistryBinding, now_ns: u64) AdmissionError!void {
        const session = self.registrySession() orelse return error.InvalidState;
        try self.registry.setSessionState(session.id, .live, now_ns);
        try self.registry.setStreamState(session.stream_id, .live, now_ns);
    }

    pub fn markReady(self: *SrtRegistryBinding, now_ns: u64) AdmissionError!void {
        const session = self.registrySession() orelse return error.InvalidState;
        try self.registry.setSessionState(session.id, .ready, now_ns);
    }

    pub fn hasAdmission(self: *const SrtRegistryBinding) bool {
        return self.registry_session_id != null;
    }

    pub fn close(self: *SrtRegistryBinding, now_ns: u64) AdmissionError!void {
        const session = self.registrySession() orelse return error.InvalidState;
        const stream_id = session.stream_id;
        const role = session.role;
        try self.registry.closeSession(session.id, now_ns);
        self.registry_session_id = null;
        if (self.registry.sessionCountForStream(stream_id) == 0) {
            try self.registry.setStreamState(stream_id, .draining, now_ns);
            return;
        }
        const stream = self.registry.streamById(stream_id) orelse return error.StreamNotFound;
        if (role == .source and stream.state == .live and
            self.registry.sessionCountForStreamRole(stream_id, .source) == 0)
        {
            try self.registry.setStreamState(stream_id, .ready, now_ns);
        }
    }

    fn registrySession(self: *const SrtRegistryBinding) ?*const registry_mod.SessionRecord {
        const id = self.registry_session_id orelse return null;
        return self.registry.sessionById(id);
    }
};

pub const SrtHandshakeOutcome = struct {
    wire: []u8,
    established: bool,
    admitted_role: ?srt_adapter.StreamRole,
    rejected: bool = false,

    pub fn deinit(self: *SrtHandshakeOutcome, allocator: std.mem.Allocator) void {
        allocator.free(self.wire);
        self.* = undefined;
    }
};

/// Composes the SRT listener handshake with registry admission. The adapter
/// owns the receive buffer and UDP transport; this core owns handshake state,
/// stream-id interpretation and registry lifecycle transitions.
pub const SrtHandshakeSession = struct {
    handshake: rivulet_srt.handshake.ListenerHandshake,
    binding: SrtRegistryBinding,

    pub fn init(
        registry: *registry_mod.Registry,
        config: rivulet_srt.handshake.ListenerConfig,
    ) SrtHandshakeError!SrtHandshakeSession {
        return .{
            .handshake = try rivulet_srt.handshake.ListenerHandshake.init(config),
            .binding = SrtRegistryBinding.init(registry),
        };
    }

    pub fn deinit(self: *SrtHandshakeSession) void {
        self.handshake.deinit();
        self.* = undefined;
    }

    pub fn state(self: *const SrtHandshakeSession) rivulet_srt.handshake.ListenerState {
        return self.handshake.state;
    }

    /// Handles one handshake datagram. Conclusion admission occurs before the
    /// response is returned, so a policy or stream-id failure cannot report an
    /// established SRT session to the adapter.
    pub fn handle(
        self: *SrtHandshakeSession,
        allocator: std.mem.Allocator,
        input: []const u8,
        peer_address: [4]u32,
        timestamp_minute: u64,
        now_ns: u64,
    ) SrtHandshakeError!SrtHandshakeOutcome {
        const accepted = self.handshake.handle(
            allocator,
            input,
            peer_address,
            timestamp_minute,
        ) catch |err| return mapHandshakeError(err);
        defer if (accepted.stream_id) |stream_id| allocator.free(stream_id);
        const response_wire = accepted.wire;
        if (!self.handshakeEstablished()) {
            return .{
                .wire = response_wire,
                .established = false,
                .admitted_role = null,
                .rejected = self.handshake.state == .rejected,
            };
        }
        const stream_id = accepted.stream_id orelse
            return self.rejectAdmission(allocator, response_wire, now_ns);
        var parsed = srt_adapter.parseStreamId(stream_id) catch
            return self.rejectAdmission(allocator, response_wire, now_ns);
        _ = self.binding.admit(&parsed, now_ns) catch
            return self.rejectAdmission(allocator, response_wire, now_ns);
        return .{
            .wire = response_wire,
            .established = true,
            .admitted_role = parsed.role,
        };
    }

    fn rejectAdmission(
        self: *SrtHandshakeSession,
        allocator: std.mem.Allocator,
        response_wire: []u8,
        now_ns: u64,
    ) SrtHandshakeError!SrtHandshakeOutcome {
        allocator.free(response_wire);
        const rejection = try self.handshake.renderRejection(
            allocator,
            @truncate(now_ns / std.time.ns_per_us),
        );
        return .{
            .wire = rejection,
            .established = false,
            .admitted_role = null,
            .rejected = true,
        };
    }

    pub fn markLive(self: *SrtHandshakeSession, now_ns: u64) SrtHandshakeError!void {
        if (!self.handshakeEstablished()) return error.InvalidState;
        self.binding.markLive(now_ns) catch |err| return mapAdmissionError(err);
    }

    pub fn markReady(self: *SrtHandshakeSession, now_ns: u64) SrtHandshakeError!void {
        if (!self.handshakeEstablished()) return error.InvalidState;
        self.binding.markReady(now_ns) catch |err| return mapAdmissionError(err);
    }

    pub fn close(self: *SrtHandshakeSession, now_ns: u64) SrtHandshakeError!void {
        self.binding.close(now_ns) catch |err| return mapAdmissionError(err);
    }

    fn handshakeEstablished(self: *const SrtHandshakeSession) bool {
        return self.handshake.state == .established;
    }
};

fn mapHandshakeError(err: rivulet_srt.handshake.HandshakeError) SrtHandshakeError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => err,
    };
}

fn mapSrtError(err: rivulet_srt.framing.SrtError) SrtHandshakeError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => err,
    };
}

fn mapAdmissionError(err: AdmissionError) SrtHandshakeError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => err,
    };
}

test "SRT stream-id admission maps publisher and subscriber sessions" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(2001);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(2002);
    var registry = registry_mod.Registry.init(allocator, 4, 4, 2, registry_random.random(), &events);
    defer registry.deinit();

    const expected_key = @import("rivulet-media").StreamKey{ .tenant = "acme", .namespace = "live", .stream_id = "news-1" };
    const stream = try registry.createStream(.{ .key = expected_key }, 1);
    const publisher_stream_id = try srt_adapter.formatStreamId(allocator, expected_key, .publisher);
    defer allocator.free(publisher_stream_id);
    var publisher_id = try srt_adapter.parseStreamId(publisher_stream_id);
    var binding = SrtRegistryBinding.init(&registry);
    const source = try binding.admit(&publisher_id, 2);
    try std.testing.expectEqual(registry_mod.SessionProtocol.srt, source.protocol);
    try std.testing.expectEqual(registry_mod.SessionRole.source, source.role);
    try binding.markLive(3);
    try std.testing.expectEqual(registry_mod.StreamState.live, registry.streamById(stream.id).?.state);
    var duplicate_source = SrtRegistryBinding.init(&registry);
    try std.testing.expectError(
        error.SourceAlreadyActive,
        duplicate_source.admit(&publisher_id, 4),
    );
    try std.testing.expectEqual(
        @as(usize, 1),
        registry.sessionCountForStreamRole(stream.id, .source),
    );

    const subscriber_stream_id = try srt_adapter.formatStreamId(allocator, expected_key, .subscriber);
    defer allocator.free(subscriber_stream_id);
    var subscriber_id = try srt_adapter.parseStreamId(subscriber_stream_id);
    var playback = SrtRegistryBinding.init(&registry);
    const consumer = try playback.admit(&subscriber_id, 5);
    try std.testing.expectEqual(registry_mod.SessionRole.consumer, consumer.role);
    try std.testing.expectError(error.InvalidState, binding.admit(&publisher_id, 6));
    try binding.close(7);
    try std.testing.expectEqual(
        registry_mod.StreamState.ready,
        registry.streamById(stream.id).?.state,
    );
    var replacement = SrtRegistryBinding.init(&registry);
    _ = try replacement.admit(&publisher_id, 8);
    try replacement.markLive(9);
    try std.testing.expectEqual(
        registry_mod.StreamState.live,
        registry.streamById(stream.id).?.state,
    );
    try replacement.close(10);
    try std.testing.expectEqual(
        registry_mod.StreamState.ready,
        registry.streamById(stream.id).?.state,
    );
    try playback.close(11);
    try std.testing.expectEqual(
        registry_mod.StreamState.draining,
        registry.streamById(stream.id).?.state,
    );
}

test "SRT handshake session admits stream-id and drives registry lifecycle" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(2101);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(2102);
    var registry = registry_mod.Registry.init(allocator, 4, 4, 2, registry_random.random(), &events);
    defer registry.deinit();

    const stream_key = @import("rivulet-media").StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "camera-1",
    };
    const stream = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = try srt_adapter.formatStreamId(allocator, stream_key, .publisher);
    defer allocator.free(stream_id);
    var caller = try rivulet_srt.handshake.CallerHandshake.init(.{
        .caller_socket_id = 0x1111_1111,
        .initial_sequence = 100,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = stream_id,
        .advertised_cipher = .none,
    });
    defer caller.deinit();
    var listener_session = try SrtHandshakeSession.init(&registry, .{
        .local_socket_id = 0x5352_5400,
        .local_address = .{ 0x7f00_0001, 0, 0, 0 },
        .local_port = 9710,
        .advertised_cipher = .aes_128,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .cookie_secret = "srt-cookie-secret",
    });
    defer listener_session.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };

    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    var induction_outcome = try listener_session.handle(
        allocator,
        induction.wire,
        peer_address,
        1,
        2,
    );
    defer induction_outcome.deinit(allocator);
    try std.testing.expect(!induction_outcome.established);
    try std.testing.expectEqual(rivulet_srt.handshake.ListenerState.await_conclusion, listener_session.state());

    var conclusion = (try caller.handleResponse(
        allocator,
        induction_outcome.wire,
        peer_address,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);
    var established_outcome = try listener_session.handle(
        allocator,
        conclusion.wire,
        peer_address,
        1,
        3,
    );
    defer established_outcome.deinit(allocator);
    try std.testing.expect(established_outcome.established);
    try std.testing.expectEqual(srt_adapter.StreamRole.publisher, established_outcome.admitted_role.?);
    try std.testing.expectEqual(
        registry_mod.StreamState.ready,
        registry.streamById(stream.id).?.state,
    );

    const confirmation = try caller.handleResponse(
        allocator,
        established_outcome.wire,
        peer_address,
        300,
        300,
    );
    try std.testing.expect(confirmation == null);
    try std.testing.expectEqual(rivulet_srt.handshake.CallerState.established, caller.state);
    try listener_session.markLive(4);
    const registry_session_id = listener_session.binding.registry_session_id.?;
    const registry_session = registry.sessionById(registry_session_id).?;
    try std.testing.expectEqual(registry_mod.SessionState.live, registry_session.state);
    try std.testing.expectEqual(registry_mod.SessionProtocol.srt, registry_session.protocol);
    try listener_session.close(5);
    try std.testing.expect(registry.sessionById(registry_session_id) == null);
    try std.testing.expectEqual(
        registry_mod.StreamState.draining,
        registry.streamById(stream.id).?.state,
    );
}

test "SRT handshake session rejects conflicting source with DONE" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(2201);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        16,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(2202);
    var registry = registry_mod.Registry.init(
        allocator,
        2,
        4,
        2,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = @import("rivulet-media").StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "rejected-source",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 0);
    const publisher_stream_id = try srt_adapter.formatStreamId(
        allocator,
        stream_key,
        .publisher,
    );
    defer allocator.free(publisher_stream_id);
    var publisher_id = try srt_adapter.parseStreamId(publisher_stream_id);
    var active_source = SrtRegistryBinding.init(&registry);
    _ = try active_source.admit(&publisher_id, 1);

    var caller = try rivulet_srt.handshake.CallerHandshake.init(.{
        .caller_socket_id = 0x1111_1111,
        .initial_sequence = 100,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = publisher_stream_id,
        .advertised_cipher = .none,
    });
    defer caller.deinit();
    var listener_session = try SrtHandshakeSession.init(&registry, .{
        .local_socket_id = 0x5352_5400,
        .local_address = .{ 0x7f00_0001, 0, 0, 0 },
        .local_port = 9710,
        .advertised_cipher = .none,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .cookie_secret = "rejection-cookie-secret",
    });
    defer listener_session.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };

    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    var induction_outcome = try listener_session.handle(
        allocator,
        induction.wire,
        peer_address,
        1,
        2,
    );
    defer induction_outcome.deinit(allocator);
    var conclusion = (try caller.handleResponse(
        allocator,
        induction_outcome.wire,
        peer_address,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);

    var rejected = try listener_session.handle(
        allocator,
        conclusion.wire,
        peer_address,
        1,
        3,
    );
    defer rejected.deinit(allocator);
    try std.testing.expect(!rejected.established);
    try std.testing.expect(rejected.rejected);
    try std.testing.expectEqual(
        rivulet_srt.handshake.ListenerState.rejected,
        listener_session.state(),
    );
    const confirmation = try caller.handleResponse(
        allocator,
        rejected.wire,
        peer_address,
        300,
        300,
    );
    try std.testing.expect(confirmation == null);
    try std.testing.expectEqual(
        rivulet_srt.handshake.CallerState.rejected,
        caller.state,
    );
    try std.testing.expectEqual(@as(usize, 1), registry.sessionCount());
}

const UpdateStreamDenyPolicy = struct {
    fn check(_: *anyopaque, request: *const model.PolicyRequest) model.PolicyDecision {
        return if (request.action == .publish_session) .allow else .deny;
    }
};

test "SRT registry binding rolls back admission when stream update is denied" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(2301);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        16,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(2302);
    var registry = registry_mod.Registry.init(
        allocator,
        2,
        4,
        2,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = @import("rivulet-media").StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "rollback-source",
    };
    const stream = try registry.createStream(.{ .key = stream_key }, 0);
    const publisher_stream_id = try srt_adapter.formatStreamId(
        allocator,
        stream_key,
        .publisher,
    );
    defer allocator.free(publisher_stream_id);
    var publisher_id = try srt_adapter.parseStreamId(publisher_stream_id);

    var policy_context: u8 = 0;
    registry.policy_context = &policy_context;
    registry.policy_hook = UpdateStreamDenyPolicy.check;
    var binding = SrtRegistryBinding.init(&registry);
    try std.testing.expectError(
        error.PolicyDenied,
        binding.admit(&publisher_id, 1),
    );
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    try std.testing.expectEqual(
        registry_mod.StreamState.created,
        registry.streamById(stream.id).?.state,
    );
    try std.testing.expect(binding.registry_session_id == null);
}
