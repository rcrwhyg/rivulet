const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const registry_mod = @import("registry.zig");
const binding_mod = @import("srt_session.zig");
const crypto = @import("rivulet-crypto-transport");
const observability = @import("rivulet-observability");
const metrics_source = @import("metrics_source.zig");
const srt_metrics = @import("srt_metrics.zig");
const rivulet_srt = @import("rivulet_srt");

pub const Error = binding_mod.AdmissionError ||
    crypto.srt_caller_session.Error || std.mem.Allocator.Error || error{
    UnexpectedState,
};
pub const MetricsError = observability.PublicationError;

pub const State = enum(u8) {
    initial,
    handshaking,
    established,
    live,
    closed,
    failed,
};

pub const MediaOptions = crypto.srt_caller_session.MediaOptions;
pub const Config = crypto.srt_caller_session.Config;

/// Composes an SRT caller handshake, configured stream-id admission, registry
/// lifecycle and media data path. UDP transport and timers remain adapter-owned.
pub const SrtCallerRegistrySession = struct {
    allocator: std.mem.Allocator,
    stream_id: []u8,
    parsed_stream_id: crypto.srt_stream_id.ParsedStreamId,
    caller: crypto.srt_caller_session.SrtCallerSession,
    binding: binding_mod.SrtRegistryBinding,
    registry_session_id: ?core.StableId = null,
    state: State = .initial,
    metrics_registration: metrics_source.MetricsRegistration = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        registry: *registry_mod.Registry,
        producer: *media.Pipeline,
        config: Config,
    ) Error!SrtCallerRegistrySession {
        if (config.handshake.stream_id.len == 0) return error.InvalidStreamId;
        const stream_id = allocator.dupe(u8, config.handshake.stream_id) catch |err| return err;
        errdefer allocator.free(stream_id);
        const parsed = crypto.srt_stream_id.parseStreamId(stream_id) catch |err| return err;
        var caller_config = config;
        caller_config.handshake.stream_id = stream_id;
        const caller = crypto.srt_caller_session.SrtCallerSession.init(
            allocator,
            producer,
            caller_config,
        ) catch |err| return err;
        return .{
            .allocator = allocator,
            .stream_id = stream_id,
            .parsed_stream_id = parsed,
            .caller = caller,
            .binding = binding_mod.SrtRegistryBinding.init(registry),
        };
    }

    pub fn deinit(self: *SrtCallerRegistrySession) void {
        self.metrics_registration.deinit();
        self.caller.deinit();
        self.allocator.free(self.stream_id);
        self.* = undefined;
    }

    pub fn currentState(self: *const SrtCallerRegistrySession) State {
        return self.state;
    }

    pub fn registrySessionId(self: *const SrtCallerRegistrySession) ?core.StableId {
        return self.registry_session_id;
    }

    pub fn stats(self: *const SrtCallerRegistrySession) ?crypto.srt_session.Stats {
        return self.caller.stats();
    }

    pub fn recordMetricsStableId(
        self: *const SrtCallerRegistrySession,
        metrics: *observability.MetricRegistry,
    ) MetricsError!void {
        const session_id = self.registry_session_id orelse return error.MetricsUnavailable;
        var prefix_buffer: [observability.metric_prefix_max_bytes + 1]u8 = undefined;
        const metric_prefix = try observability.stableIdMetricPrefix(
            &prefix_buffer,
            "srt_caller",
            session_id,
        );
        try self.recordMetrics(metrics, metric_prefix);
    }

    pub fn recordMetrics(
        self: *const SrtCallerRegistrySession,
        metrics: *observability.MetricRegistry,
        metric_prefix: []const u8,
    ) MetricsError!void {
        const stats_snapshot = self.stats() orelse return error.MetricsUnavailable;
        try srt_metrics.record(stats_snapshot, metrics, metric_prefix);
    }

    pub fn metricsSource(
        self: *SrtCallerRegistrySession,
    ) ?metrics_source.MetricsSource {
        const session_id = self.registry_session_id orelse return null;
        return .{
            .session_id = session_id,
            .context = self,
            .refresh = refreshMetrics,
        };
    }

    pub fn registerMetrics(
        self: *SrtCallerRegistrySession,
        registry: *metrics_source.ProtocolMetricsRegistry,
    ) metrics_source.SessionAttachError!void {
        const source = self.metricsSource() orelse return error.MetricsUnavailable;
        try self.metrics_registration.attach(registry, source);
    }

    pub fn unregisterMetrics(self: *SrtCallerRegistrySession) bool {
        return self.metrics_registration.detach();
    }

    pub fn startHandshake(
        self: *SrtCallerRegistrySession,
        allocator: std.mem.Allocator,
        now_us: u64,
        timestamp_microseconds: u32,
    ) Error!rivulet_srt.handshake.CallerWire {
        if (self.state != .initial) return error.UnexpectedState;
        const wire = self.caller.startHandshake(
            allocator,
            now_us,
            timestamp_microseconds,
        ) catch |err| {
            self.state = .failed;
            return err;
        };
        self.state = .handshaking;
        return wire;
    }

    pub fn retryHandshake(
        self: *SrtCallerRegistrySession,
        allocator: std.mem.Allocator,
        now_us: u64,
        timestamp_microseconds: u32,
    ) Error!?rivulet_srt.handshake.CallerWire {
        if (self.state != .handshaking) return error.UnexpectedState;
        const wire = self.caller.retryHandshake(
            allocator,
            now_us,
            timestamp_microseconds,
        ) catch |err| {
            self.state = .failed;
            return err;
        };
        if (self.caller.state == .failed) self.state = .failed;
        return wire;
    }

    /// Completes the caller handshake. Registry admission happens only after
    /// media activation, so a policy denial never exposes an established call.
    pub fn handleHandshake(
        self: *SrtCallerRegistrySession,
        allocator: std.mem.Allocator,
        input: []const u8,
        source_address: [4]u32,
        now_us: u64,
        timestamp_microseconds: u32,
        now_ns: u64,
    ) Error!?rivulet_srt.handshake.CallerWire {
        if (self.state != .handshaking) return error.UnexpectedState;
        const wire = self.caller.handleHandshake(
            allocator,
            input,
            source_address,
            now_us,
            timestamp_microseconds,
        ) catch |err| {
            self.state = .failed;
            return err;
        };
        if (self.caller.state == .failed) {
            self.state = .failed;
            return wire;
        }
        if (self.caller.state != .established) return wire;
        _ = self.binding.admit(&self.parsed_stream_id, now_ns) catch |err| {
            self.caller.close() catch |close_err| return close_err;
            self.state = .failed;
            return err;
        };
        self.registry_session_id = self.binding.registry_session_id;
        self.state = .established;
        return wire;
    }

    pub fn handleDatagram(
        self: *SrtCallerRegistrySession,
        allocator: std.mem.Allocator,
        input: []const u8,
        now_us: u64,
        now_ns: u64,
    ) Error!crypto.srt_session.IncomingOutcome {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const outcome = self.caller.handleDatagram(allocator, input, now_us) catch |err| {
            self.state = .failed;
            return err;
        };
        try self.markLiveAfterActivity(now_ns);
        return outcome;
    }

    pub fn enqueueOutbound(
        self: *SrtCallerRegistrySession,
        allocator: std.mem.Allocator,
        request: crypto.srt_session.OutboundRequest,
        now_ns: u64,
    ) Error![]u8 {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const wire = self.caller.enqueueOutbound(allocator, request) catch |err| {
            self.state = .failed;
            return err;
        };
        self.markLiveAfterActivity(now_ns) catch |err| {
            allocator.free(wire);
            return err;
        };
        return wire;
    }

    pub fn enqueueFrame(
        self: *SrtCallerRegistrySession,
        allocator: std.mem.Allocator,
        request: crypto.srt_session.OutboundFrameRequest,
        now_ns: u64,
    ) Error!crypto.srt_session.OutboundFrame {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const frame = self.caller.enqueueFrame(allocator, request) catch |err| {
            self.state = .failed;
            return err;
        };
        self.markLiveAfterActivity(now_ns) catch |err| {
            frame.deinit(allocator);
            return err;
        };
        return frame;
    }

    pub fn markLive(self: *SrtCallerRegistrySession, now_ns: u64) Error!void {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        self.markLiveAfterActivity(now_ns);
    }

    pub fn close(self: *SrtCallerRegistrySession, now_ns: u64) Error!void {
        if (self.state == .closed) return error.UnexpectedState;
        self.metrics_registration.deinit();
        if (self.registry_session_id != null) {
            self.binding.close(now_ns) catch |err| {
                self.state = .failed;
                return err;
            };
            self.registry_session_id = null;
        }
        self.caller.close() catch |err| {
            self.state = .failed;
            return err;
        };
        self.state = .closed;
    }

    fn markLiveAfterActivity(self: *SrtCallerRegistrySession, now_ns: u64) Error!void {
        if (self.caller.state != .live) return;
        if (self.state == .live) return;
        if (self.registry_session_id == null) return error.UnexpectedState;
        self.binding.markLive(now_ns) catch |err| {
            self.state = .failed;
            return err;
        };
        self.state = .live;
    }

    fn refreshMetrics(
        context: *anyopaque,
        metrics: *observability.MetricRegistry,
    ) metrics_source.RefreshError!void {
        const self: *SrtCallerRegistrySession = @ptrCast(@alignCast(context));
        try self.recordMetricsStableId(metrics);
    }
};

test "SRT caller registry session admits publisher and marks live" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(7001);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(7002);
    var registry = registry_mod.Registry.init(allocator, 4, 4, 4, registry_random.random(), &events);
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "caller-publisher",
    };
    const stream = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = try crypto.srt_stream_id.formatStreamId(allocator, stream_key, .publisher);
    defer allocator.free(stream_id);
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var caller_session = try SrtCallerRegistrySession.init(
        allocator,
        &registry,
        &producer,
        .{
            .handshake = .{
                .caller_socket_id = 0x1111_1111,
                .initial_sequence = 100,
                .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
                .maximum_flow_window = 1_024,
                .stream_id = stream_id,
                .advertised_cipher = .none,
            },
            .media = .{
                .track = media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
                .delivery_delay_us = 100,
            },
        },
    );
    defer caller_session.deinit();
    var listener = try rivulet_srt.handshake.ListenerHandshake.init(.{
        .local_socket_id = 0x5352_5400,
        .local_address = .{ 0x7f00_0001, 0, 0, 0 },
        .local_port = 9710,
        .advertised_cipher = .aes_128,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .cookie_secret = "caller-registry-secret",
    });
    defer listener.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };

    var induction = try caller_session.startHandshake(allocator, 0, 100);
    defer induction.deinit(allocator);
    var listener_reply = try listener.handle(allocator, induction.wire, peer_address, 1);
    defer listener_reply.deinit(allocator);
    var conclusion = (try caller_session.handleHandshake(
        allocator,
        listener_reply.wire,
        peer_address,
        200,
        200,
        201,
    )).?;
    defer conclusion.deinit(allocator);
    var accepted = try listener.handle(allocator, conclusion.wire, peer_address, 1);
    defer accepted.deinit(allocator);
    const confirmation = try caller_session.handleHandshake(
        allocator,
        accepted.wire,
        peer_address,
        300,
        300,
        301,
    );
    try std.testing.expect(confirmation == null);
    try std.testing.expectEqual(State.established, caller_session.currentState());
    const registry_session_id = caller_session.registrySessionId().?;
    const admitted = registry.sessionById(registry_session_id).?;
    try std.testing.expectEqual(registry_mod.SessionRole.source, admitted.role);
    try std.testing.expectEqual(registry_mod.SessionProtocol.srt, admitted.protocol);

    const wire = try caller_session.enqueueOutbound(allocator, .{
        .payload = "publisher",
        .position = .single,
        .ordered = true,
        .message_number = 1,
        .timestamp_microseconds = 1,
        .enqueued_at_microseconds = 1,
    }, 302);
    defer allocator.free(wire);
    try std.testing.expectEqual(State.live, caller_session.currentState());
    try std.testing.expectEqual(
        registry_mod.StreamState.live,
        registry.streamById(stream.id).?.state,
    );
    var metrics = observability.MetricRegistry.init(allocator);
    defer metrics.deinit();
    var prefix_buffer: [observability.metric_prefix_max_bytes + 1]u8 = undefined;
    const prefix = try observability.stableIdMetricPrefix(
        &prefix_buffer,
        "srt_caller",
        registry_session_id,
    );
    var name_buffer: [160]u8 = undefined;
    const metric_name = try std.fmt.bufPrint(&name_buffer, "{s}_sender_packets_sent_total", .{
        prefix,
    });
    var protocol_metrics = metrics_source.ProtocolMetricsRegistry.init(allocator, 1);
    defer protocol_metrics.deinit();
    try caller_session.registerMetrics(&protocol_metrics);
    try std.testing.expectEqual(
        @as(usize, 1),
        try protocol_metrics.refreshAll(&metrics),
    );
    try std.testing.expectEqual(@as(f64, 1), metrics.value(metric_name).?);

    try caller_session.close(303);
    try std.testing.expect(registry.sessionById(registry_session_id) == null);
    try std.testing.expectEqual(State.closed, caller_session.currentState());
    try std.testing.expectEqual(@as(usize, 0), protocol_metrics.count());
}

test "SRT caller registry session maps subscriber roles" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(7101);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(7102);
    var registry = registry_mod.Registry.init(allocator, 4, 4, 4, registry_random.random(), &events);
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "caller-subscriber",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = try crypto.srt_stream_id.formatStreamId(allocator, stream_key, .subscriber);
    defer allocator.free(stream_id);
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var caller_session = try SrtCallerRegistrySession.init(
        allocator,
        &registry,
        &producer,
        .{
            .handshake = .{
                .caller_socket_id = 0x1111_2222,
                .initial_sequence = 200,
                .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
                .maximum_flow_window = 1_024,
                .stream_id = stream_id,
                .advertised_cipher = .none,
            },
            .media = .{
                .track = media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
                .delivery_delay_us = 100,
            },
        },
    );
    defer caller_session.deinit();
    var listener = try rivulet_srt.handshake.ListenerHandshake.init(.{
        .local_socket_id = 0x5352_5400,
        .local_address = .{ 0x7f00_0001, 0, 0, 0 },
        .local_port = 9710,
        .advertised_cipher = .aes_128,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .cookie_secret = "caller-subscriber-secret",
    });
    defer listener.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };

    var induction = try caller_session.startHandshake(allocator, 0, 100);
    defer induction.deinit(allocator);
    var listener_reply = try listener.handle(allocator, induction.wire, peer_address, 1);
    defer listener_reply.deinit(allocator);
    var conclusion = (try caller_session.handleHandshake(
        allocator,
        listener_reply.wire,
        peer_address,
        200,
        200,
        201,
    )).?;
    defer conclusion.deinit(allocator);
    var accepted = try listener.handle(allocator, conclusion.wire, peer_address, 1);
    defer accepted.deinit(allocator);
    const confirmation = try caller_session.handleHandshake(
        allocator,
        accepted.wire,
        peer_address,
        300,
        300,
        301,
    );
    try std.testing.expect(confirmation == null);
    const admitted = registry.sessionById(caller_session.registrySessionId().?).?;
    try std.testing.expectEqual(registry_mod.SessionRole.consumer, admitted.role);
    try caller_session.close(302);
}

test "SRT caller registry policy denial closes media state" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(7103);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(7104);
    var registry = registry_mod.Registry.init(allocator, 4, 4, 4, registry_random.random(), &events);
    defer registry.deinit();
    const Policy = struct {
        fn hook(_: *anyopaque, request: *const registry_mod.PolicyRequest) registry_mod.PolicyDecision {
            return if (request.action == .publish_session) .deny else .allow;
        }
    };
    registry.policy_context = @ptrCast(&registry);
    registry.policy_hook = Policy.hook;
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "caller-denied",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = try crypto.srt_stream_id.formatStreamId(allocator, stream_key, .publisher);
    defer allocator.free(stream_id);
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var caller_session = try SrtCallerRegistrySession.init(
        allocator,
        &registry,
        &producer,
        .{
            .handshake = .{
                .caller_socket_id = 0x1111_3333,
                .initial_sequence = 300,
                .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
                .maximum_flow_window = 1_024,
                .stream_id = stream_id,
                .advertised_cipher = .none,
            },
            .media = .{
                .track = media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
                .delivery_delay_us = 100,
            },
        },
    );
    defer caller_session.deinit();
    var listener = try rivulet_srt.handshake.ListenerHandshake.init(.{
        .local_socket_id = 0x5352_5400,
        .local_address = .{ 0x7f00_0001, 0, 0, 0 },
        .local_port = 9710,
        .advertised_cipher = .aes_128,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .cookie_secret = "caller-denied-secret",
    });
    defer listener.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };
    var induction = try caller_session.startHandshake(allocator, 0, 100);
    defer induction.deinit(allocator);
    var listener_reply = try listener.handle(allocator, induction.wire, peer_address, 1);
    defer listener_reply.deinit(allocator);
    var conclusion = (try caller_session.handleHandshake(
        allocator,
        listener_reply.wire,
        peer_address,
        200,
        200,
        201,
    )).?;
    defer conclusion.deinit(allocator);
    var accepted = try listener.handle(allocator, conclusion.wire, peer_address, 1);
    defer accepted.deinit(allocator);
    try std.testing.expectError(error.PolicyDenied, caller_session.handleHandshake(
        allocator,
        accepted.wire,
        peer_address,
        300,
        300,
        301,
    ));
    try std.testing.expectEqual(State.failed, caller_session.currentState());
    try std.testing.expect(caller_session.caller.data == null);
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
}
