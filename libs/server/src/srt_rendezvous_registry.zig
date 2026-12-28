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
    crypto.srt_rendezvous_session.Error || std.mem.Allocator.Error || error{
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

pub const MediaOptions = crypto.srt_rendezvous_session.MediaOptions;

pub const Config = struct {
    handshake: rivulet_srt.handshake.RendezvousConfig,
    media: MediaOptions,
    stream_id: []const u8,
};

/// Composes rendezvous negotiation with configured stream-id admission, the
/// Rivulet registry lifecycle and the SRT media data path.
pub const SrtRendezvousRegistrySession = struct {
    allocator: std.mem.Allocator,
    stream_id: []u8,
    parsed_stream_id: crypto.srt_stream_id.ParsedStreamId,
    rendezvous: crypto.srt_rendezvous_session.SrtRendezvousSession,
    binding: binding_mod.SrtRegistryBinding,
    registry_session_id: ?core.StableId = null,
    state: State = .initial,
    metrics_registration: metrics_source.MetricsRegistration = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        registry: *registry_mod.Registry,
        producer: *media.Pipeline,
        config: Config,
    ) Error!SrtRendezvousRegistrySession {
        if (config.stream_id.len == 0) return error.InvalidStreamId;
        const stream_id = allocator.dupe(u8, config.stream_id) catch |err| return err;
        errdefer allocator.free(stream_id);
        const parsed = crypto.srt_stream_id.parseStreamId(stream_id) catch |err| return err;
        var rendezvous_config = crypto.srt_rendezvous_session.Config{
            .handshake = config.handshake,
            .media = config.media,
        };
        rendezvous_config.handshake.stream_id = stream_id;
        const rendezvous = crypto.srt_rendezvous_session.SrtRendezvousSession.init(
            allocator,
            producer,
            rendezvous_config,
        ) catch |err| return err;
        return .{
            .allocator = allocator,
            .stream_id = stream_id,
            .parsed_stream_id = parsed,
            .rendezvous = rendezvous,
            .binding = binding_mod.SrtRegistryBinding.init(registry),
        };
    }

    pub fn deinit(self: *SrtRendezvousRegistrySession) void {
        self.metrics_registration.deinit();
        self.rendezvous.deinit();
        self.allocator.free(self.stream_id);
        self.* = undefined;
    }

    pub fn currentState(self: *const SrtRendezvousRegistrySession) State {
        return self.state;
    }

    pub fn registrySessionId(self: *const SrtRendezvousRegistrySession) ?core.StableId {
        return self.registry_session_id;
    }

    pub fn stats(self: *const SrtRendezvousRegistrySession) ?crypto.srt_session.Stats {
        return self.rendezvous.stats();
    }

    pub fn recordMetricsStableId(
        self: *const SrtRendezvousRegistrySession,
        metrics: *observability.MetricRegistry,
    ) MetricsError!void {
        const session_id = self.registry_session_id orelse return error.MetricsUnavailable;
        var prefix_buffer: [observability.metric_prefix_max_bytes + 1]u8 = undefined;
        const metric_prefix = try observability.stableIdMetricPrefix(
            &prefix_buffer,
            "srt_rendezvous",
            session_id,
        );
        try self.recordMetrics(metrics, metric_prefix);
    }

    pub fn recordMetrics(
        self: *const SrtRendezvousRegistrySession,
        metrics: *observability.MetricRegistry,
        metric_prefix: []const u8,
    ) MetricsError!void {
        const stats_snapshot = self.stats() orelse return error.MetricsUnavailable;
        try srt_metrics.record(stats_snapshot, metrics, metric_prefix);
    }

    pub fn metricsSource(
        self: *SrtRendezvousRegistrySession,
    ) ?metrics_source.MetricsSource {
        const session_id = self.registry_session_id orelse return null;
        return .{
            .session_id = session_id,
            .context = self,
            .refresh = refreshMetrics,
        };
    }

    pub fn registerMetrics(
        self: *SrtRendezvousRegistrySession,
        registry: *metrics_source.ProtocolMetricsRegistry,
    ) metrics_source.SessionAttachError!void {
        const source = self.metricsSource() orelse return error.MetricsUnavailable;
        try self.metrics_registration.attach(registry, source);
    }

    pub fn unregisterMetrics(self: *SrtRendezvousRegistrySession) bool {
        return self.metrics_registration.detach();
    }

    pub fn start(
        self: *SrtRendezvousRegistrySession,
        allocator: std.mem.Allocator,
        now_us: u64,
        timestamp_microseconds: u32,
    ) Error!rivulet_srt.handshake.RendezvousWire {
        if (self.state != .initial) return error.UnexpectedState;
        const wire = self.rendezvous.start(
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

    pub fn retry(
        self: *SrtRendezvousRegistrySession,
        allocator: std.mem.Allocator,
        now_us: u64,
        timestamp_microseconds: u32,
    ) Error!rivulet_srt.handshake.RendezvousWire {
        if (self.state != .handshaking) return error.UnexpectedState;
        const wire = self.rendezvous.retry(
            allocator,
            now_us,
            timestamp_microseconds,
        ) catch |err| {
            self.state = .failed;
            return err;
        };
        if (self.rendezvous.state == .failed) self.state = .failed;
        return wire;
    }

    pub fn handle(
        self: *SrtRendezvousRegistrySession,
        allocator: std.mem.Allocator,
        input: []const u8,
        now_us: u64,
        timestamp_microseconds: u32,
        now_ns: u64,
    ) Error!?rivulet_srt.handshake.RendezvousWire {
        if (self.state != .handshaking) return error.UnexpectedState;
        var wire = self.rendezvous.handle(
            allocator,
            input,
            now_us,
            timestamp_microseconds,
        ) catch |err| {
            self.state = .failed;
            return err;
        };
        if (self.rendezvous.state == .failed) {
            self.state = .failed;
            return wire;
        }
        if (self.rendezvous.state != .established) return wire;
        _ = self.binding.admit(&self.parsed_stream_id, now_ns) catch |err| {
            if (wire) |*owned| owned.deinit(allocator);
            self.rendezvous.close() catch |close_err| return close_err;
            self.state = .failed;
            return err;
        };
        self.registry_session_id = self.binding.registry_session_id;
        self.state = .established;
        return wire;
    }

    pub fn handleDatagram(
        self: *SrtRendezvousRegistrySession,
        allocator: std.mem.Allocator,
        input: []const u8,
        now_us: u64,
        now_ns: u64,
    ) Error!crypto.srt_session.IncomingOutcome {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const outcome = self.rendezvous.handleDatagram(allocator, input, now_us) catch |err| {
            self.state = .failed;
            return err;
        };
        try self.markLiveAfterActivity(now_ns);
        return outcome;
    }

    pub fn enqueueOutbound(
        self: *SrtRendezvousRegistrySession,
        allocator: std.mem.Allocator,
        request: crypto.srt_session.OutboundRequest,
        now_ns: u64,
    ) Error![]u8 {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const wire = self.rendezvous.enqueueOutbound(allocator, request) catch |err| {
            self.state = .failed;
            return err;
        };
        self.markLiveAfterActivity(now_ns) catch |err| {
            allocator.free(wire);
            return err;
        };
        return wire;
    }

    pub fn close(self: *SrtRendezvousRegistrySession, now_ns: u64) Error!void {
        if (self.state == .closed) return error.UnexpectedState;
        self.metrics_registration.deinit();
        if (self.registry_session_id != null) {
            self.binding.close(now_ns) catch |err| {
                self.state = .failed;
                return err;
            };
            self.registry_session_id = null;
        }
        self.rendezvous.close() catch |err| {
            self.state = .failed;
            return err;
        };
        self.state = .closed;
    }

    fn markLiveAfterActivity(self: *SrtRendezvousRegistrySession, now_ns: u64) Error!void {
        if (self.rendezvous.state != .live or self.state == .live) return;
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
        const self: *SrtRendezvousRegistrySession = @ptrCast(@alignCast(context));
        try self.recordMetricsStableId(metrics);
    }
};

test "SRT rendezvous registry session admits stream and marks live" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(8001);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(8002);
    var registry = registry_mod.Registry.init(allocator, 4, 4, 4, registry_random.random(), &events);
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "rendezvous",
    };
    const stream = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = try crypto.srt_stream_id.formatStreamId(allocator, stream_key, .publisher);
    defer allocator.free(stream_id);
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var local = try SrtRendezvousRegistrySession.init(allocator, &registry, &producer, .{
        .handshake = .{
            .local_socket_id = 0x5255_0001,
            .initial_sequence = 100,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .local_cookie = 0x8000_0001,
            .advertised_cipher = .none,
        },
        .media = .{
            .track = media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
            .delivery_delay_us = 100,
        },
        .stream_id = stream_id,
    });
    defer local.deinit();
    var peer = try crypto.srt_rendezvous_session.SrtRendezvousSession.init(
        allocator,
        &producer,
        .{
            .handshake = .{
                .local_socket_id = 0x5255_0002,
                .initial_sequence = 200,
                .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
                .maximum_flow_window = 1_024,
                .local_cookie = 0x4000_0001,
                .advertised_cipher = .none,
            },
            .media = .{
                .track = media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
                .delivery_delay_us = 100,
            },
        },
    );
    defer peer.deinit();

    var local_wave = try local.start(allocator, 0, 100);
    defer local_wave.deinit(allocator);
    var peer_wave = try peer.start(allocator, 0, 110);
    defer peer_wave.deinit(allocator);
    var local_conclusion = (try local.handle(allocator, peer_wave.wire, 120, 120, 121)).?;
    defer local_conclusion.deinit(allocator);
    var peer_conclusion = (try peer.handle(allocator, local_wave.wire, 130, 130)).?;
    defer peer_conclusion.deinit(allocator);
    var local_second = (try local.handle(allocator, peer_conclusion.wire, 140, 140, 141)).?;
    defer local_second.deinit(allocator);
    var peer_hsrsp = (try peer.handle(allocator, local_second.wire, 145, 145)).?;
    defer peer_hsrsp.deinit(allocator);
    var agreement = (try local.handle(allocator, peer_hsrsp.wire, 150, 150, 151)).?;
    defer agreement.deinit(allocator);
    try std.testing.expectEqual(State.established, local.currentState());
    const registry_session_id = local.registrySessionId().?;
    const admitted = registry.sessionById(registry_session_id).?;
    try std.testing.expectEqual(registry_mod.SessionRole.source, admitted.role);
    try std.testing.expectEqual(registry_mod.SessionProtocol.srt, admitted.protocol);
    try std.testing.expect((try peer.handle(allocator, agreement.wire, 150, 150)) == null);

    const wire = try local.enqueueOutbound(allocator, .{
        .payload = "rendezvous",
        .position = .single,
        .ordered = true,
        .message_number = 1,
        .timestamp_microseconds = 1,
        .enqueued_at_microseconds = 1,
    }, 152);
    defer allocator.free(wire);
    try std.testing.expectEqual(State.live, local.currentState());
    try std.testing.expectEqual(
        registry_mod.StreamState.live,
        registry.streamById(stream.id).?.state,
    );
    var metrics = observability.MetricRegistry.init(allocator);
    defer metrics.deinit();
    var prefix_buffer: [observability.metric_prefix_max_bytes + 1]u8 = undefined;
    const prefix = try observability.stableIdMetricPrefix(
        &prefix_buffer,
        "srt_rendezvous",
        registry_session_id,
    );
    var name_buffer: [160]u8 = undefined;
    const metric_name = try std.fmt.bufPrint(&name_buffer, "{s}_sender_packets_sent_total", .{
        prefix,
    });
    var protocol_metrics = metrics_source.ProtocolMetricsRegistry.init(allocator, 1);
    defer protocol_metrics.deinit();
    try local.registerMetrics(&protocol_metrics);
    try std.testing.expectEqual(
        @as(usize, 1),
        try protocol_metrics.refreshAll(&metrics),
    );
    try std.testing.expectEqual(@as(f64, 1), metrics.value(metric_name).?);
    try local.close(153);
    try std.testing.expect(registry.sessionById(registry_session_id) == null);
    try std.testing.expectEqual(State.closed, local.currentState());
    try std.testing.expectEqual(@as(usize, 0), protocol_metrics.count());
}

test "SRT rendezvous registry policy denial closes media state" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(8101);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(8102);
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
        .stream_id = "rendezvous-denied",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = try crypto.srt_stream_id.formatStreamId(allocator, stream_key, .publisher);
    defer allocator.free(stream_id);
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var local = try SrtRendezvousRegistrySession.init(allocator, &registry, &producer, .{
        .handshake = .{
            .local_socket_id = 0x5255_0101,
            .initial_sequence = 100,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .local_cookie = 0x8000_0101,
            .advertised_cipher = .none,
        },
        .media = .{
            .track = media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
            .delivery_delay_us = 100,
        },
        .stream_id = stream_id,
    });
    defer local.deinit();
    var peer = try crypto.srt_rendezvous_session.SrtRendezvousSession.init(
        allocator,
        &producer,
        .{
            .handshake = .{
                .local_socket_id = 0x5255_0102,
                .initial_sequence = 200,
                .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
                .maximum_flow_window = 1_024,
                .local_cookie = 0x4000_0101,
                .advertised_cipher = .none,
            },
            .media = .{
                .track = media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
                .delivery_delay_us = 100,
            },
        },
    );
    defer peer.deinit();

    var local_wave = try local.start(allocator, 0, 100);
    defer local_wave.deinit(allocator);
    var peer_wave = try peer.start(allocator, 0, 110);
    defer peer_wave.deinit(allocator);
    var local_conclusion = (try local.handle(allocator, peer_wave.wire, 120, 120, 121)).?;
    defer local_conclusion.deinit(allocator);
    var peer_conclusion = (try peer.handle(allocator, local_wave.wire, 130, 130)).?;
    defer peer_conclusion.deinit(allocator);
    var local_second = (try local.handle(allocator, peer_conclusion.wire, 140, 140, 141)).?;
    defer local_second.deinit(allocator);
    var peer_hsrsp = (try peer.handle(allocator, local_second.wire, 145, 145)).?;
    defer peer_hsrsp.deinit(allocator);
    try std.testing.expectError(error.PolicyDenied, local.handle(
        allocator,
        peer_hsrsp.wire,
        150,
        150,
        151,
    ));
    try std.testing.expectEqual(State.failed, local.currentState());
    try std.testing.expect(local.rendezvous.data == null);
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
}
