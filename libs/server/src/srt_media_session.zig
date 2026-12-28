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

pub const Error = binding_mod.SrtHandshakeError || crypto.srt_session.SessionError || error{
    UnexpectedState,
};
pub const MetricsError = observability.PublicationError;

pub const State = enum(u8) {
    listening,
    established,
    live,
    closed,
    failed,
};

pub const ProducerResolver = struct {
    context: *anyopaque,
    resolve: *const fn (*anyopaque, core.StableId) core.Error!*media.Pipeline,
    release: *const fn (*anyopaque, core.StableId) void,
};

pub const MediaOptions = struct {
    track: media.Track,
    local_initial_sequence: u32,
    delivery_delay_us: u32 = 120_000,
    use_negotiated_tsbpd_delay: bool = false,
    late_tolerance_us: u32 = 0,
    receive_maximum_packets: usize = 1_024,
    receive_maximum_bytes: usize = 1_048_576,
    send_maximum_packets: usize = 1_024,
    send_maximum_bytes: usize = 1_048_576,
    send_maximum_frame_packets: usize = 1_024,
    send_maximum_frame_bytes: usize = 1_048_576,
    maximum_retransmission_ranges: usize = 64,
    maximum_transmissions: u32 = 4,
    retransmission_timeout_us: u32 = 100_000,
    maximum_packet_age_us: u32 = 1_000_000,
    gap_abandonment_timeout_us: u32 = 200_000,
    keepalive_interval_us: u32 = 10_000_000,
    ack_mode: crypto.srt_session.AckMode = .light,
    ack_every_packets: u32 = 1,
    ack_interval_us: u32 = 0,
    adaptive_ack: bool = false,

    pub fn validate(self: *const MediaOptions) Error!void {
        if (self.track.clock_rate == 0 or !self.track.enabled) return error.InvalidArgument;
        if (self.local_initial_sequence >= rivulet_srt.framing.sequence_modulus) return error.InvalidArgument;
    }
};

/// A listener-side SRT session that activates the media data path only after
/// successful handshake admission. It remains sans-I/O: the adapter owns UDP,
/// retry scheduling, congestion control and any endpoint lifecycle.
pub const SrtMediaServerSession = struct {
    allocator: std.mem.Allocator,
    producer: *media.Pipeline,
    options: MediaOptions,
    handshake: binding_mod.SrtHandshakeSession,
    data: ?crypto.srt_session.SrtMediaSession = null,
    role: ?crypto.srt_stream_id.StreamRole = null,
    state: State = .listening,
    producer_resolver: ?ProducerResolver = null,
    metrics_registration: metrics_source.MetricsRegistration = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        registry: *registry_mod.Registry,
        producer: *media.Pipeline,
        listener: rivulet_srt.handshake.ListenerConfig,
        options: MediaOptions,
    ) Error!SrtMediaServerSession {
        try options.validate();
        var effective_listener = listener;
        effective_listener.initial_sequence = options.local_initial_sequence;
        return .{
            .allocator = allocator,
            .producer = producer,
            .options = options,
            .handshake = try binding_mod.SrtHandshakeSession.init(
                registry,
                effective_listener,
            ),
        };
    }

    pub fn deinit(self: *SrtMediaServerSession) void {
        self.metrics_registration.deinit();
        if (self.data) |*data| data.deinit();
        self.handshake.deinit();
        self.* = undefined;
    }

    pub fn setProducerResolver(
        self: *SrtMediaServerSession,
        resolver: ProducerResolver,
    ) Error!void {
        if (self.state != .listening) return error.UnexpectedState;
        self.producer_resolver = resolver;
    }

    pub fn handleHandshake(
        self: *SrtMediaServerSession,
        allocator: std.mem.Allocator,
        input: []const u8,
        peer_address: [4]u32,
        timestamp_minute: u64,
        now_ns: u64,
    ) Error!binding_mod.SrtHandshakeOutcome {
        if (self.state != .listening) return error.UnexpectedState;
        var outcome = self.handshake.handle(
            allocator,
            input,
            peer_address,
            timestamp_minute,
            now_ns,
        ) catch |err| {
            self.state = .failed;
            return err;
        };
        if (outcome.rejected) {
            self.state = .failed;
            return outcome;
        }
        if (!outcome.established) return outcome;
        const role = outcome.admitted_role orelse {
            outcome.deinit(allocator);
            self.state = .failed;
            return error.UnexpectedState;
        };
        var acquired_stream_id: ?core.StableId = null;
        if (self.producer_resolver) |resolver| {
            const stream_id = self.handshake.binding.stream_id orelse {
                outcome.deinit(allocator);
                self.state = .failed;
                return error.UnexpectedState;
            };
            self.producer = resolver.resolve(resolver.context, stream_id) catch |err| {
                self.handshake.close(now_ns) catch |close_err| {
                    outcome.deinit(allocator);
                    self.state = .failed;
                    return close_err;
                };
                outcome.deinit(allocator);
                self.state = .failed;
                return err;
            };
            acquired_stream_id = stream_id;
        }
        self.activate(role, now_ns) catch |err| {
            if (acquired_stream_id) |stream_id| {
                if (self.producer_resolver) |resolver| {
                    resolver.release(resolver.context, stream_id);
                }
            }
            outcome.deinit(allocator);
            return err;
        };
        return outcome;
    }

    pub fn handleDatagram(
        self: *SrtMediaServerSession,
        allocator: std.mem.Allocator,
        input: []const u8,
        now_us: u64,
        now_ns: u64,
    ) Error!crypto.srt_session.IncomingOutcome {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        const outcome = data.handleDatagram(allocator, input, now_us) catch |err| {
            self.state = .failed;
            return err;
        };
        if (self.state == .established and outcome == .data) {
            self.handshake.markLive(now_ns) catch |err| {
                self.state = .failed;
                return err;
            };
            self.state = .live;
        }
        return outcome;
    }

    pub fn enqueueOutbound(
        self: *SrtMediaServerSession,
        allocator: std.mem.Allocator,
        request: crypto.srt_session.OutboundRequest,
        now_ns: u64,
    ) Error![]u8 {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        const wire = data.enqueueOutbound(allocator, request) catch |err| {
            self.state = .failed;
            return err;
        };
        if (self.state == .established) {
            self.handshake.markLive(now_ns) catch |err| {
                allocator.free(wire);
                self.state = .failed;
                return err;
            };
            self.state = .live;
        }
        return wire;
    }

    pub fn enqueueFrame(
        self: *SrtMediaServerSession,
        allocator: std.mem.Allocator,
        request: crypto.srt_session.OutboundFrameRequest,
        now_ns: u64,
    ) Error!crypto.srt_session.OutboundFrame {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        var frame = data.enqueueFrame(allocator, request) catch |err| {
            self.state = .failed;
            return err;
        };
        if (self.state == .established) {
            self.handshake.markLive(now_ns) catch |mark_err| {
                data.discardMessage(request.message_number) catch |discard_err| {
                    frame.deinit(allocator);
                    self.state = .failed;
                    return discard_err;
                };
                frame.deinit(allocator);
                self.state = .failed;
                return mark_err;
            };
            self.state = .live;
        }
        return frame;
    }

    pub fn pollRetransmissions(
        self: *SrtMediaServerSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) Error!crypto.srt_session.RetransmissionBatch {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        return data.pollRetransmissions(allocator, now_us);
    }

    pub fn pollRetransmissionsPaced(
        self: *SrtMediaServerSession,
        allocator: std.mem.Allocator,
        now_us: u64,
        maximum_bytes: usize,
    ) Error!crypto.srt_session.RetransmissionBatch {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        return data.pollRetransmissionsPaced(allocator, now_us, maximum_bytes);
    }

    pub fn pollDelivery(self: *SrtMediaServerSession, now_us: u64) Error!usize {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        return data.pollDelivery(now_us) catch |err| {
            self.state = .failed;
            return err;
        };
    }

    pub fn pollDeliveryDetailed(
        self: *SrtMediaServerSession,
        now_us: u64,
    ) Error!crypto.srt_session.DeliveryPoll {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        return data.pollDeliveryDetailed(now_us) catch |err| {
            self.state = .failed;
            return err;
        };
    }

    pub fn nextTimerDeadlineUs(self: *const SrtMediaServerSession) ?u64 {
        if (self.state != .established and self.state != .live) return null;
        const data = if (self.data) |*active| active else return null;
        return data.nextTimerDeadlineUs();
    }

    pub fn pollKeepalive(
        self: *SrtMediaServerSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) Error!?[]u8 {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        return data.pollKeepalive(allocator, now_us);
    }

    pub fn pollAck(
        self: *SrtMediaServerSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) Error!?[]u8 {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        return data.pollAck(allocator, now_us);
    }

    pub fn shutdownReceived(self: *const SrtMediaServerSession) bool {
        if (self.data) |data| return data.shutdownReceived();
        return false;
    }

    pub fn peerErrorReceived(self: *const SrtMediaServerSession) ?u32 {
        if (self.data) |data| return data.peerErrorReceived();
        return null;
    }

    pub fn renderShutdown(
        self: *SrtMediaServerSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) Error!?[]u8 {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        return data.renderShutdown(allocator, now_us);
    }

    pub fn noteSendTimeout(self: *SrtMediaServerSession) Error!void {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        data.noteSendTimeout();
    }

    pub fn canSend(self: *SrtMediaServerSession, bytes: usize, now_us: u64) Error!bool {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        return data.canSend(bytes, now_us);
    }

    pub fn consumeSend(self: *SrtMediaServerSession, bytes: usize) Error!void {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        data.consumeSend(bytes) catch |err| return err;
    }

    pub fn srtt(self: *const SrtMediaServerSession) ?u32 {
        if (self.data) |data| return data.srtt();
        return null;
    }

    pub fn stats(self: *const SrtMediaServerSession) ?crypto.srt_session.Stats {
        if (self.data) |data| return data.stats();
        return null;
    }

    pub fn registrySessionId(self: *const SrtMediaServerSession) ?core.StableId {
        return self.handshake.binding.registry_session_id;
    }

    pub fn streamId(self: *const SrtMediaServerSession) ?core.StableId {
        return self.handshake.binding.stream_id;
    }

    pub fn recordMetricsStableId(
        self: *const SrtMediaServerSession,
        metrics: *observability.MetricRegistry,
    ) MetricsError!void {
        const session_id = self.registrySessionId() orelse return error.MetricsUnavailable;
        var prefix_buffer: [observability.metric_prefix_max_bytes + 1]u8 = undefined;
        const metric_prefix = try observability.stableIdMetricPrefix(
            &prefix_buffer,
            "srt_listener",
            session_id,
        );
        try self.recordMetrics(metrics, metric_prefix);
    }

    pub fn recordMetrics(
        self: *const SrtMediaServerSession,
        metrics: *observability.MetricRegistry,
        metric_prefix: []const u8,
    ) MetricsError!void {
        const stats_snapshot = self.stats() orelse return error.MetricsUnavailable;
        try srt_metrics.record(stats_snapshot, metrics, metric_prefix);
    }

    pub fn metricsSource(self: *SrtMediaServerSession) ?metrics_source.MetricsSource {
        const session_id = self.registrySessionId() orelse return null;
        return .{
            .session_id = session_id,
            .context = self,
            .refresh = refreshMetrics,
        };
    }

    pub fn registerMetrics(
        self: *SrtMediaServerSession,
        registry: *metrics_source.ProtocolMetricsRegistry,
    ) metrics_source.SessionAttachError!void {
        const source = self.metricsSource() orelse return error.MetricsUnavailable;
        try self.metrics_registration.attach(registry, source);
    }

    pub fn unregisterMetrics(self: *SrtMediaServerSession) bool {
        return self.metrics_registration.detach();
    }

    pub fn retransmissionTimeout(self: *const SrtMediaServerSession) ?u32 {
        if (self.data) |data| return data.retransmissionTimeout();
        return null;
    }

    pub fn close(self: *SrtMediaServerSession, now_ns: u64) Error!void {
        if (self.state == .closed) return error.UnexpectedState;
        self.metrics_registration.deinit();
        if (self.handshake.binding.hasAdmission()) {
            self.handshake.close(now_ns) catch |err| {
                self.state = .failed;
                return err;
            };
        }
        if (self.data) |*data| data.deinit();
        self.data = null;
        self.state = .closed;
    }

    fn activate(self: *SrtMediaServerSession, role: crypto.srt_stream_id.StreamRole, now_ns: u64) Error!void {
        if (self.data != null) return error.UnexpectedState;
        const listener = &self.handshake.handshake;
        var transmit_key: ?rivulet_srt.crypto.TrafficKey =
            if (listener.transmitKeyMaterial()) |material|
                try material.primaryKey()
            else
                null;
        defer if (transmit_key) |*key| key.deinit();
        var receive_key: ?rivulet_srt.crypto.TrafficKey =
            if (listener.receiveKeyMaterial()) |material|
                try material.primaryKey()
            else
                null;
        defer if (receive_key) |*key| key.deinit();
        const config: crypto.srt_session.Config = .{
            .local_socket_id = listener.config.local_socket_id,
            .peer_socket_id = listener.caller_socket_id,
            .track = self.options.track,
            .sender_initial_sequence = self.options.local_initial_sequence,
            .receiver_initial_sequence = listener.caller_initial_sequence,
            .delivery_delay_us = crypto.srt_caller_session.effectiveDeliveryDelayUs(
                self.options.delivery_delay_us,
                self.options.use_negotiated_tsbpd_delay,
                self.handshake.handshake.localReceiveDelayMs(),
            ),
            .late_tolerance_us = self.options.late_tolerance_us,
            .receive_maximum_packets = self.options.receive_maximum_packets,
            .receive_maximum_bytes = self.options.receive_maximum_bytes,
            .send_maximum_packets = self.options.send_maximum_packets,
            .send_maximum_bytes = self.options.send_maximum_bytes,
            .send_maximum_frame_packets = self.options.send_maximum_frame_packets,
            .send_maximum_frame_bytes = self.options.send_maximum_frame_bytes,
            .maximum_retransmission_ranges = self.options.maximum_retransmission_ranges,
            .maximum_transmissions = self.options.maximum_transmissions,
            .retransmission_timeout_us = self.options.retransmission_timeout_us,
            .maximum_packet_age_us = self.options.maximum_packet_age_us,
            .gap_abandonment_timeout_us = self.options.gap_abandonment_timeout_us,
            .keepalive_interval_us = self.options.keepalive_interval_us,
            .ack_mode = self.options.ack_mode,
            .ack_every_packets = self.options.ack_every_packets,
            .ack_interval_us = self.options.ack_interval_us,
            .adaptive_ack = self.options.adaptive_ack,
            .transmit_key = transmit_key,
            .receive_key = receive_key,
        };
        self.data = crypto.srt_session.SrtMediaSession.init(
            self.allocator,
            self.producer,
            config,
        ) catch |err| {
            self.handshake.close(now_ns) catch |close_err| {
                self.state = .failed;
                return close_err;
            };
            self.state = .failed;
            return err;
        };
        self.data.?.noteActivity(@divTrunc(now_ns, std.time.ns_per_us));
        self.role = role;
        self.state = .established;
    }

    fn refreshMetrics(
        context: *anyopaque,
        metrics: *observability.MetricRegistry,
    ) metrics_source.RefreshError!void {
        const self: *SrtMediaServerSession = @ptrCast(@alignCast(context));
        try self.recordMetricsStableId(metrics);
    }
};

const CountingConsumer = struct {
    frames: usize = 0,
    bytes: usize = 0,

    fn consumer(self: *CountingConsumer) media.Consumer {
        return .{
            .id = 1,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = acceptsTrack,
                .onFrame = consume,
            },
        };
    }

    fn acceptsTrack(_: *anyopaque, _: *const media.Track) bool {
        return true;
    }

    fn consume(pointer: *anyopaque, frame: *const media.Frame) core.Error!void {
        const self: *CountingConsumer = @ptrCast(@alignCast(pointer));
        self.frames += 1;
        self.bytes += frame.bytes().len;
    }
};

test "SRT media server session activates data path and marks registry live" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(4001);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(4002);
    var registry = registry_mod.Registry.init(allocator, 4, 4, 4, registry_random.random(), &events);
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "srt-camera",
    };
    const stream = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = try crypto.srt_stream_id.formatStreamId(allocator, stream_key, .publisher);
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
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var session = try SrtMediaServerSession.init(
        allocator,
        &registry,
        &producer,
        .{
            .local_socket_id = 0x5352_5400,
            .local_address = .{ 0x7f00_0001, 0, 0, 0 },
            .local_port = 9710,
            .advertised_cipher = .aes_128,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .cookie_secret = "srt-cookie-secret",
        },
        .{
            .track = media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
            .local_initial_sequence = 500,
            .delivery_delay_us = 100,
        },
    );
    defer session.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };

    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    var induction_outcome = try session.handleHandshake(
        allocator,
        induction.wire,
        peer_address,
        1,
        2,
    );
    defer induction_outcome.deinit(allocator);
    try std.testing.expect(!induction_outcome.established);
    var conclusion = (try caller.handleResponse(
        allocator,
        induction_outcome.wire,
        peer_address,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);
    var established = try session.handleHandshake(
        allocator,
        conclusion.wire,
        peer_address,
        1,
        3,
    );
    defer established.deinit(allocator);
    try std.testing.expect(established.established);
    try std.testing.expectEqual(State.established, session.state);
    const confirmation = try caller.handleResponse(
        allocator,
        established.wire,
        peer_address,
        300,
        300,
    );
    try std.testing.expect(confirmation == null);

    const frame_wire = try rivulet_srt.framing.encodeData(allocator, .{
        .sequence = 100,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 0,
        .destination_socket_id = 0x5352_5400,
        .payload = "frame",
    });
    defer allocator.free(frame_wire);
    const outcome = try session.handleDatagram(allocator, frame_wire, 100, 4);
    try std.testing.expectEqual(@as(usize, 0), outcome.data.published_count);
    defer allocator.free(outcome.data.ack_wire.?);
    try std.testing.expectEqual(@as(usize, 1), try session.pollDelivery(200));
    try std.testing.expectEqual(@as(usize, 1), counting.frames);
    try std.testing.expectEqual(State.live, session.state);
    try std.testing.expectEqual(registry_mod.StreamState.live, registry.streamById(stream.id).?.state);

    const outbound = try session.enqueueOutbound(allocator, .{
        .payload = "reply",
        .position = .single,
        .ordered = true,
        .message_number = 2,
        .timestamp_microseconds = 1,
        .enqueued_at_microseconds = 5,
    }, 6);
    defer allocator.free(outbound);
    const parsed = try rivulet_srt.framing.parseExact(outbound);
    try std.testing.expectEqual(@as(u32, 500), parsed.data.sequence);

    var metrics = observability.MetricRegistry.init(allocator);
    defer metrics.deinit();
    try session.recordMetrics(&metrics, "srt_listener");
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("srt_listener_received_packets_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("srt_listener_published_packets_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("srt_listener_sender_outstanding_packets").?,
    );
    var stable_prefix_buffer: [observability.metric_prefix_max_bytes + 1]u8 = undefined;
    const stable_prefix = try observability.stableIdMetricPrefix(
        &stable_prefix_buffer,
        "srt_listener",
        session.registrySessionId().?,
    );
    var stable_name_buffer: [160]u8 = undefined;
    const stable_name = try std.fmt.bufPrint(&stable_name_buffer, "{s}_received_packets_total", .{
        stable_prefix,
    });
    var protocol_metrics = metrics_source.ProtocolMetricsRegistry.init(allocator, 1);
    defer protocol_metrics.deinit();
    try session.registerMetrics(&protocol_metrics);
    try std.testing.expectEqual(
        @as(usize, 1),
        try protocol_metrics.refreshAll(&metrics),
    );
    try std.testing.expectEqual(@as(f64, 1), metrics.value(stable_name).?);
    try std.testing.expectError(
        error.InvalidMetricPrefix,
        session.recordMetrics(&metrics, "invalid-prefix"),
    );

    try session.close(7);
    try std.testing.expectEqual(State.closed, session.state);
    try std.testing.expectEqual(@as(usize, 0), protocol_metrics.count());
    try std.testing.expectError(
        error.MetricsUnavailable,
        session.recordMetrics(&metrics, "srt_listener"),
    );
}

test "SRT server session decrypts caller media and encrypts replies" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(4101);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        32,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(4102);
    var registry = registry_mod.Registry.init(
        allocator,
        4,
        4,
        4,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "srt-encrypted",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        stream_key,
        .publisher,
    );
    defer allocator.free(stream_id);
    var caller_random = std.Random.DefaultPrng.init(4103);
    var caller = try rivulet_srt.handshake.CallerHandshake.init(.{
        .caller_socket_id = 0x1111_1111,
        .initial_sequence = 100,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = stream_id,
        .advertised_cipher = .aes_256,
        .passphrase = "server session secret",
        .random = caller_random.random(),
    });
    defer caller.deinit();
    var listener_random = std.Random.DefaultPrng.init(4104);
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var session = try SrtMediaServerSession.init(
        allocator,
        &registry,
        &producer,
        .{
            .local_socket_id = 0x5352_5400,
            .local_address = .{ 0x7f00_0001, 0, 0, 0 },
            .local_port = 9710,
            .advertised_cipher = .aes_256,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .cookie_secret = "srt-cookie-secret",
            .passphrase = "server session secret",
            .random = listener_random.random(),
        },
        .{
            .track = media.Track.init(
                1,
                .video,
                .h264,
                .annexb_elementary,
                90_000,
            ),
            .local_initial_sequence = 500,
            .delivery_delay_us = 100,
        },
    );
    defer session.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };
    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    var induction_outcome = try session.handleHandshake(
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
    var established = try session.handleHandshake(
        allocator,
        conclusion.wire,
        peer_address,
        1,
        3,
    );
    defer established.deinit(allocator);
    try std.testing.expect(established.established);
    try std.testing.expect(
        (try caller.handleResponse(
            allocator,
            established.wire,
            peer_address,
            300,
            300,
        )) == null,
    );

    var caller_tx = try caller.transmitKeyMaterial().?.primaryKey();
    defer caller_tx.deinit();
    const plaintext = "encrypted frame";
    var ciphertext: [plaintext.len]u8 = undefined;
    try rivulet_srt.crypto.encryptPayload(
        &caller_tx,
        100,
        plaintext,
        &ciphertext,
    );
    const frame_wire = try rivulet_srt.framing.encodeData(allocator, .{
        .sequence = 100,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .even,
        .message_number = 1,
        .timestamp_microseconds = 0,
        .destination_socket_id = 0x5352_5400,
        .payload = &ciphertext,
    });
    defer allocator.free(frame_wire);
    const outcome = try session.handleDatagram(
        allocator,
        frame_wire,
        100,
        4,
    );
    defer allocator.free(outcome.data.ack_wire.?);
    try std.testing.expectEqual(@as(usize, 1), try session.pollDelivery(200));
    try std.testing.expectEqual(@as(usize, 1), counting.frames);
    try std.testing.expectEqual(@as(usize, plaintext.len), counting.bytes);

    const outbound = try session.enqueueOutbound(allocator, .{
        .payload = "encrypted reply",
        .position = .single,
        .ordered = true,
        .message_number = 2,
        .timestamp_microseconds = 1,
        .enqueued_at_microseconds = 5,
    }, 6);
    defer allocator.free(outbound);
    const parsed = try rivulet_srt.framing.parseExact(outbound);
    try std.testing.expectEqual(rivulet_srt.framing.Encryption.even, parsed.data.encryption);
    try std.testing.expect(
        !std.mem.eql(u8, "encrypted reply", parsed.data.payload),
    );
    var caller_rx = try caller.receiveKeyMaterial().?.primaryKey();
    defer caller_rx.deinit();
    var decrypted_reply: ["encrypted reply".len]u8 = undefined;
    try rivulet_srt.crypto.decryptPayload(
        &caller_rx,
        parsed.data.sequence,
        parsed.data.payload,
        &decrypted_reply,
    );
    try std.testing.expectEqualStrings("encrypted reply", &decrypted_reply);
    try std.testing.expectEqual(
        @as(u64, 1),
        session.stats().?.encrypted_packets_received,
    );
    try std.testing.expectEqual(
        @as(u64, 1),
        session.stats().?.encrypted_packets_sent,
    );
}
