const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const srt_pkg = @import("rivulet_srt");
const srt = srt_pkg.framing;
const srt_crypto = srt_pkg.crypto;
const handshake_mod = srt_pkg.handshake;
const data_mod = @import("srt_session.zig");

pub const Error = handshake_mod.HandshakeError || data_mod.SessionError || error{
    UnexpectedState,
};

pub const State = enum(u8) {
    initial,
    handshaking,
    established,
    live,
    closed,
    failed,
};

pub const MediaOptions = struct {
    track: media.Track,
    delivery_delay_us: u32 = 120_000,
    use_negotiated_tsbpd_delay: bool = false,
    late_tolerance_us: u32 = 0,
    receive_maximum_packets: usize = 1_024,
    receive_maximum_bytes: usize = 1_048_576,
    send_maximum_packets: usize = 1_024,
    send_maximum_bytes: usize = 1_048_576,
    maximum_retransmission_ranges: usize = 64,
    maximum_transmissions: u32 = 4,
    retransmission_timeout_us: u32 = 100_000,
    maximum_packet_age_us: u32 = 1_000_000,
    keepalive_interval_us: u32 = 10_000_000,
    ack_mode: data_mod.AckMode = .light,
    ack_every_packets: u32 = 1,
    ack_interval_us: u32 = 0,
    adaptive_ack: bool = false,
};

pub fn effectiveDeliveryDelayUs(
    base_delay_us: u32,
    use_negotiated: bool,
    local_receive_ms: u16,
) u32 {
    if (!use_negotiated) return base_delay_us;
    const negotiated_us = @as(u32, local_receive_ms) * std.time.us_per_ms;
    return @max(base_delay_us, negotiated_us);
}

pub const Config = struct {
    handshake: handshake_mod.CallerConfig,
    media: MediaOptions,
};

pub const SrtCallerSession = struct {
    allocator: std.mem.Allocator,
    producer: *media.Pipeline,
    media: MediaOptions,
    handshake: handshake_mod.CallerHandshake,
    data: ?data_mod.SrtMediaSession = null,
    state: State = .initial,

    pub fn init(
        allocator: std.mem.Allocator,
        producer: *media.Pipeline,
        config: Config,
    ) Error!SrtCallerSession {
        if (config.media.track.clock_rate == 0 or !config.media.track.enabled) {
            return error.InvalidArgument;
        }
        return .{
            .allocator = allocator,
            .producer = producer,
            .media = config.media,
            .handshake = try handshake_mod.CallerHandshake.init(config.handshake),
        };
    }

    pub fn deinit(self: *SrtCallerSession) void {
        if (self.data) |*data| data.deinit();
        self.handshake.deinit();
        self.* = undefined;
    }

    pub fn startHandshake(
        self: *SrtCallerSession,
        allocator: std.mem.Allocator,
        now_us: u64,
        timestamp_microseconds: u32,
    ) Error!handshake_mod.CallerWire {
        if (self.state != .initial) return error.UnexpectedState;
        const wire = self.handshake.start(allocator, now_us, timestamp_microseconds) catch |err| {
            self.state = .failed;
            return err;
        };
        self.state = .handshaking;
        return wire;
    }

    pub fn retryHandshake(
        self: *SrtCallerSession,
        allocator: std.mem.Allocator,
        now_us: u64,
        timestamp_microseconds: u32,
    ) Error!?handshake_mod.CallerWire {
        if (self.state != .handshaking) return error.UnexpectedState;
        return self.handshake.retry(allocator, now_us, timestamp_microseconds) catch |err| {
            self.state = .failed;
            return err;
        };
    }

    pub fn handleHandshake(
        self: *SrtCallerSession,
        allocator: std.mem.Allocator,
        input: []const u8,
        source_address: [4]u32,
        now_us: u64,
        timestamp_microseconds: u32,
    ) Error!?handshake_mod.CallerWire {
        if (self.state != .handshaking) return error.UnexpectedState;
        const wire = self.handshake.handleResponse(
            allocator,
            input,
            source_address,
            now_us,
            timestamp_microseconds,
        ) catch |err| {
            self.state = .failed;
            return err;
        };
        if (self.handshake.state == .rejected) self.state = .failed;
        if (self.handshake.state == .established) {
            self.activate(now_us) catch |err| return err;
        }
        return wire;
    }

    pub fn handleDatagram(
        self: *SrtCallerSession,
        allocator: std.mem.Allocator,
        input: []const u8,
        now_us: u64,
    ) Error!data_mod.IncomingOutcome {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        const outcome = data.handleDatagram(allocator, input, now_us) catch |err| {
            self.state = .failed;
            return err;
        };
        if (outcome == .data and self.state == .established) self.state = .live;
        return outcome;
    }

    pub fn enqueueOutbound(
        self: *SrtCallerSession,
        allocator: std.mem.Allocator,
        request: data_mod.OutboundRequest,
    ) Error![]u8 {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        const data = if (self.data) |*active| active else return error.UnexpectedState;
        const wire = data.enqueueOutbound(allocator, request) catch |err| {
            self.state = .failed;
            return err;
        };
        self.state = .live;
        return wire;
    }

    pub fn enqueueFrame(
        self: *SrtCallerSession,
        allocator: std.mem.Allocator,
        request: data_mod.OutboundFrameRequest,
    ) Error!data_mod.OutboundFrame {
        const data = try self.activeData();
        const frame = data.enqueueFrame(allocator, request) catch |err| {
            self.state = .failed;
            return err;
        };
        self.state = .live;
        return frame;
    }

    pub fn pollRetransmissionsPaced(
        self: *SrtCallerSession,
        allocator: std.mem.Allocator,
        now_us: u64,
        maximum_bytes: usize,
    ) Error!data_mod.RetransmissionBatch {
        return (try self.activeData()).pollRetransmissionsPaced(allocator, now_us, maximum_bytes);
    }

    pub fn pollDelivery(self: *SrtCallerSession, now_us: u64) Error!usize {
        return (try self.activeData()).pollDelivery(now_us);
    }

    pub fn pollKeepalive(
        self: *SrtCallerSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) Error!?[]u8 {
        return (try self.activeData()).pollKeepalive(allocator, now_us);
    }

    pub fn pollAck(
        self: *SrtCallerSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) Error!?[]u8 {
        return (try self.activeData()).pollAck(allocator, now_us);
    }

    pub fn renderShutdown(
        self: *SrtCallerSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) Error!?[]u8 {
        return (try self.activeData()).renderShutdown(allocator, now_us);
    }

    pub fn noteSendTimeout(self: *SrtCallerSession) Error!void {
        (try self.activeData()).noteSendTimeout();
    }

    pub fn srtt(self: *const SrtCallerSession) ?u32 {
        if (self.data) |data| return data.srtt();
        return null;
    }

    pub fn stats(self: *const SrtCallerSession) ?data_mod.Stats {
        if (self.data) |data| return data.stats();
        return null;
    }

    pub fn retransmissionTimeout(self: *const SrtCallerSession) ?u32 {
        if (self.data) |data| return data.retransmissionTimeout();
        return null;
    }

    pub fn close(self: *SrtCallerSession) Error!void {
        if (self.state == .closed) return error.UnexpectedState;
        if (self.data) |*data| data.deinit();
        self.data = null;
        self.state = .closed;
    }

    fn activeData(self: *SrtCallerSession) Error!*data_mod.SrtMediaSession {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        return if (self.data) |*data| data else error.UnexpectedState;
    }

    fn activate(self: *SrtCallerSession, now_us: u64) Error!void {
        const negotiated = self.handshake.negotiated() orelse return error.UnexpectedState;
        var transmit_key: ?srt_crypto.TrafficKey =
            if (self.handshake.transmitKeyMaterial()) |material|
                try material.primaryKey()
            else
                null;
        defer if (transmit_key) |*key| key.deinit();
        var receive_key: ?srt_crypto.TrafficKey =
            if (self.handshake.receiveKeyMaterial()) |material|
                try material.primaryKey()
            else
                null;
        defer if (receive_key) |*key| key.deinit();
        const config: data_mod.Config = .{
            .local_socket_id = self.handshake.config.caller_socket_id,
            .peer_socket_id = negotiated.listener_socket_id,
            .track = self.media.track,
            .sender_initial_sequence = self.handshake.config.initial_sequence,
            .receiver_initial_sequence = self.handshake.listener_initial_sequence,
            .delivery_delay_us = effectiveDeliveryDelayUs(
                self.media.delivery_delay_us,
                self.media.use_negotiated_tsbpd_delay,
                self.handshake.localReceiveDelayMs(),
            ),
            .late_tolerance_us = self.media.late_tolerance_us,
            .receive_maximum_packets = self.media.receive_maximum_packets,
            .receive_maximum_bytes = self.media.receive_maximum_bytes,
            .send_maximum_packets = self.media.send_maximum_packets,
            .send_maximum_bytes = self.media.send_maximum_bytes,
            .maximum_retransmission_ranges = self.media.maximum_retransmission_ranges,
            .maximum_transmissions = self.media.maximum_transmissions,
            .retransmission_timeout_us = self.media.retransmission_timeout_us,
            .maximum_packet_age_us = self.media.maximum_packet_age_us,
            .keepalive_interval_us = self.media.keepalive_interval_us,
            .ack_mode = self.media.ack_mode,
            .ack_every_packets = self.media.ack_every_packets,
            .ack_interval_us = self.media.ack_interval_us,
            .adaptive_ack = self.media.adaptive_ack,
            .transmit_key = transmit_key,
            .receive_key = receive_key,
        };
        self.data = try data_mod.SrtMediaSession.init(self.allocator, self.producer, config);
        self.data.?.noteActivity(now_us);
        self.state = .established;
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

test "SRT negotiated receive delay is applied only when enabled" {
    try std.testing.expectEqual(@as(u32, 50_000), effectiveDeliveryDelayUs(
        50_000,
        false,
        250,
    ));
    try std.testing.expectEqual(@as(u32, 250_000), effectiveDeliveryDelayUs(
        50_000,
        true,
        250,
    ));
    try std.testing.expectEqual(@as(u32, 400_000), effectiveDeliveryDelayUs(
        400_000,
        true,
        250,
    ));
}

test "SRT caller session completes handshake and activates media" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var caller = try SrtCallerSession.init(allocator, &producer, .{
        .handshake = .{
            .caller_socket_id = 0x1111_1111,
            .initial_sequence = 100,
            .maximum_transmission_unit = srt.max_mtu,
            .maximum_flow_window = 1_024,
            .stream_id = "rivulet/acme/live/caller?role=publisher",
            .advertised_cipher = .none,
        },
        .media = .{
            .track = media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
            .delivery_delay_us = 100,
        },
    });
    defer caller.deinit();
    var listener = try handshake_mod.ListenerHandshake.init(.{
        .local_socket_id = 0x5352_5400,
        .local_address = .{ 0x7f00_0001, 0, 0, 0 },
        .local_port = 9710,
        .advertised_cipher = .aes_128,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .cookie_secret = "caller-session-secret",
    });
    defer listener.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };

    var induction = try caller.startHandshake(allocator, 0, 100);
    defer induction.deinit(allocator);
    var listener_reply = try listener.handle(allocator, induction.wire, peer_address, 1);
    defer listener_reply.deinit(allocator);
    var conclusion = (try caller.handleHandshake(
        allocator,
        listener_reply.wire,
        peer_address,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);
    var accepted = try listener.handle(allocator, conclusion.wire, peer_address, 1);
    defer accepted.deinit(allocator);
    const final = try caller.handleHandshake(
        allocator,
        accepted.wire,
        peer_address,
        300,
        300,
    );
    try std.testing.expect(final == null);
    try std.testing.expectEqual(State.established, caller.state);
    try std.testing.expect(caller.data != null);
    var outbound = try caller.enqueueFrame(allocator, .{
        .payload = "caller",
        .message_number = 1,
        .timestamp_microseconds = 1,
        .enqueued_at_microseconds = 1,
    });
    defer outbound.deinit(allocator);
    try std.testing.expect((try caller.pollKeepalive(allocator, 500)) == null);
    const shutdown = (try caller.renderShutdown(allocator, 600)).?;
    defer allocator.free(shutdown);
    try caller.noteSendTimeout();
    try std.testing.expect((caller.srtt()) == null);
    try std.testing.expect(caller.retransmissionTimeout() != null);

    const data = try srt.encodeData(allocator, .{
        .sequence = 1,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 0,
        .destination_socket_id = 0x1111_1111,
        .payload = "caller-media",
    });
    defer allocator.free(data);
    const outcome = try caller.handleDatagram(allocator, data, 100);
    try std.testing.expectEqual(@as(usize, 0), outcome.data.published_count);
    if (outcome.data.ack_wire) |ack| allocator.free(ack);
    try std.testing.expectEqual(State.live, caller.state);
    try std.testing.expectEqual(@as(usize, 1), try caller.pollDelivery(200));
    try std.testing.expectEqual(@as(usize, 1), counting.frames);
    try std.testing.expectEqual(@as(usize, 12), counting.bytes);
    try caller.close();
    try std.testing.expectEqual(State.closed, caller.state);
}

test "SRT caller session activates negotiated encryption keys" {
    const allocator = std.testing.allocator;
    var caller_random = std.Random.DefaultPrng.init(0x43414c4c);
    var listener_random = std.Random.DefaultPrng.init(0x4c495354);
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var caller = try SrtCallerSession.init(allocator, &producer, .{
        .handshake = .{
            .caller_socket_id = 0x1111_1111,
            .initial_sequence = 100,
            .maximum_transmission_unit = srt.max_mtu,
            .maximum_flow_window = 1_024,
            .stream_id = "rivulet/acme/live/encrypted?role=publisher",
            .advertised_cipher = .aes_128,
            .passphrase = "caller-session-secret",
            .random = caller_random.random(),
        },
        .media = .{
            .track = media.Track.init(
                1,
                .video,
                .h264,
                .annexb_elementary,
                90_000,
            ),
            .delivery_delay_us = 100,
        },
    });
    defer caller.deinit();
    var listener = try handshake_mod.ListenerHandshake.init(.{
        .local_socket_id = 0x5352_5400,
        .local_address = .{ 0x7f00_0001, 0, 0, 0 },
        .local_port = 9710,
        .advertised_cipher = .aes_128,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .cookie_secret = "caller-session-secret",
        .passphrase = "caller-session-secret",
        .random = listener_random.random(),
    });
    defer listener.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };

    var induction = try caller.startHandshake(allocator, 0, 100);
    defer induction.deinit(allocator);
    var induction_reply = try listener.handle(
        allocator,
        induction.wire,
        peer_address,
        1,
    );
    defer induction_reply.deinit(allocator);
    var conclusion = (try caller.handleHandshake(
        allocator,
        induction_reply.wire,
        peer_address,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);
    var accepted = try listener.handle(
        allocator,
        conclusion.wire,
        peer_address,
        1,
    );
    defer accepted.deinit(allocator);
    const final = try caller.handleHandshake(
        allocator,
        accepted.wire,
        peer_address,
        300,
        300,
    );
    try std.testing.expect(final == null);
    try std.testing.expect(caller.data != null);
    try std.testing.expect(caller.data.?.transmit_key != null);
    try std.testing.expect(caller.data.?.receive_key != null);

    var outbound = try caller.enqueueFrame(allocator, .{
        .payload = "caller encrypted",
        .message_number = 1,
        .timestamp_microseconds = 0,
        .enqueued_at_microseconds = 1,
    });
    defer outbound.deinit(allocator);
    const parsed = try srt.parseExact(outbound.packets[0]);
    try std.testing.expectEqual(srt.Encryption.even, parsed.data.encryption);
    var listener_rx = try listener.receiveKeyMaterial().?.primaryKey();
    defer listener_rx.deinit();
    var plaintext_buffer: [srt.max_payload]u8 = undefined;
    const plaintext = plaintext_buffer[0..parsed.data.payload.len];
    try srt_crypto.decryptPayload(
        &listener_rx,
        parsed.data.sequence,
        parsed.data.payload,
        plaintext,
    );
    try std.testing.expectEqualStrings("caller encrypted", plaintext);
}
