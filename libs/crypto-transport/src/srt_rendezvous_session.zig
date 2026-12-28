const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const srt_pkg = @import("rivulet_srt");
const srt = srt_pkg.framing;
const srt_crypto = srt_pkg.crypto;
const handshake_mod = srt_pkg.handshake;
const data_mod = @import("srt_session.zig");
const caller_session = @import("srt_caller_session.zig");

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

pub const MediaOptions = caller_session.MediaOptions;

pub const Config = struct {
    handshake: handshake_mod.RendezvousConfig,
    media: MediaOptions,
};

pub const SrtRendezvousSession = struct {
    allocator: std.mem.Allocator,
    producer: *media.Pipeline,
    media: MediaOptions,
    handshake: handshake_mod.RendezvousHandshake,
    data: ?data_mod.SrtMediaSession = null,
    state: State = .initial,

    pub fn init(
        allocator: std.mem.Allocator,
        producer: *media.Pipeline,
        config: Config,
    ) Error!SrtRendezvousSession {
        if (config.media.track.clock_rate == 0 or !config.media.track.enabled) {
            return error.InvalidArgument;
        }
        return .{
            .allocator = allocator,
            .producer = producer,
            .media = config.media,
            .handshake = try handshake_mod.RendezvousHandshake.init(config.handshake),
        };
    }

    pub fn deinit(self: *SrtRendezvousSession) void {
        if (self.data) |*data| data.deinit();
        self.handshake.deinit();
        self.* = undefined;
    }

    pub fn start(
        self: *SrtRendezvousSession,
        allocator: std.mem.Allocator,
        now_us: u64,
        timestamp_microseconds: u32,
    ) Error!handshake_mod.RendezvousWire {
        if (self.state != .initial) return error.UnexpectedState;
        const wire = self.handshake.start(allocator, now_us, timestamp_microseconds) catch |err| {
            self.state = .failed;
            return err;
        };
        self.state = .handshaking;
        return wire;
    }

    pub fn retry(
        self: *SrtRendezvousSession,
        allocator: std.mem.Allocator,
        now_us: u64,
        timestamp_microseconds: u32,
    ) Error!handshake_mod.RendezvousWire {
        if (self.state != .handshaking) return error.UnexpectedState;
        return self.handshake.retry(allocator, now_us, timestamp_microseconds) catch |err| {
            self.state = .failed;
            return err;
        };
    }

    pub fn handle(
        self: *SrtRendezvousSession,
        allocator: std.mem.Allocator,
        input: []const u8,
        now_us: u64,
        timestamp_microseconds: u32,
    ) Error!?handshake_mod.RendezvousWire {
        if (self.state != .handshaking) return error.UnexpectedState;
        const wire = self.handshake.handle(
            allocator,
            input,
            now_us,
            timestamp_microseconds,
        ) catch |err| {
            self.state = .failed;
            return err;
        };
        if (self.handshake.state == .connected) {
            self.activate(now_us) catch |err| return err;
        } else if (self.handshake.state == .rejected) {
            self.state = .failed;
        }
        return wire;
    }

    pub fn handleDatagram(
        self: *SrtRendezvousSession,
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
        self: *SrtRendezvousSession,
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
        self: *SrtRendezvousSession,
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
        self: *SrtRendezvousSession,
        allocator: std.mem.Allocator,
        now_us: u64,
        maximum_bytes: usize,
    ) Error!data_mod.RetransmissionBatch {
        return (try self.activeData()).pollRetransmissionsPaced(allocator, now_us, maximum_bytes);
    }

    pub fn pollDelivery(self: *SrtRendezvousSession, now_us: u64) Error!usize {
        return (try self.activeData()).pollDelivery(now_us);
    }

    pub fn pollKeepalive(
        self: *SrtRendezvousSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) Error!?[]u8 {
        return (try self.activeData()).pollKeepalive(allocator, now_us);
    }

    pub fn pollAck(
        self: *SrtRendezvousSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) Error!?[]u8 {
        return (try self.activeData()).pollAck(allocator, now_us);
    }

    pub fn renderShutdown(
        self: *SrtRendezvousSession,
        allocator: std.mem.Allocator,
        now_us: u64,
    ) Error!?[]u8 {
        return (try self.activeData()).renderShutdown(allocator, now_us);
    }

    pub fn noteSendTimeout(self: *SrtRendezvousSession) Error!void {
        (try self.activeData()).noteSendTimeout();
    }

    pub fn srtt(self: *const SrtRendezvousSession) ?u32 {
        if (self.data) |data| return data.srtt();
        return null;
    }

    pub fn stats(self: *const SrtRendezvousSession) ?data_mod.Stats {
        if (self.data) |data| return data.stats();
        return null;
    }

    pub fn retransmissionTimeout(self: *const SrtRendezvousSession) ?u32 {
        if (self.data) |data| return data.retransmissionTimeout();
        return null;
    }

    pub fn close(self: *SrtRendezvousSession) Error!void {
        if (self.state == .closed) return error.UnexpectedState;
        if (self.data) |*data| data.deinit();
        self.data = null;
        self.state = .closed;
    }

    fn activeData(self: *SrtRendezvousSession) Error!*data_mod.SrtMediaSession {
        if (self.state != .established and self.state != .live) return error.UnexpectedState;
        return if (self.data) |*data| data else error.UnexpectedState;
    }

    fn activate(self: *SrtRendezvousSession, now_us: u64) Error!void {
        if (self.handshake.peer_socket_id == 0) return error.UnexpectedState;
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
            .local_socket_id = self.handshake.config.local_socket_id,
            .peer_socket_id = self.handshake.peer_socket_id,
            .track = self.media.track,
            .sender_initial_sequence = self.handshake.config.initial_sequence,
            .receiver_initial_sequence = self.handshake.peer_initial_sequence,
            .delivery_delay_us = caller_session.effectiveDeliveryDelayUs(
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

    fn consume(pointer: *anyopaque, _: *const media.Frame) core.Error!void {
        const self: *CountingConsumer = @ptrCast(@alignCast(pointer));
        self.frames += 1;
    }
};

fn testConfig(socket_id: u32, cookie: u32, initial_sequence: u32) Config {
    return .{
        .handshake = .{
            .local_socket_id = socket_id,
            .initial_sequence = initial_sequence,
            .maximum_transmission_unit = srt.max_mtu,
            .maximum_flow_window = 1_024,
            .local_cookie = cookie,
            .advertised_cipher = .none,
        },
        .media = .{
            .track = media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
            .delivery_delay_us = 100,
        },
    };
}

test "SRT rendezvous session connects and activates media" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    var alice = try SrtRendezvousSession.init(
        allocator,
        &producer,
        testConfig(0x5255_0001, 0x8000_0001, 100),
    );
    defer alice.deinit();
    var bob = try SrtRendezvousSession.init(
        allocator,
        &producer,
        testConfig(0x5255_0002, 0x4000_0001, 200),
    );
    defer bob.deinit();

    var alice_wave = try alice.start(allocator, 0, 100);
    defer alice_wave.deinit(allocator);
    var bob_wave = try bob.start(allocator, 0, 110);
    defer bob_wave.deinit(allocator);
    var alice_conclusion = (try alice.handle(allocator, bob_wave.wire, 120, 120)).?;
    defer alice_conclusion.deinit(allocator);
    var bob_conclusion = (try bob.handle(allocator, alice_wave.wire, 130, 130)).?;
    defer bob_conclusion.deinit(allocator);
    var alice_second = (try alice.handle(allocator, bob_conclusion.wire, 140, 140)).?;
    defer alice_second.deinit(allocator);
    var bob_hsrsp = (try bob.handle(allocator, alice_second.wire, 145, 145)).?;
    defer bob_hsrsp.deinit(allocator);
    var agreement = (try alice.handle(allocator, bob_hsrsp.wire, 150, 150)).?;
    defer agreement.deinit(allocator);
    try std.testing.expectEqual(State.established, alice.state);
    try std.testing.expect((try bob.handle(allocator, agreement.wire, 150, 150)) == null);
    try std.testing.expectEqual(State.established, bob.state);
    var outbound = try alice.enqueueFrame(allocator, .{
        .payload = "rendezvous-out",
        .message_number = 2,
        .timestamp_microseconds = 2,
        .enqueued_at_microseconds = 2,
    });
    defer outbound.deinit(allocator);
    try std.testing.expect((try alice.pollKeepalive(allocator, 500)) == null);
    const shutdown = (try alice.renderShutdown(allocator, 600)).?;
    defer allocator.free(shutdown);
    try alice.noteSendTimeout();
    try std.testing.expect((alice.srtt()) == null);
    try std.testing.expect(alice.retransmissionTimeout() != null);

    const data = try srt.encodeData(allocator, .{
        .sequence = 200,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 0,
        .destination_socket_id = 0x5255_0001,
        .payload = "rendezvous",
    });
    defer allocator.free(data);
    const outcome = try alice.handleDatagram(allocator, data, 100);
    if (outcome.data.ack_wire) |ack| allocator.free(ack);
    try std.testing.expectEqual(State.live, alice.state);
    try std.testing.expectEqual(@as(usize, 1), try alice.pollDelivery(200));
    try std.testing.expectEqual(@as(usize, 1), counting.frames);
    try alice.close();
    try bob.close();
}
