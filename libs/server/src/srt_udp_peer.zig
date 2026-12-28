const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const crypto = @import("rivulet-crypto-transport");
const session_mod = @import("srt_media_session.zig");
const rivulet_srt = @import("rivulet_srt");

pub const Address = net.Address;

pub const DispatchOutcome = enum {
    handshake_progress,
    established,
    data,
    control,
    ignored,
};

/// A single-peer SRT UDP adapter. It owns the bound datagram socket and routes
/// bytes into the sans-I/O listener session; peer identity is fixed by the
/// first datagram source. IPv4 and IPv6 addresses use the same SRT 4-word CIF.
pub const SrtUdpPeerAdapter = struct {
    pub const maximum_retransmission_bytes_limit: usize = 64 * 1024 * 1024;

    allocator: std.mem.Allocator,
    io: std.Io,
    socket: net.UdpSession,
    session: *session_mod.SrtMediaServerSession,
    peer: ?Address = null,
    maximum_retransmission_bytes_per_poll: usize = 256 * 1024,
    peer_terminated: bool = false,
    datagrams_received: u64 = 0,
    datagrams_sent: u64 = 0,
    handshake_datagrams: u64 = 0,
    media_datagrams: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        socket: net.UdpSession,
        session: *session_mod.SrtMediaServerSession,
    ) SrtUdpPeerAdapter {
        return .{
            .allocator = allocator,
            .io = io,
            .socket = socket,
            .session = session,
        };
    }

    pub fn deinit(self: *SrtUdpPeerAdapter) void {
        self.socket.close(self.io);
        self.* = undefined;
    }

    pub fn localAddress(self: *const SrtUdpPeerAdapter) Address {
        return self.socket.localAddress();
    }

    pub fn peerAddress(self: *const SrtUdpPeerAdapter) ?Address {
        return self.peer;
    }

    pub fn peerTerminated(self: *const SrtUdpPeerAdapter) bool {
        return self.peer_terminated;
    }

    pub fn setMaximumRetransmissionBytesPerPoll(
        self: *SrtUdpPeerAdapter,
        maximum_bytes: usize,
    ) error{InvalidArgument}!void {
        if (maximum_bytes < rivulet_srt.framing.max_mtu or
            maximum_bytes > maximum_retransmission_bytes_limit)
        {
            return error.InvalidArgument;
        }
        self.maximum_retransmission_bytes_per_poll = maximum_bytes;
    }

    /// Receives and dispatches one datagram. The adapter sends every protocol
    /// response before returning; no wire buffers escape this call.
    pub fn receiveAndDispatch(
        self: *SrtUdpPeerAdapter,
        now_us: u64,
        now_ns: u64,
    ) !DispatchOutcome {
        if (self.peer_terminated) return error.InvalidState;
        var received = try self.socket.receive(
            self.io,
            self.allocator,
            65_535,
        );
        defer received.packet.release();
        self.datagrams_received += 1;

        if (self.peer) |*peer| {
            if (!peer.eql(&received.source)) return error.UnexpectedPeer;
        } else {
            self.peer = received.source;
        }
        const peer = self.peer orelse return error.InvalidState;
        const peer_words = addressWords(peer);

        const outcome: DispatchOutcome = switch (self.session.state) {
            .listening => try self.dispatchHandshake(
                received.packet.bytes(),
                received.source,
                peer_words,
                now_ns,
            ),
            .established, .live => try self.dispatchData(
                received.packet.bytes(),
                received.source,
                now_us,
                now_ns,
            ),
            .closed, .failed => return error.InvalidState,
        };
        if (self.session.state == .failed or
            self.session.shutdownReceived() or
            self.session.peerErrorReceived() != null)
        {
            self.peer_terminated = true;
        }
        return outcome;
    }

    pub fn sendRetransmissions(self: *SrtUdpPeerAdapter, now_us: u64) !usize {
        if (self.peer_terminated) return 0;
        const destination = self.peer orelse return 0;
        var batch = try self.session.pollRetransmissionsPaced(
            self.allocator,
            now_us,
            self.maximum_retransmission_bytes_per_poll,
        );
        defer batch.deinit(self.allocator);
        for (batch.packets) |wire| try self.send(destination, wire);
        return batch.packets.len;
    }

    pub fn sendKeepalive(
        self: *SrtUdpPeerAdapter,
        now_us: u64,
    ) !bool {
        if (self.peer_terminated) return false;
        const destination = self.peer orelse return false;
        const wire = try self.session.pollKeepalive(self.allocator, now_us) orelse
            return false;
        defer self.allocator.free(wire);
        try self.send(destination, wire);
        return true;
    }

    pub fn sendShutdown(
        self: *SrtUdpPeerAdapter,
        now_us: u64,
    ) !bool {
        if (self.peer_terminated) return false;
        const destination = self.peer orelse return false;
        const wire = try self.session.renderShutdown(self.allocator, now_us) orelse
            return false;
        defer self.allocator.free(wire);
        try self.send(destination, wire);
        return true;
    }

    fn dispatchHandshake(
        self: *SrtUdpPeerAdapter,
        input: []const u8,
        source: Address,
        peer_words: [4]u32,
        now_ns: u64,
    ) !DispatchOutcome {
        self.handshake_datagrams += 1;
        const timestamp_minute = @as(u64, @intCast(@divFloor(
            std.Io.Clock.real.now(self.io).toSeconds(),
            60,
        )));
        var outcome = try self.session.handleHandshake(
            self.allocator,
            input,
            peer_words,
            timestamp_minute,
            now_ns,
        );
        defer outcome.deinit(self.allocator);
        try self.send(source, outcome.wire);
        return if (outcome.established) .established else .handshake_progress;
    }

    fn dispatchData(
        self: *SrtUdpPeerAdapter,
        input: []const u8,
        source: Address,
        now_us: u64,
        now_ns: u64,
    ) !DispatchOutcome {
        self.media_datagrams += 1;
        var outcome = try self.session.handleDatagram(
            self.allocator,
            input,
            now_us,
            now_ns,
        );
        switch (outcome) {
            .data => |data| {
                if (data.ack_wire) |ack_wire| {
                    defer self.allocator.free(ack_wire);
                    try self.send(source, ack_wire);
                }
                _ = try self.sendRetransmissions(now_us);
                return .data;
            },
            .retransmitted => |*batch| {
                defer batch.deinit(self.allocator);
                for (batch.packets) |wire| try self.send(source, wire);
                return .control;
            },
            .ignored => return .ignored,
            else => return .control,
        }
    }

    pub fn pollDelivery(self: *SrtUdpPeerAdapter, now_us: u64) !usize {
        return self.session.pollDelivery(now_us);
    }

    fn send(
        self: *SrtUdpPeerAdapter,
        destination: Address,
        wire: []const u8,
    ) !void {
        try self.socket.send(self.io, destination, wire);
        self.datagrams_sent += 1;
    }
};

pub fn addressWords(address: Address) [4]u32 {
    return switch (address) {
        .ip4 => |ipv4| .{
            (@as(u32, ipv4.bytes[0]) << 24) |
                (@as(u32, ipv4.bytes[1]) << 16) |
                (@as(u32, ipv4.bytes[2]) << 8) |
                @as(u32, ipv4.bytes[3]),
            0,
            0,
            0,
        },
        .ip6 => |ipv6| .{
            std.mem.readInt(u32, ipv6.bytes[0..4], .big),
            std.mem.readInt(u32, ipv6.bytes[4..8], .big),
            std.mem.readInt(u32, ipv6.bytes[8..12], .big),
            std.mem.readInt(u32, ipv6.bytes[12..16], .big),
        },
    };
}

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

test "SRT UDP peer adapter completes handshake and dispatches media" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var event_random = std.Random.DefaultPrng.init(6101);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(6102);
    var registry = @import("registry.zig").Registry.init(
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
        .stream_id = "udp-srt",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        stream_key,
        .publisher,
    );
    defer allocator.free(stream_id);
    var pipeline = media.Pipeline.init(allocator, 4);
    defer pipeline.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try pipeline.subscribe(&consumer);

    var server_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 1, .low = 1 },
        .{},
    );
    const server_address = server_socket.localAddress();
    const server_words = addressWords(server_address);
    var session = try session_mod.SrtMediaServerSession.init(
        allocator,
        &registry,
        &pipeline,
        .{
            .local_socket_id = 0x5352_5400,
            .local_address = server_words,
            .local_port = server_address.getPort(),
            .advertised_cipher = .none,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .cookie_secret = "udp-peer-cookie-secret",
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
    var adapter = SrtUdpPeerAdapter.init(
        allocator,
        io,
        server_socket,
        &session,
    );
    defer adapter.deinit();
    try std.testing.expectError(
        error.InvalidArgument,
        adapter.setMaximumRetransmissionBytesPerPoll(1_499),
    );
    try adapter.setMaximumRetransmissionBytesPerPoll(1_500);

    var client = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 2, .low = 2 },
        .{},
    );
    defer client.close(io);
    var caller = try rivulet_srt.handshake.CallerHandshake.init(.{
        .caller_socket_id = 0x1111_1111,
        .initial_sequence = 100,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = stream_id,
        .advertised_cipher = .none,
    });
    defer caller.deinit();

    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    try client.send(io, server_address, induction.wire);
    try std.testing.expectEqual(
        DispatchOutcome.handshake_progress,
        try adapter.receiveAndDispatch(1, 1),
    );
    var induction_reply = try client.receive(io, allocator, 65_535);
    defer induction_reply.packet.release();
    var conclusion = (try caller.handleResponse(
        allocator,
        induction_reply.packet.bytes(),
        server_words,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);
    try client.send(io, server_address, conclusion.wire);
    try std.testing.expectEqual(
        DispatchOutcome.established,
        try adapter.receiveAndDispatch(300, 300),
    );
    var accepted = try client.receive(io, allocator, 65_535);
    defer accepted.packet.release();
    try std.testing.expect(
        (try caller.handleResponse(
            allocator,
            accepted.packet.bytes(),
            server_words,
            400,
            400,
        )) == null,
    );

    const outbound = try session.enqueueOutbound(allocator, .{
        .payload = "retransmit",
        .position = .single,
        .ordered = true,
        .message_number = 2,
        .timestamp_microseconds = 1,
        .enqueued_at_microseconds = 1,
    }, 450);
    defer allocator.free(outbound);
    const nak = try rivulet_srt.flow.encodeNakPacket(
        allocator,
        2,
        0x5352_5400,
        &.{.{ .first = 500, .last = 500 }},
    );
    defer allocator.free(nak);
    try client.send(io, server_address, nak);
    try std.testing.expectEqual(
        DispatchOutcome.control,
        try adapter.receiveAndDispatch(450, 450),
    );
    var retransmitted = try client.receive(io, allocator, 65_535);
    defer retransmitted.packet.release();
    const parsed_retransmission = try rivulet_srt.framing.parseExact(
        retransmitted.packet.bytes(),
    );
    try std.testing.expect(parsed_retransmission == .data);
    try std.testing.expectEqual(@as(u32, 500), parsed_retransmission.data.sequence);
    try std.testing.expect(parsed_retransmission.data.retransmitted);

    const frame_wire = try rivulet_srt.framing.encodeData(allocator, .{
        .sequence = 100,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 500,
        .destination_socket_id = 0x5352_5400,
        .payload = "media",
    });
    defer allocator.free(frame_wire);
    try client.send(io, server_address, frame_wire);
    try std.testing.expectEqual(
        DispatchOutcome.data,
        try adapter.receiveAndDispatch(600, 600),
    );
    try std.testing.expectEqual(@as(usize, 1), try adapter.pollDelivery(700));
    try std.testing.expectEqual(@as(usize, 1), counting.frames);
    var ack = try client.receive(io, allocator, 65_535);
    defer ack.packet.release();
    const parsed_ack = try rivulet_srt.framing.parseExact(ack.packet.bytes());
    try std.testing.expect(parsed_ack == .control);

    const shutdown = try rivulet_srt.framing.encodeControl(allocator, .{
        .control_type = .shutdown,
        .subtype = 0,
        .type_specific_info = 0,
        .timestamp_microseconds = 800,
        .destination_socket_id = 0x5352_5400,
        .payload = &.{},
    });
    defer allocator.free(shutdown);
    try client.send(io, server_address, shutdown);
    try std.testing.expectEqual(
        DispatchOutcome.control,
        try adapter.receiveAndDispatch(800, 800),
    );
    try std.testing.expect(adapter.peerTerminated());
    try std.testing.expect(session.shutdownReceived());
    try std.testing.expectError(
        error.InvalidState,
        adapter.receiveAndDispatch(900, 900),
    );
    try std.testing.expect(!(try adapter.sendKeepalive(850)));
    try std.testing.expect(!(try adapter.sendShutdown(850)));
    try std.testing.expectEqual(@as(usize, 0), try adapter.sendRetransmissions(850));
    try std.testing.expectEqual(@as(u64, 5), adapter.datagrams_received);
    try std.testing.expectEqual(@as(u64, 4), adapter.datagrams_sent);
}

test "SRT address words encode IPv4 and IPv6 CIF addresses" {
    const ipv4 = addressWords(.{ .ip4 = .loopback(9_710) });
    try std.testing.expectEqual(@as([4]u32, .{ 0x7f00_0001, 0, 0, 0 }), ipv4);
    const ipv6 = addressWords(.{ .ip6 = .loopback(9_710) });
    try std.testing.expectEqual(@as([4]u32, .{ 0, 0, 0, 1 }), ipv6);
}
