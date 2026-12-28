const std = @import("std");
const rivulet_core = @import("rivulet-core");
const rivulet_net = @import("rivulet-net");
const rivulet_media = @import("rivulet-media");
const rivulet_server = @import("rivulet-server");
const rivulet_crypto_transport = @import("rivulet-crypto-transport");
const endpoints = @import("../endpoints.zig");
const turn = @import("../services/turn.zig");
const webrtc = @import("../services/webrtc.zig");

const webrtc_stun = @import("rivulet_stun");
const webrtc_turn = @import("rivulet_turn");
const rivulet_sdp = @import("rivulet_sdp");
const TurnRuntime = turn.TurnRuntime;
const WebRtcRuntime = webrtc.WebRtcRuntime;
const stunEndpointFromAddress = endpoints.stunEndpointFromAddress;

pub const webrtc_runtime_test_certificate_hex =
    "3082012c3081d4020900a59883e2b2b9348b300a06082a8648ce3d040302301e311c301a06035504030c13526976756c65742057656252544320546573743020170d3236313232303036303832355a180f32303534303530373036303832355a301e311c301a06035504030c13526976756c65742057656252544320546573743059301306072a8648ce3d020106082a8648ce3d03010703420004645a0bb74230298063cbba3b2b3585c3f5362e4678e84868b7d04ae875b02eb3c6acfb4dc89b5fb30d5fdec5eeba1143c15630c529b5f0105fcea694ce5893ec300a06082a8648ce3d040302034700304402206baa4ad5099d2b479ae7e99a487b0c5b3b39c9c82e920782d0e6563c4e0c4ae702206e00641d2fd655eff2363a1baa327e2efa8e20aadbd8dd85336684963607cbd2";
pub const webrtc_runtime_test_private_key_hex =
    "a2f21dcf5e7e8ac50333766999c1fd714e3df15f28dc0943e23150e5e7d60252";

pub const TurnLoopbackChannelBinding = struct {
    channel: u16,
    peer: webrtc_stun.Endpoint,
};

pub const TurnLoopbackOutbound = struct {
    peer: webrtc_stun.Endpoint,
    payload: []u8,
    channel: ?u16 = null,

    pub fn deinit(self: *TurnLoopbackOutbound, allocator: std.mem.Allocator) void {
        allocator.free(self.payload);
        self.* = undefined;
    }
};

pub const TurnLoopbackServer = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: rivulet_net.UdpSession,
    key: [16]u8,
    relayed: webrtc_stun.Endpoint,
    client_address: ?rivulet_net.Address = null,
    next_indication: u8 = 1,
    channel_bindings: std.ArrayListUnmanaged(TurnLoopbackChannelBinding) = .empty,

    pub fn init(allocator: std.mem.Allocator, io: std.Io) !TurnLoopbackServer {
        var socket = try rivulet_net.UdpSession.bind(
            io,
            .{ .ip4 = .loopback(0) },
            .{ .high = 0x5455_524e, .low = 0x20 },
            .{},
        );
        errdefer socket.close(io);
        return .{
            .allocator = allocator,
            .io = io,
            .socket = socket,
            .key = webrtc_turn.attributes.deriveLongTermCredentialKey(
                "user",
                "realm",
                "pass",
            ),
            .relayed = .{
                .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
                .port = 49_152,
            },
        };
    }

    pub fn deinit(self: *TurnLoopbackServer) void {
        self.channel_bindings.deinit(self.allocator);
        self.socket.close(self.io);
        self.* = undefined;
    }

    pub fn localAddress(self: *const TurnLoopbackServer) rivulet_net.Address {
        return self.socket.localAddress();
    }

    pub fn endpoint(self: *const TurnLoopbackServer) webrtc_stun.Endpoint {
        const address = self.socket.localAddress();
        return stunEndpointFromAddress(address, address.getPort()) orelse unreachable;
    }

    pub fn respondAllocate(self: *TurnLoopbackServer) !void {
        var received = try self.socket.receive(
            self.io,
            self.allocator,
            65_535,
        );
        defer received.packet.release();
        const message = try webrtc_stun.parseExact(received.packet.bytes());
        try std.testing.expectEqual(webrtc_stun.Method.allocate, message.method);
        try message.validateMessageIntegrity(&self.key);
        self.client_address = received.source;
        const reply = try buildTurnLoopbackAllocateSuccess(
            self.allocator,
            message.transaction_id,
            &self.key,
            self.relayed,
            600,
        );
        defer self.allocator.free(reply);
        try self.socket.send(self.io, received.source, reply);
    }

    pub fn processOne(self: *TurnLoopbackServer) !?TurnLoopbackOutbound {
        var received = try self.socket.receive(
            self.io,
            self.allocator,
            65_535,
        );
        defer received.packet.release();
        const bytes = received.packet.bytes();
        if (bytes.len != 0 and (bytes[0] & 0xC0) == 0x40) {
            const channel_data = try webrtc_turn.framing.parseChannelDataExact(bytes);
            const peer = self.peerForChannel(channel_data.channel) orelse
                return error.ChannelNotBound;
            const payload = try self.allocator.dupe(u8, channel_data.data);
            return .{
                .peer = peer,
                .payload = payload,
                .channel = channel_data.channel,
            };
        }
        const message = try webrtc_stun.parseExact(bytes);
        switch (message.method) {
            .create_permission => {
                try message.validateMessageIntegrity(&self.key);
                const reply = try buildTurnLoopbackSimpleSuccess(
                    self.allocator,
                    message.transaction_id,
                    .create_permission,
                    &self.key,
                );
                defer self.allocator.free(reply);
                try self.socket.send(self.io, received.source, reply);
                return null;
            },
            .channel_bind => {
                try message.validateMessageIntegrity(&self.key);
                const channel_attribute = (try message.find(
                    webrtc_turn.attributes.attribute_channel_number,
                )) orelse return error.MissingAttribute;
                const channel = try webrtc_turn.attributes.parseChannelNumber(
                    channel_attribute.value,
                );
                const peer_attribute = (try message.find(
                    webrtc_turn.attributes.attribute_xor_peer_address,
                )) orelse return error.MissingAttribute;
                const peer = try webrtc_turn.attributes.parseXorPeerAddress(
                    peer_attribute.value,
                    message.transaction_id,
                );
                try self.recordChannelBinding(channel, peer);
                const reply = try buildTurnLoopbackSimpleSuccess(
                    self.allocator,
                    message.transaction_id,
                    .channel_bind,
                    &self.key,
                );
                defer self.allocator.free(reply);
                try self.socket.send(self.io, received.source, reply);
                return null;
            },
            .send => {
                const peer_attribute =
                    (try message.find(webrtc_turn.attributes.attribute_xor_peer_address)) orelse
                    return error.MissingAttribute;
                const data_attribute =
                    (try message.find(webrtc_turn.attributes.attribute_data)) orelse
                    return error.MissingAttribute;
                const peer = try webrtc_turn.attributes.parseXorPeerAddress(
                    peer_attribute.value,
                    message.transaction_id,
                );
                const payload = try self.allocator.dupe(u8, data_attribute.value);
                return .{ .peer = peer, .payload = payload };
            },
            else => return error.UnexpectedMessage,
        }
    }

    pub fn nextOutbound(self: *TurnLoopbackServer) !TurnLoopbackOutbound {
        while (true) {
            if (try self.processOne()) |outbound| return outbound;
        }
    }

    pub fn deliver(
        self: *TurnLoopbackServer,
        peer: webrtc_stun.Endpoint,
        payload: []const u8,
    ) !void {
        const client_address = self.client_address orelse
            return error.PeerNotEstablished;
        if (self.channelForPeer(peer)) |channel| {
            const wire = try webrtc_turn.framing.encodeChannelData(
                self.allocator,
                channel,
                payload,
            );
            defer self.allocator.free(wire);
            try self.socket.send(self.io, client_address, wire);
            return;
        }
        var transaction: [webrtc_stun.transaction_id_length]u8 = @splat(0);
        transaction[0] = 0x80;
        transaction[transaction.len - 1] = self.next_indication;
        self.next_indication +%= 1;
        const wire = try buildTurnLoopbackDataIndication(
            self.allocator,
            transaction,
            peer,
            payload,
            &self.key,
        );
        defer self.allocator.free(wire);
        try self.socket.send(self.io, client_address, wire);
    }

    pub fn channelForPeer(
        self: *const TurnLoopbackServer,
        peer: webrtc_stun.Endpoint,
    ) ?u16 {
        for (self.channel_bindings.items) |binding| {
            if (turnLoopbackEndpointsEqual(binding.peer, peer)) {
                return binding.channel;
            }
        }
        return null;
    }

    pub fn peerForChannel(
        self: *const TurnLoopbackServer,
        channel: u16,
    ) ?webrtc_stun.Endpoint {
        for (self.channel_bindings.items) |binding| {
            if (binding.channel == channel) return binding.peer;
        }
        return null;
    }

    pub fn recordChannelBinding(
        self: *TurnLoopbackServer,
        channel: u16,
        peer: webrtc_stun.Endpoint,
    ) !void {
        for (self.channel_bindings.items) |*binding| {
            if (binding.channel == channel) {
                binding.peer = peer;
                return;
            }
        }
        try self.channel_bindings.append(self.allocator, .{
            .channel = channel,
            .peer = peer,
        });
    }
};

fn turnLoopbackEndpointsEqual(
    left: webrtc_stun.Endpoint,
    right: webrtc_stun.Endpoint,
) bool {
    return left.port == right.port and left.address.eql(right.address);
}

fn buildTurnLoopbackAllocateSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [webrtc_stun.transaction_id_length]u8,
    key: []const u8,
    relayed: webrtc_stun.Endpoint,
    lifetime: u32,
) ![]u8 {
    var builder = try webrtc_stun.Builder.init(
        allocator,
        .success_response,
        .allocate,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(
        webrtc_turn.attributes.attribute_xor_relayed_address,
        relayed,
    );
    const lifetime_value = webrtc_turn.attributes.encodeLifetime(lifetime);
    try builder.addAttribute(webrtc_turn.attributes.attribute_lifetime, &lifetime_value);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildTurnLoopbackSimpleSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [webrtc_stun.transaction_id_length]u8,
    method: webrtc_stun.Method,
    key: []const u8,
) ![]u8 {
    var builder = try webrtc_stun.Builder.init(
        allocator,
        .success_response,
        method,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildTurnLoopbackDataIndication(
    allocator: std.mem.Allocator,
    transaction_id: [webrtc_stun.transaction_id_length]u8,
    peer: webrtc_stun.Endpoint,
    payload: []const u8,
    key: []const u8,
) ![]u8 {
    var builder = try webrtc_stun.Builder.init(
        allocator,
        .indication,
        .data,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(webrtc_turn.attributes.attribute_xor_peer_address, peer);
    try builder.addAttribute(webrtc_turn.attributes.attribute_data, payload);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

pub fn pumpTurnLoopback(
    allocator: std.mem.Allocator,
    turn_runtime: *TurnRuntime,
    webrtc_runtime: *WebRtcRuntime,
    now_us: u64,
) !void {
    const received_optional = try turn_runtime.receiveAndDispatch(now_us);
    if (received_optional) |received_value| {
        var received = received_value;
        defer received.deinit(allocator);
        try webrtc_runtime.dispatchRelayedData(
            &received,
            now_us,
            now_us * std.time.ns_per_us,
        );
    }
}

pub fn webrtcRuntimeTestSequence(start: u8, comptime length: usize) [length]u8 {
    var output: [length]u8 = undefined;
    for (&output, 0..) |*byte, index| {
        byte.* = start +% @as(u8, @intCast(index));
    }
    return output;
}

pub fn webrtcRuntimeTestDecodeFixed(comptime length: usize, hex: []const u8) ![length]u8 {
    var buffer: [length]u8 = undefined;
    const decoded = std.fmt.hexToBytes(&buffer, hex) catch return error.InvalidTestVector;
    if (decoded.len != length) return error.InvalidTestVector;
    return buffer;
}

pub fn webrtcRuntimeTestTransaction(
    value: u8,
) [webrtc_stun.transaction_id_length]u8 {
    var transaction: [webrtc_stun.transaction_id_length]u8 = @splat(value);
    transaction[0] = value;
    transaction[transaction.len - 1] = value +% 1;
    return transaction;
}

pub fn buildWebRtcRuntimeTestOffer(
    allocator: std.mem.Allocator,
    fingerprint: rivulet_sdp.Fingerprint,
    ufrag: []const u8,
    password: []const u8,
    direction: []const u8,
) ![]u8 {
    const fingerprint_text = try fingerprint.format(allocator);
    defer allocator.free(fingerprint_text);
    return allocator.print(
        "v=0\r\n" ++
            "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
            "s=Rivulet WebRTC Test\r\n" ++
            "t=0 0\r\n" ++
            "a=ice-ufrag:{s}\r\n" ++
            "a=ice-pwd:{s}\r\n" ++
            "a=fingerprint:sha-256 {s}\r\n" ++
            "a=setup:actpass\r\n" ++
            "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
            "c=IN IP4 0.0.0.0\r\n" ++
            "a=mid:0\r\n" ++
            "a={s}\r\n" ++
            "a=rtcp-mux\r\n" ++
            "a=rtpmap:96 H264/90000\r\n" ++
            "a=fmtp:96 level-asymmetry-allowed=1;packetization-mode=1\r\n",
        .{ ufrag, password, fingerprint_text, direction },
    );
}

pub fn buildWebRtcRuntimeTestBindingRequest(
    allocator: std.mem.Allocator,
    transaction_id: [webrtc_stun.transaction_id_length]u8,
    username: []const u8,
    password: []const u8,
    use_candidate: bool,
) ![]u8 {
    const stun = webrtc_stun;
    var builder = try stun.Builder.init(allocator, .request, .binding, transaction_id);
    defer builder.deinit();
    try builder.addText(stun.attribute_username, username);
    var priority: [4]u8 = undefined;
    std.mem.writeInt(u32, &priority, 1_234_567, .big);
    try builder.addAttribute(stun.attribute_priority, &priority);
    var tie_breaker: [8]u8 = undefined;
    std.mem.writeInt(u64, &tie_breaker, 0x1234_5678_9abc_def0, .big);
    try builder.addAttribute(stun.attribute_ice_controlling, &tie_breaker);
    if (use_candidate) try builder.addAttribute(stun.attribute_use_candidate, &.{});
    try builder.addText(stun.attribute_software, "Rivulet Test");
    try builder.addMessageIntegrity(password);
    try builder.addFingerprint();
    return builder.finish();
}

pub fn completeWebRtcRuntimeTestDtlsHandshake(
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: *rivulet_net.UdpSession,
    listener: *rivulet_server.WebRtcUdpListener,
    listener_address: rivulet_net.Address,
    client: *rivulet_crypto_transport.webrtc_dtls_transport.WebRtcDtlsTransport,
    base_us: u64,
) !void {
    var client_start = try client.startDtls();
    defer client_start.deinit(allocator);
    const client_hello = client_start.datagram orelse return error.TestExpectedDatagram;
    try socket.send(io, listener_address, client_hello);
    _ = try listener.receiveAndDispatch(
        base_us,
        base_us * std.time.ns_per_us,
    );

    var hvr = try socket.receive(io, allocator, 65_535);
    defer hvr.packet.release();
    var second_hello = try client.handleDatagram(
        hvr.packet.bytes(),
        base_us + 100,
    );
    defer second_hello.deinit(allocator);
    try std.testing.expect(second_hello == .dtls);
    try socket.send(io, listener_address, second_hello.dtls.datagram.?);
    _ = try listener.receiveAndDispatch(
        base_us + 200,
        (base_us + 200) * std.time.ns_per_us,
    );

    var server_flight = try socket.receive(io, allocator, 65_535);
    defer server_flight.packet.release();
    var client_flight = try client.handleDatagram(
        server_flight.packet.bytes(),
        base_us + 300,
    );
    defer client_flight.deinit(allocator);
    try std.testing.expect(client_flight == .dtls);
    try socket.send(io, listener_address, client_flight.dtls.datagram.?);
    _ = try listener.receiveAndDispatch(
        base_us + 400,
        (base_us + 400) * std.time.ns_per_us,
    );

    var server_finished = try socket.receive(io, allocator, 65_535);
    defer server_finished.packet.release();
    var done = try client.handleDatagram(
        server_finished.packet.bytes(),
        base_us + 500,
    );
    defer done.deinit(allocator);
    try std.testing.expect(done == .dtls);
    try std.testing.expect(done.dtls.completed);
    try std.testing.expect(client.dtlsEstablished());
}

pub const WebRtcRuntimeTestConsumer = struct {
    frames: usize = 0,
    last_keyframe: bool = false,
    last_len: usize = 0,
    last: [64]u8 = undefined,

    pub fn consumer(self: *WebRtcRuntimeTestConsumer) rivulet_media.Consumer {
        return .{
            .id = 1,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = acceptsTrack,
                .onFrame = onFrame,
            },
        };
    }

    fn acceptsTrack(_: *anyopaque, track: *const rivulet_media.Track) bool {
        return track.id == 1;
    }

    fn onFrame(pointer: *anyopaque, frame: *const rivulet_media.Frame) rivulet_core.Error!void {
        const self: *WebRtcRuntimeTestConsumer = @ptrCast(@alignCast(pointer));
        self.frames += 1;
        self.last_keyframe = frame.flags.keyframe;
        self.last_len = @min(frame.bytes().len, self.last.len);
        @memcpy(self.last[0..self.last_len], frame.bytes()[0..self.last_len]);
    }
};
