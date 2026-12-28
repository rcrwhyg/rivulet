const std = @import("std");
const net = @import("rivulet-net");
const turn_udp = @import("turn_udp_client.zig");
const peer_mod = @import("webrtc_udp_peer.zig");
const stun = @import("rivulet_stun");
const turn_attributes = @import("rivulet_turn").attributes;
const turn_framing = @import("rivulet_turn").framing;

const permission_retry_us: u64 = 5_000_000;
const pending_permission_ttl_us: u64 = 10_000_000;
const channel_bind_retry_us: u64 = 5_000_000;
const channel_bind_ttl_us: u64 = 10_000_000;
const relay_channel_span: usize = @as(
    usize,
    turn_attributes.channel_number_max -
        turn_attributes.channel_number_min,
) + 1;

const PendingPermission = struct {
    endpoint: stun.Endpoint,
    requested_at_us: u64,
};

const PeerChannel = struct {
    peer: stun.Endpoint,
    channel: u16,
    requested_at_us: u64,
};

/// Bridges WebRTC peer outbound datagrams to a TURN UDP client. TURN
/// permissions are installed on demand; the first datagram that discovers a
/// missing permission is dropped so ICE/DTLS retransmission can retry after
/// the asynchronous CreatePermission response arrives. Once permission is
/// active, the next outbound datagram requests a channel binding and keeps
/// using a Send indication until ChannelBind succeeds; subsequent traffic uses
/// ChannelData.
pub const WebRtcRelaySender = struct {
    allocator: std.mem.Allocator,
    turn: *turn_udp.TurnUdpClient,
    pending_permissions: std.ArrayListUnmanaged(PendingPermission) = .empty,
    peer_channels: std.ArrayListUnmanaged(PeerChannel) = .empty,
    maximum_pending_permissions: usize = 32,

    pub fn init(
        allocator: std.mem.Allocator,
        turn: *turn_udp.TurnUdpClient,
    ) WebRtcRelaySender {
        return .{
            .allocator = allocator,
            .turn = turn,
        };
    }

    pub fn deinit(self: *WebRtcRelaySender) void {
        self.pending_permissions.deinit(self.allocator);
        self.peer_channels.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn sender(self: *WebRtcRelaySender) peer_mod.PeerSender {
        return .{
            .context = self,
            .send_fn = send,
        };
    }

    pub fn prune(self: *WebRtcRelaySender, now_us: u64) void {
        const client = self.turn.turnClientConst();
        if (client.currentState() != .allocated) {
            self.pending_permissions.clearRetainingCapacity();
            self.peer_channels.clearRetainingCapacity();
            return;
        }
        var index: usize = 0;
        while (index < self.pending_permissions.items.len) {
            const entry = self.pending_permissions.items[index];
            const expired =
                now_us -| entry.requested_at_us >= pending_permission_ttl_us;
            if (self.permissionActive(entry.endpoint, now_us) or expired) {
                _ = self.pending_permissions.swapRemove(index);
            } else {
                index += 1;
            }
        }
        index = 0;
        while (index < self.peer_channels.items.len) {
            const entry = self.peer_channels.items[index];
            const binding = client.channel(entry.channel);
            const matches_peer = if (binding) |value|
                endpointsEqual(value.peer, entry.peer)
            else
                false;
            const active = if (binding) |value|
                matches_peer and value.expires_at_us > now_us
            else
                false;
            const wrong_peer = binding != null and !matches_peer;
            const pending = self.turn.hasPendingChannelBind(
                entry.channel,
                entry.peer,
            );
            const expired =
                now_us -| entry.requested_at_us >= channel_bind_ttl_us;
            if (wrong_peer or (!active and !pending and expired)) {
                _ = self.peer_channels.swapRemove(index);
            } else {
                index += 1;
            }
        }
    }

    fn send(
        context: *anyopaque,
        peer: net.Address,
        wire: []const u8,
        now_us: u64,
    ) anyerror!void {
        const self: *WebRtcRelaySender = @ptrCast(@alignCast(context));
        return self.sendRelayed(peer, wire, now_us);
    }

    fn sendRelayed(
        self: *WebRtcRelaySender,
        peer: net.Address,
        wire: []const u8,
        now_us: u64,
    ) anyerror!void {
        self.prune(now_us);
        const endpoint = endpointFromAddress(peer);
        if (self.boundChannel(endpoint, now_us)) |channel| {
            var channel_sent = true;
            self.turn.sendChannelData(now_us, channel, wire) catch |err| switch (err) {
                error.ChannelNotBound => channel_sent = false,
                else => return err,
            };
            if (channel_sent) return;
            self.removePeerChannel(endpoint);
        }
        if (self.permissionActive(endpoint, now_us)) {
            try self.requestChannelBind(endpoint, now_us);
            self.turn.sendData(now_us, endpoint, wire) catch |err| switch (err) {
                error.PermissionMissing => {
                    try self.requestPermission(endpoint, now_us);
                    return;
                },
                else => return err,
            };
            return;
        }
        try self.requestPermission(endpoint, now_us);
    }

    fn requestChannelBind(
        self: *WebRtcRelaySender,
        endpoint: stun.Endpoint,
        now_us: u64,
    ) anyerror!void {
        if (self.findPeerChannel(endpoint)) |index| {
            const entry = self.peer_channels.items[index];
            if (self.channelActiveForPeer(entry, now_us)) return;
            if (self.turn.hasPendingChannelBind(entry.channel, endpoint)) return;
            if (now_us -| entry.requested_at_us < channel_bind_retry_us) return;
            _ = self.peer_channels.swapRemove(index);
        }
        if (self.peer_channels.items.len >=
            self.turn.turnClientConst().channelLimit()) return;
        const channel = self.allocateChannelNumber() orelse return;
        // Channel binding is an optimization; fall back to Send indications
        // when local tracking capacity is unavailable.
        self.peer_channels.append(self.allocator, .{
            .peer = endpoint,
            .channel = channel,
            .requested_at_us = now_us,
        }) catch return;
        self.turn.channelBind(now_us, channel, endpoint) catch |err| {
            switch (err) {
                error.OutOfCapacity => return,
                error.ChannelAlreadyBound => {
                    self.removePeerChannel(endpoint);
                    return;
                },
                else => {
                    self.removePeerChannel(endpoint);
                    return err;
                },
            }
        };
    }

    fn requestPermission(
        self: *WebRtcRelaySender,
        endpoint: stun.Endpoint,
        now_us: u64,
    ) anyerror!void {
        if (self.findPending(endpoint)) |index| {
            const entry = self.pending_permissions.items[index];
            if (self.permissionActive(endpoint, now_us)) return;
            if (now_us -| entry.requested_at_us < permission_retry_us) return;
            _ = self.pending_permissions.swapRemove(index);
        }
        if (self.pending_permissions.items.len >= self.maximum_pending_permissions) {
            return;
        }
        self.pending_permissions.append(self.allocator, .{
            .endpoint = endpoint,
            .requested_at_us = now_us,
        }) catch return;
        self.turn.createPermission(now_us, endpoint) catch |err| {
            switch (err) {
                error.OutOfCapacity => return,
                else => {
                    self.removePending(endpoint);
                    return err;
                },
            }
        };
    }

    fn findPending(self: *const WebRtcRelaySender, endpoint: stun.Endpoint) ?usize {
        for (self.pending_permissions.items, 0..) |entry, index| {
            if (endpointsEqual(entry.endpoint, endpoint)) {
                return index;
            }
        }
        return null;
    }

    fn findPeerChannel(
        self: *const WebRtcRelaySender,
        endpoint: stun.Endpoint,
    ) ?usize {
        for (self.peer_channels.items, 0..) |entry, index| {
            if (endpointsEqual(entry.peer, endpoint)) {
                return index;
            }
        }
        return null;
    }

    fn boundChannel(
        self: *const WebRtcRelaySender,
        endpoint: stun.Endpoint,
        now_us: u64,
    ) ?u16 {
        for (self.peer_channels.items) |entry| {
            if (!endpointsEqual(entry.peer, endpoint)) continue;
            if (self.channelActiveForPeer(entry, now_us)) return entry.channel;
        }
        return null;
    }

    fn allocateChannelNumber(self: *const WebRtcRelaySender) ?u16 {
        const client = self.turn.turnClientConst();
        if (client.channelCount() >= client.channelLimit()) return null;
        for (0..relay_channel_span) |offset| {
            const candidate = turn_attributes.channel_number_min +
                @as(u16, @intCast(offset));
            if (client.channel(candidate) != null) continue;
            if (self.channelNumberPending(candidate)) continue;
            return candidate;
        }
        return null;
    }

    fn permissionActive(
        self: *const WebRtcRelaySender,
        endpoint: stun.Endpoint,
        now_us: u64,
    ) bool {
        const permission = self.turn.turnClientConst().permission(endpoint) orelse
            return false;
        return permission.expires_at_us > now_us;
    }

    fn channelActiveForPeer(
        self: *const WebRtcRelaySender,
        entry: PeerChannel,
        now_us: u64,
    ) bool {
        const binding = self.turn.turnClientConst().channel(entry.channel) orelse
            return false;
        if (!endpointsEqual(binding.peer, entry.peer)) return false;
        return binding.expires_at_us > now_us;
    }

    fn channelNumberPending(
        self: *const WebRtcRelaySender,
        channel: u16,
    ) bool {
        for (self.peer_channels.items) |entry| {
            if (entry.channel == channel) return true;
        }
        return false;
    }

    fn removePeerChannel(self: *WebRtcRelaySender, endpoint: stun.Endpoint) void {
        const index = self.findPeerChannel(endpoint) orelse return;
        _ = self.peer_channels.swapRemove(index);
    }

    fn removePending(self: *WebRtcRelaySender, endpoint: stun.Endpoint) void {
        const index = self.findPending(endpoint) orelse return;
        _ = self.pending_permissions.swapRemove(index);
    }
};

fn endpointsEqual(left: stun.Endpoint, right: stun.Endpoint) bool {
    return left.port == right.port and left.address.eql(right.address);
}

fn endpointFromAddress(address: net.Address) stun.Endpoint {
    return .{
        .address = switch (address) {
            .ip4 => |ipv4| .{ .ipv4 = ipv4.bytes },
            .ip6 => |ipv6| .{ .ipv6 = ipv6.bytes },
        },
        .port = address.getPort(),
    };
}

fn buildTurnTestAllocateSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    key: []const u8,
    relayed: stun.Endpoint,
    lifetime: u32,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .allocate,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(turn_attributes.attribute_xor_relayed_address, relayed);
    const lifetime_value = turn_attributes.encodeLifetime(lifetime);
    try builder.addAttribute(turn_attributes.attribute_lifetime, &lifetime_value);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildTurnTestSimpleSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    method: stun.Method,
    key: []const u8,
) ![]u8 {
    var builder = try stun.Builder.init(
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

test "WebRTC relay sender binds TURN channels and preserves Send fallback" {
    // Verify permission bootstrap, ChannelBind fallback, duplicate-request
    // suppression, ChannelData promotion and inbound binding lookup over UDP.
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 1, .low = 1 },
        .{},
    );
    defer server_socket.close(io);
    const server_endpoint = endpointFromAddress(server_socket.localAddress());
    const client_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 2, .low = 2 },
        .{},
    );
    var random = std.Random.DefaultPrng.init(0x5455524e);
    var turn_client = try turn_udp.TurnUdpClient.init(
        allocator,
        io,
        client_socket,
        random.random(),
        .{
            .server = server_endpoint,
            .username = "user",
            .password = "pass",
            .realm = "realm",
            .nonce = "nonce",
            .requested_lifetime_seconds = 600,
        },
    );
    defer turn_client.deinit();

    const key = turn_attributes.deriveLongTermCredentialKey(
        "user",
        "realm",
        "pass",
    );
    const relayed: stun.Endpoint = .{
        .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .port = 49_152,
    };
    try turn_client.startAllocate(1_000_000);
    var allocate_request = try server_socket.receive(io, allocator, 65_535);
    defer allocate_request.packet.release();
    const allocate_message = try stun.parseExact(
        allocate_request.packet.bytes(),
    );
    try allocate_message.validateMessageIntegrity(&key);
    const allocate_success = try buildTurnTestAllocateSuccess(
        allocator,
        allocate_message.transaction_id,
        &key,
        relayed,
        600,
    );
    defer allocator.free(allocate_success);
    try server_socket.send(io, allocate_request.source, allocate_success);
    _ = try turn_client.receiveAndDispatch(1_100_000);

    var relay_sender = WebRtcRelaySender.init(allocator, &turn_client);
    defer relay_sender.deinit();
    const peer_address: net.Address = .{
        .ip4 = .{ .bytes = .{ 198, 51, 100, 7 }, .port = 50_000 },
    };
    const peer_endpoint = endpointFromAddress(peer_address);

    try relay_sender.sender().send(peer_address, "first", 1_200_000);
    var permission_request = try server_socket.receive(io, allocator, 65_535);
    defer permission_request.packet.release();
    const permission_message = try stun.parseExact(
        permission_request.packet.bytes(),
    );
    try std.testing.expectEqual(
        stun.Method.create_permission,
        permission_message.method,
    );
    try permission_message.validateMessageIntegrity(&key);
    const permission_success = try buildTurnTestSimpleSuccess(
        allocator,
        permission_message.transaction_id,
        .create_permission,
        &key,
    );
    defer allocator.free(permission_success);
    try server_socket.send(
        io,
        permission_request.source,
        permission_success,
    );
    try std.testing.expectEqual(
        turn_udp.DispatchOutcome.permission_created,
        try turn_client.receiveAndDispatch(1_300_000),
    );

    try relay_sender.sender().send(peer_address, "second", 1_400_000);
    var channel_request = try server_socket.receive(io, allocator, 65_535);
    defer channel_request.packet.release();
    const channel_message = try stun.parseExact(
        channel_request.packet.bytes(),
    );
    try std.testing.expectEqual(
        stun.Method.channel_bind,
        channel_message.method,
    );
    try std.testing.expectEqual(
        stun.MessageClass.request,
        channel_message.class,
    );
    try channel_message.validateMessageIntegrity(&key);
    const channel_number = try turn_attributes.parseChannelNumber(
        (try channel_message.find(
            turn_attributes.attribute_channel_number,
        )).?.value,
    );
    try std.testing.expect(
        channel_number >= turn_attributes.channel_number_min,
    );
    try std.testing.expect(
        channel_number <= turn_attributes.channel_number_max,
    );
    const channel_peer = try turn_attributes.parseXorPeerAddress(
        (try channel_message.find(
            turn_attributes.attribute_xor_peer_address,
        )).?.value,
        channel_message.transaction_id,
    );
    try std.testing.expect(endpointsEqual(channel_peer, peer_endpoint));
    const channel_transaction = channel_message.transaction_id;

    var fallback_indication = try server_socket.receive(io, allocator, 65_535);
    defer fallback_indication.packet.release();
    const fallback_message = try stun.parseExact(
        fallback_indication.packet.bytes(),
    );
    try std.testing.expectEqual(stun.Method.send, fallback_message.method);
    try std.testing.expectEqual(
        stun.MessageClass.indication,
        fallback_message.class,
    );
    try std.testing.expectEqualStrings(
        "second",
        (try fallback_message.find(
            turn_attributes.attribute_data,
        )).?.value,
    );
    const peer_attribute =
        (try fallback_message.find(
            turn_attributes.attribute_xor_peer_address,
        )).?;
    const parsed_peer = try turn_attributes.parseXorPeerAddress(
        peer_attribute.value,
        fallback_message.transaction_id,
    );
    try std.testing.expect(endpointsEqual(parsed_peer, peer_endpoint));

    try relay_sender.sender().send(peer_address, "third", 1_500_000);
    var pending_indication = try server_socket.receive(io, allocator, 65_535);
    defer pending_indication.packet.release();
    const pending_message = try stun.parseExact(
        pending_indication.packet.bytes(),
    );
    try std.testing.expectEqual(stun.Method.send, pending_message.method);
    try std.testing.expectEqual(
        stun.MessageClass.indication,
        pending_message.class,
    );
    try std.testing.expectEqualStrings(
        "third",
        (try pending_message.find(
            turn_attributes.attribute_data,
        )).?.value,
    );

    const channel_success = try buildTurnTestSimpleSuccess(
        allocator,
        channel_transaction,
        .channel_bind,
        &key,
    );
    defer allocator.free(channel_success);
    try server_socket.send(
        io,
        channel_request.source,
        channel_success,
    );
    try std.testing.expectEqual(
        turn_udp.DispatchOutcome.channel_bound,
        try turn_client.receiveAndDispatch(1_600_000),
    );

    try relay_sender.sender().send(peer_address, "fourth", 1_700_000);
    var channel_data_packet = try server_socket.receive(io, allocator, 65_535);
    defer channel_data_packet.packet.release();
    const channel_data = try turn_framing.parseChannelDataExact(
        channel_data_packet.packet.bytes(),
    );
    try std.testing.expectEqual(channel_number, channel_data.channel);
    try std.testing.expectEqualStrings("fourth", channel_data.data);

    const inbound_wire = try turn_framing.encodeChannelData(
        allocator,
        channel_number,
        "inbound",
    );
    defer allocator.free(inbound_wire);
    try server_socket.send(
        io,
        channel_data_packet.source,
        inbound_wire,
    );
    try std.testing.expectEqual(
        turn_udp.DispatchOutcome.channel_data,
        try turn_client.receiveAndDispatch(1_800_000),
    );
    var received = turn_client.takeReceivedData() orelse
        return error.TestExpectedReceivedData;
    defer received.deinit(allocator);
    try std.testing.expectEqual(@as(?u16, channel_number), received.channel);
    try std.testing.expect(endpointsEqual(peer_endpoint, received.peer));
    try std.testing.expectEqualStrings("inbound", received.payload);
}
