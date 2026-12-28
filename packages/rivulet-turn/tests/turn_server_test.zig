const std = @import("std");
const stun = @import("rivulet_stun");
const turn = @import("rivulet_turn");
const turn_server = turn.server;

fn endpointsEqual(left: stun.Endpoint, right: stun.Endpoint) bool {
    return left.port == right.port and left.address.eql(right.address);
}

const test_credentials = [_]turn_server.Credential{.{
    .username = "user",
    .password = "pass",
}};

fn testServerEndpoint() stun.Endpoint {
    return .{
        .address = .{ .ipv4 = .{ 127, 0, 0, 1 } },
        .port = 3478,
    };
}

fn testClientEndpoint() stun.Endpoint {
    return .{
        .address = .{ .ipv4 = .{ 127, 0, 0, 1 } },
        .port = 50_000,
    };
}

fn testClientEndpoint2() stun.Endpoint {
    return testClientEndpointAt(50_001);
}

fn testClientEndpointAt(port: u16) stun.Endpoint {
    return .{
        .address = .{ .ipv4 = .{ 127, 0, 0, 1 } },
        .port = port,
    };
}

fn testPeerEndpoint(port: u16) stun.Endpoint {
    return .{
        .address = .{ .ipv4 = .{ 198, 51, 100, 7 } },
        .port = port,
    };
}

fn testPeerEndpointAlt(port: u16) stun.Endpoint {
    return .{
        .address = .{ .ipv4 = .{ 198, 51, 100, 8 } },
        .port = port,
    };
}

fn testPeerIpv6Endpoint(port: u16) stun.Endpoint {
    return .{
        .address = .{ .ipv6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
        } },
        .port = port,
    };
}

fn testServerConfig() turn_server.Config {
    return .{
        .realm = "rivulet",
        .nonce = "nonce-1",
        .credentials = &test_credentials,
        .ipv4_relay_address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .ipv6_relay_address = .{ .ipv6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        } },
        .relay_port_start = 49_152,
        .relay_port_end = 49_170,
        .default_lifetime_seconds = 1_200,
        .maximum_lifetime_seconds = 3_600,
        .reservation_token_key = .{
            0x72, 0x69, 0x76, 0x75, 0x6c, 0x65, 0x74, 0x2d,
            0x74, 0x75, 0x72, 0x6e, 0x2d, 0x6b, 0x65, 0x79,
        },
    };
}

fn testTransaction(value: u8) [stun.transaction_id_length]u8 {
    var transaction_id: [stun.transaction_id_length]u8 = @splat(value);
    transaction_id[0] = value;
    transaction_id[stun.transaction_id_length - 1] = value +% 1;
    return transaction_id;
}

fn responseWire(outcome: *const turn_server.ClientOutcome) ![]const u8 {
    return switch (outcome.*) {
        .response => |wire| wire,
        else => error.TestExpectedResponse,
    };
}

fn relayToPeer(outcome: *const turn_server.ClientOutcome) !turn_server.RelayToPeer {
    return switch (outcome.*) {
        .relay_to_peer => |relay| relay,
        else => error.TestExpectedRelayToPeer,
    };
}

fn relayToClient(outcome: *const turn_server.PeerOutcome) !turn_server.RelayToClient {
    return switch (outcome.*) {
        .relay => |relay| relay,
        else => error.TestExpectedRelayToClient,
    };
}

fn parseErrorResponseCode(wire: []const u8) !u16 {
    const message = try stun.parseExact(wire);
    const error_attribute = (try message.find(stun.attribute_error_code)) orelse
        return error.TestExpectedErrorCode;
    return (try stun.parseErrorCode(error_attribute.value)).code;
}

fn firstRelayedAddress(wire: []const u8) !stun.Endpoint {
    const message = try stun.parseExact(wire);
    const relayed_attribute = (try message.find(
        turn.attributes.attribute_xor_relayed_address,
    )) orelse return error.TestExpectedRelayedAddress;
    return try turn.attributes.parseXorRelayedAddress(
        relayed_attribute.value,
        message.transaction_id,
    );
}

fn establishDualAllocation(
    allocator: std.mem.Allocator,
    server: *turn_server.TurnServer,
    client: *turn.client.TurnClient,
    client_endpoint: stun.Endpoint,
    now_us: u64,
) !void {
    const request = try client.startAllocate(
        allocator,
        testTransaction(1),
        now_us,
    );
    defer allocator.free(request);
    var outcome = try server.handleClientDatagram(
        request,
        client_endpoint,
        now_us,
    );
    defer outcome.deinit(allocator);
    const incoming = try client.handleDatagram(
        try responseWire(&outcome),
        testServerEndpoint(),
        now_us + 100,
    );
    if (incoming != .allocated) return error.TestExpectedAllocation;
}

fn refreshAllocation(
    allocator: std.mem.Allocator,
    server: *turn_server.TurnServer,
    client: *turn.client.TurnClient,
    client_endpoint: stun.Endpoint,
    transaction_id: [stun.transaction_id_length]u8,
    now_us: u64,
    lifetime: u32,
) !void {
    const request = try client.startRefresh(
        allocator,
        transaction_id,
        now_us,
        lifetime,
    );
    defer allocator.free(request);
    var outcome = try server.handleClientDatagram(
        request,
        client_endpoint,
        now_us,
    );
    defer outcome.deinit(allocator);
    const incoming = try client.handleDatagram(
        try responseWire(&outcome),
        testServerEndpoint(),
        now_us + 100,
    );
    if (incoming != .refreshed) return error.TestExpectedRefresh;
}

fn createPermission(
    allocator: std.mem.Allocator,
    server: *turn_server.TurnServer,
    client: *turn.client.TurnClient,
    client_endpoint: stun.Endpoint,
    transaction_id: [stun.transaction_id_length]u8,
    now_us: u64,
    peer: stun.Endpoint,
) !void {
    const request = try client.startCreatePermission(
        allocator,
        transaction_id,
        now_us,
        peer,
    );
    defer allocator.free(request);
    var outcome = try server.handleClientDatagram(
        request,
        client_endpoint,
        now_us,
    );
    defer outcome.deinit(allocator);
    const incoming = try client.handleDatagram(
        try responseWire(&outcome),
        testServerEndpoint(),
        now_us + 100,
    );
    if (incoming != .permission_created) {
        return error.TestExpectedPermissionCreated;
    }
}

fn bindChannel(
    allocator: std.mem.Allocator,
    server: *turn_server.TurnServer,
    client: *turn.client.TurnClient,
    client_endpoint: stun.Endpoint,
    transaction_id: [stun.transaction_id_length]u8,
    now_us: u64,
    channel: u16,
    peer: stun.Endpoint,
) !void {
    const request = try client.startChannelBind(
        allocator,
        transaction_id,
        now_us,
        channel,
        peer,
    );
    defer allocator.free(request);
    var outcome = try server.handleClientDatagram(
        request,
        client_endpoint,
        now_us,
    );
    defer outcome.deinit(allocator);
    const incoming = try client.handleDatagram(
        try responseWire(&outcome),
        testServerEndpoint(),
        now_us + 100,
    );
    if (incoming != .channel_bound) return error.TestExpectedChannelBound;
}

fn buildAuthenticatedAllocateRequest(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    username: []const u8,
    realm: []const u8,
    nonce: []const u8,
    password: []const u8,
    transport_byte: u8,
    requested_family: ?stun.AddressFamily,
    additional_family: ?stun.AddressFamily,
    even_port_reserve: ?bool,
    reservation_token: ?[8]u8,
    extra_attribute_type: ?u16,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .request,
        .allocate,
        transaction_id,
    );
    defer builder.deinit();
    const transport_value: [4]u8 = .{ transport_byte, 0, 0, 0 };
    try builder.addAttribute(turn.attributes.attribute_requested_transport, &transport_value);
    if (requested_family) |family| {
        const family_value = turn.attributes.encodeAddressFamily(family);
        try builder.addAttribute(
            turn.attributes.attribute_requested_address_family,
            &family_value,
        );
    }
    if (additional_family) |family| {
        const family_value = turn.attributes.encodeAddressFamily(family);
        try builder.addAttribute(
            turn.attributes.attribute_additional_address_family,
            &family_value,
        );
    }
    if (even_port_reserve) |reserve| {
        const even_port_value: [1]u8 = .{if (reserve) 0x80 else 0};
        try builder.addAttribute(turn.attributes.attribute_even_port, &even_port_value);
    }
    if (reservation_token) |token| {
        try builder.addAttribute(turn.attributes.attribute_reservation_token, &token);
    }
    if (extra_attribute_type) |attribute_type| {
        try builder.addAttribute(attribute_type, &.{});
    }
    try builder.addText(stun.attribute_username, username);
    try builder.addText(stun.attribute_realm, realm);
    try builder.addText(stun.attribute_nonce, nonce);
    var key = turn.attributes.deriveLongTermCredentialKey(username, realm, password);
    defer std.crypto.secureZero(u8, &key);
    try builder.addMessageIntegrity(&key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildSendIndication(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    peer: stun.Endpoint,
    payload: []const u8,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .indication,
        .send,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(turn.attributes.attribute_xor_peer_address, peer);
    try builder.addAttribute(turn.attributes.attribute_data, payload);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildAuthenticatedChannelBindRequest(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    channel: u16,
    peer: stun.Endpoint,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .request,
        .channel_bind,
        transaction_id,
    );
    defer builder.deinit();
    const channel_value = try turn.attributes.encodeChannelNumber(channel);
    try builder.addAttribute(turn.attributes.attribute_channel_number, &channel_value);
    try builder.addXorAddress(turn.attributes.attribute_xor_peer_address, peer);
    try builder.addText(stun.attribute_username, "user");
    try builder.addText(stun.attribute_realm, "rivulet");
    try builder.addText(stun.attribute_nonce, "nonce-1");
    var key = turn.attributes.deriveLongTermCredentialKey("user", "rivulet", "pass");
    defer std.crypto.secureZero(u8, &key);
    try builder.addMessageIntegrity(&key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildAuthenticatedCreatePermissionRequest(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    peers: []const stun.Endpoint,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .request,
        .create_permission,
        transaction_id,
    );
    defer builder.deinit();
    for (peers) |peer| {
        try builder.addXorAddress(turn.attributes.attribute_xor_peer_address, peer);
    }
    try builder.addText(stun.attribute_username, "user");
    try builder.addText(stun.attribute_realm, "rivulet");
    try builder.addText(stun.attribute_nonce, "nonce-1");
    var key = turn.attributes.deriveLongTermCredentialKey("user", "rivulet", "pass");
    defer std.crypto.secureZero(u8, &key);
    try builder.addMessageIntegrity(&key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildAuthenticatedRefreshRequest(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    lifetime: u32,
    requested_family: ?stun.AddressFamily,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .request,
        .refresh,
        transaction_id,
    );
    defer builder.deinit();
    const lifetime_value = turn.attributes.encodeLifetime(lifetime);
    try builder.addAttribute(turn.attributes.attribute_lifetime, &lifetime_value);
    if (requested_family) |family| {
        const family_value = turn.attributes.encodeAddressFamily(family);
        try builder.addAttribute(
            turn.attributes.attribute_requested_address_family,
            &family_value,
        );
    }
    try builder.addText(stun.attribute_username, "user");
    try builder.addText(stun.attribute_realm, "rivulet");
    try builder.addText(stun.attribute_nonce, "nonce-1");
    var key = turn.attributes.deriveLongTermCredentialKey("user", "rivulet", "pass");
    defer std.crypto.secureZero(u8, &key);
    try builder.addMessageIntegrity(&key);
    try builder.addFingerprint();
    return builder.finish();
}

test "TURN server challenges and allocates dual relay addresses" {
    const allocator = std.testing.allocator;
    var server = try turn_server.TurnServer.init(allocator, testServerConfig());
    defer server.deinit();
    var client = try turn.client.TurnClient.init(allocator, .{
        .server = testServerEndpoint(),
        .username = "user",
        .password = "pass",
        .additional_address_family = .ipv6,
    });
    defer client.deinit();
    const client_endpoint = testClientEndpoint();

    const first_request = try client.startAllocate(
        allocator,
        testTransaction(1),
        1_000_000,
    );
    defer allocator.free(first_request);
    var first_outcome = try server.handleClientDatagram(
        first_request,
        client_endpoint,
        1_000_000,
    );
    defer first_outcome.deinit(allocator);
    const challenge = try client.handleDatagram(
        try responseWire(&first_outcome),
        testServerEndpoint(),
        1_000_100,
    );
    try std.testing.expect(challenge == .challenge);
    try std.testing.expectEqual(
        @as(u16, 401),
        challenge.challenge.error_code,
    );
    try std.testing.expectEqualStrings("rivulet", challenge.challenge.realm);
    try std.testing.expectEqualStrings("nonce-1", challenge.challenge.nonce);
    try std.testing.expectEqual(@as(usize, 0), server.allocationCount());

    const retry_request = try client.startAllocate(
        allocator,
        testTransaction(2),
        1_000_200,
    );
    defer allocator.free(retry_request);
    var allocate_outcome = try server.handleClientDatagram(
        retry_request,
        client_endpoint,
        1_000_200,
    );
    defer allocate_outcome.deinit(allocator);
    const allocated = try client.handleDatagram(
        try responseWire(&allocate_outcome),
        testServerEndpoint(),
        1_000_300,
    );
    try std.testing.expect(allocated == .allocated);
    try std.testing.expectEqual(
        stun.AddressFamily.ipv4,
        allocated.allocated.relayed_address.address.family(),
    );
    const additional = allocated.allocated.additional_relayed_address orelse
        return error.TestExpectedAdditionalAddress;
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        additional.address.family(),
    );
    try std.testing.expect(allocated.allocated.address_error == null);
    try std.testing.expectEqual(
        @as(u32, 1_200),
        allocated.allocated.lifetime_seconds,
    );
    try std.testing.expectEqual(@as(usize, 2), server.allocationCount());

    const ipv4_allocation = server.allocationForClientFamily(
        client_endpoint,
        .ipv4,
    ) orelse return error.TestExpectedAllocation;
    const ipv6_allocation = server.allocationForClientFamily(
        client_endpoint,
        .ipv6,
    ) orelse return error.TestExpectedAllocation;
    try std.testing.expectEqual(
        @as(u16, 49_152),
        ipv4_allocation.relayed_address.port,
    );
    try std.testing.expectEqual(
        @as(u16, 49_152),
        ipv6_allocation.relayed_address.port,
    );

    var replay_outcome = try server.handleClientDatagram(
        retry_request,
        client_endpoint,
        1_000_400,
    );
    defer replay_outcome.deinit(allocator);
    const replay_message = try stun.parseExact(try responseWire(&replay_outcome));
    try std.testing.expectEqual(
        @as(usize, 2),
        try replay_message.count(turn.attributes.attribute_xor_relayed_address),
    );
    try std.testing.expectEqual(@as(usize, 2), server.allocationCount());

    const mismatched_request = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(3),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        null,
        null,
        null,
        null,
        null,
    );
    defer allocator.free(mismatched_request);
    var mismatch_outcome = try server.handleClientDatagram(
        mismatched_request,
        client_endpoint,
        1_000_500,
    );
    defer mismatch_outcome.deinit(allocator);
    try std.testing.expectEqual(
        @as(u16, 437),
        try parseErrorResponseCode(try responseWire(&mismatch_outcome)),
    );
    try std.testing.expectEqual(@as(usize, 2), server.allocationCount());
}

test "TURN server isolates UDP and TCP client allocations on one endpoint" {
    const allocator = std.testing.allocator;
    var server = try turn_server.TurnServer.init(allocator, testServerConfig());
    defer server.deinit();
    var udp_client = try turn.client.TurnClient.init(allocator, .{
        .server = testServerEndpoint(),
        .username = "user",
        .password = "pass",
        .realm = "rivulet",
        .nonce = "nonce-1",
        .additional_address_family = .ipv6,
    });
    defer udp_client.deinit();
    const client_endpoint = testClientEndpoint();
    try establishDualAllocation(
        allocator,
        &server,
        &udp_client,
        client_endpoint,
        1_000_000,
    );

    var tcp_client = try turn.client.TurnClient.init(allocator, .{
        .server = testServerEndpoint(),
        .username = "user",
        .password = "pass",
        .realm = "rivulet",
        .nonce = "nonce-1",
        .additional_address_family = .ipv6,
    });
    defer tcp_client.deinit();
    const tcp_allocate = try tcp_client.startAllocate(
        allocator,
        testTransaction(11),
        2_000_000,
    );
    defer allocator.free(tcp_allocate);
    var allocate_outcome = try server.handleClientDatagramFrom(
        tcp_allocate,
        client_endpoint,
        .tcp,
        2_000_000,
    );
    defer allocate_outcome.deinit(allocator);
    const allocated = try tcp_client.handleDatagram(
        try responseWire(&allocate_outcome),
        testServerEndpoint(),
        2_000_300,
    );
    try std.testing.expect(allocated == .allocated);
    try std.testing.expectEqual(@as(usize, 4), server.allocationCount());

    const udp_allocation = server.allocationForClientFamilyTransport(
        client_endpoint,
        .udp,
        .ipv4,
    ) orelse return error.TestExpectedAllocation;
    const tcp_allocation = server.allocationForClientFamilyTransport(
        client_endpoint,
        .tcp,
        .ipv4,
    ) orelse return error.TestExpectedAllocation;
    try std.testing.expectEqual(
        turn_server.ClientTransport.udp,
        udp_allocation.transport,
    );
    try std.testing.expectEqual(
        turn_server.ClientTransport.tcp,
        tcp_allocation.transport,
    );
    try std.testing.expect(
        udp_allocation.relayed_address.port !=
            tcp_allocation.relayed_address.port,
    );

    const peer = testPeerEndpoint(9_000);
    const udp_permission = try udp_client.startCreatePermission(
        allocator,
        testTransaction(13),
        2_000_400,
        peer,
    );
    defer allocator.free(udp_permission);
    var udp_permission_outcome = try server.handleClientDatagramFrom(
        udp_permission,
        client_endpoint,
        .udp,
        2_000_400,
    );
    defer udp_permission_outcome.deinit(allocator);
    const udp_permission_incoming = try udp_client.handleDatagram(
        try responseWire(&udp_permission_outcome),
        testServerEndpoint(),
        2_000_500,
    );
    try std.testing.expect(
        udp_permission_incoming == .permission_created,
    );
    const tcp_permission = try tcp_client.startCreatePermission(
        allocator,
        testTransaction(14),
        2_000_400,
        peer,
    );
    defer allocator.free(tcp_permission);
    var tcp_permission_outcome = try server.handleClientDatagramFrom(
        tcp_permission,
        client_endpoint,
        .tcp,
        2_000_400,
    );
    defer tcp_permission_outcome.deinit(allocator);
    const tcp_permission_incoming = try tcp_client.handleDatagram(
        try responseWire(&tcp_permission_outcome),
        testServerEndpoint(),
        2_000_500,
    );
    try std.testing.expect(
        tcp_permission_incoming == .permission_created,
    );

    var udp_peer_outcome = try server.handlePeerDatagram(
        udp_allocation.relayed_address,
        peer,
        "udp",
        2_000_600,
    );
    defer udp_peer_outcome.deinit(allocator);
    try std.testing.expectEqual(
        turn_server.ClientTransport.udp,
        udp_peer_outcome.relay.transport,
    );
    var tcp_peer_outcome = try server.handlePeerDatagram(
        tcp_allocation.relayed_address,
        peer,
        "tcp",
        2_000_600,
    );
    defer tcp_peer_outcome.deinit(allocator);
    try std.testing.expectEqual(
        turn_server.ClientTransport.tcp,
        tcp_peer_outcome.relay.transport,
    );
}

test "TURN server relays permissions, channels and peer data" {
    const allocator = std.testing.allocator;
    var server = try turn_server.TurnServer.init(allocator, testServerConfig());
    defer server.deinit();
    var client = try turn.client.TurnClient.init(allocator, .{
        .server = testServerEndpoint(),
        .username = "user",
        .password = "pass",
        .realm = "rivulet",
        .nonce = "nonce-1",
        .requested_lifetime_seconds = 1_200,
        .additional_address_family = .ipv6,
    });
    defer client.deinit();
    const client_endpoint = testClientEndpoint();
    try establishDualAllocation(
        allocator,
        &server,
        &client,
        client_endpoint,
        1_000_000,
    );
    const allocation = client.currentAllocation() orelse
        return error.TestExpectedAllocation;
    const ipv4_relayed = allocation.relayed_address;
    const ipv6_relayed = allocation.additional_relayed_address orelse
        return error.TestExpectedAdditionalAddress;
    const peer4 = testPeerEndpoint(50_000);
    const peer6 = testPeerIpv6Endpoint(50_001);

    try refreshAllocation(
        allocator,
        &server,
        &client,
        client_endpoint,
        testTransaction(2),
        2_000_000,
        1_200,
    );
    try createPermission(
        allocator,
        &server,
        &client,
        client_endpoint,
        testTransaction(3),
        2_100_000,
        peer4,
    );
    try createPermission(
        allocator,
        &server,
        &client,
        client_endpoint,
        testTransaction(4),
        2_100_100,
        peer6,
    );

    const send4 = try client.sendIndication(
        allocator,
        testTransaction(5),
        peer4,
        "hello v4",
        2_200_000,
    );
    defer allocator.free(send4);
    var send4_outcome = try server.handleClientDatagram(
        send4,
        client_endpoint,
        2_200_000,
    );
    defer send4_outcome.deinit(allocator);
    const relay4 = try relayToPeer(&send4_outcome);
    try std.testing.expect(endpointsEqual(relay4.source, ipv4_relayed));
    try std.testing.expect(endpointsEqual(relay4.destination, peer4));
    try std.testing.expectEqualStrings("hello v4", relay4.payload);

    var peer_outcome = try server.handlePeerDatagram(
        ipv4_relayed,
        peer4,
        "reply v4",
        2_200_100,
    );
    defer peer_outcome.deinit(allocator);
    const peer_relay = try relayToClient(&peer_outcome);
    try std.testing.expect(endpointsEqual(peer_relay.destination, client_endpoint));
    const incoming = try client.handleDatagram(
        peer_relay.wire,
        testServerEndpoint(),
        2_200_200,
    );
    try std.testing.expect(incoming == .data_indication);
    try std.testing.expectEqualStrings("reply v4", incoming.data_indication.data);
    try std.testing.expect(endpointsEqual(incoming.data_indication.peer, peer4));

    const send6 = try client.sendIndication(
        allocator,
        testTransaction(6),
        peer6,
        "hello v6",
        2_210_000,
    );
    defer allocator.free(send6);
    var send6_outcome = try server.handleClientDatagram(
        send6,
        client_endpoint,
        2_210_000,
    );
    defer send6_outcome.deinit(allocator);
    const relay6 = try relayToPeer(&send6_outcome);
    try std.testing.expect(endpointsEqual(relay6.source, ipv6_relayed));
    try std.testing.expect(endpointsEqual(relay6.destination, peer6));

    try bindChannel(
        allocator,
        &server,
        &client,
        client_endpoint,
        testTransaction(7),
        2_300_000,
        0x4001,
        peer4,
    );
    const channel_out = try client.sendChannelData(
        allocator,
        0x4001,
        "channel out",
        2_400_000,
    );
    defer allocator.free(channel_out);
    var channel_out_outcome = try server.handleClientDatagram(
        channel_out,
        client_endpoint,
        2_400_000,
    );
    defer channel_out_outcome.deinit(allocator);
    const channel_relay = try relayToPeer(&channel_out_outcome);
    try std.testing.expect(endpointsEqual(channel_relay.destination, peer4));
    try std.testing.expectEqualStrings("channel out", channel_relay.payload);

    var peer_channel_outcome = try server.handlePeerDatagram(
        ipv4_relayed,
        peer4,
        "channel in",
        2_400_100,
    );
    defer peer_channel_outcome.deinit(allocator);
    const peer_channel_relay = try relayToClient(&peer_channel_outcome);
    const peer_channel = try turn.framing.parseChannelDataExact(peer_channel_relay.wire);
    try std.testing.expectEqual(@as(u16, 0x4001), peer_channel.channel);
    try std.testing.expectEqualStrings("channel in", peer_channel.data);
    const incoming_channel = try client.handleDatagram(
        peer_channel_relay.wire,
        testServerEndpoint(),
        2_400_200,
    );
    try std.testing.expect(incoming_channel == .channel_data);
    try std.testing.expectEqualStrings(
        "channel in",
        incoming_channel.channel_data.data,
    );

    const after_permissions: u64 = 302_400_000;
    const expired = server.pruneExpired(after_permissions);
    try std.testing.expect(expired.permissions_removed >= 2);
    try std.testing.expectEqual(@as(usize, 0), expired.allocations_removed);
    var blocked_peer = try server.handlePeerDatagram(
        ipv4_relayed,
        peer4,
        "blocked",
        after_permissions,
    );
    defer blocked_peer.deinit(allocator);
    try std.testing.expect(blocked_peer == .ignored);

    const raw_send = try buildSendIndication(
        allocator,
        testTransaction(8),
        peer4,
        "blocked",
    );
    defer allocator.free(raw_send);
    var blocked_send = try server.handleClientDatagram(
        raw_send,
        client_endpoint,
        after_permissions,
    );
    defer blocked_send.deinit(allocator);
    try std.testing.expect(blocked_send == .ignored);

    const channel_after = try client.sendChannelData(
        allocator,
        0x4001,
        "still bound",
        after_permissions,
    );
    defer allocator.free(channel_after);
    var channel_after_outcome = try server.handleClientDatagram(
        channel_after,
        client_endpoint,
        after_permissions,
    );
    defer channel_after_outcome.deinit(allocator);
    const channel_after_relay = try relayToPeer(&channel_after_outcome);
    try std.testing.expectEqualStrings("still bound", channel_after_relay.payload);

    const after_channel: u64 = 602_400_000;
    const expired_channel = server.pruneExpired(after_channel);
    try std.testing.expectEqual(@as(usize, 1), expired_channel.channels_removed);
    const raw_channel = try turn.framing.encodeChannelData(
        allocator,
        0x4001,
        "expired",
    );
    defer allocator.free(raw_channel);
    var blocked_channel = try server.handleClientDatagram(
        raw_channel,
        client_endpoint,
        after_channel,
    );
    defer blocked_channel.deinit(allocator);
    try std.testing.expect(blocked_channel == .ignored);

    const after_allocation: u64 = 1_202_000_000;
    const expired_allocations = server.pruneExpired(after_allocation);
    try std.testing.expectEqual(
        @as(usize, 2),
        expired_allocations.allocations_removed,
    );
    try std.testing.expectEqual(@as(usize, 0), server.allocationCount());
}

test "TURN server handles partial dual allocation and quota limits" {
    const allocator = std.testing.allocator;
    var config = testServerConfig();
    config.ipv6_relay_address = null;
    config.maximum_allocations = 1;
    config.maximum_allocations_per_user = 1;
    var server = try turn_server.TurnServer.init(allocator, config);
    defer server.deinit();
    var first_client = try turn.client.TurnClient.init(allocator, .{
        .server = testServerEndpoint(),
        .username = "user",
        .password = "pass",
        .realm = "rivulet",
        .nonce = "nonce-1",
        .requested_lifetime_seconds = 1_200,
        .additional_address_family = .ipv6,
    });
    defer first_client.deinit();
    const first_endpoint = testClientEndpoint();
    try establishDualAllocation(
        allocator,
        &server,
        &first_client,
        first_endpoint,
        1_000_000,
    );
    const first_allocation = first_client.currentAllocation() orelse
        return error.TestExpectedAllocation;
    try std.testing.expect(first_allocation.additional_relayed_address == null);
    const address_error = first_allocation.address_error orelse
        return error.TestExpectedAddressError;
    try std.testing.expectEqual(stun.AddressFamily.ipv6, address_error.family);
    try std.testing.expectEqual(@as(u16, 440), address_error.code);
    try std.testing.expectEqual(@as(usize, 1), server.allocationCount());

    var second_client = try turn.client.TurnClient.init(allocator, .{
        .server = testServerEndpoint(),
        .username = "user",
        .password = "pass",
        .realm = "rivulet",
        .nonce = "nonce-1",
        .requested_lifetime_seconds = 1_200,
    });
    defer second_client.deinit();
    const second_request = try second_client.startAllocate(
        allocator,
        testTransaction(2),
        2_000_000,
    );
    defer allocator.free(second_request);
    var second_outcome = try server.handleClientDatagram(
        second_request,
        testClientEndpoint2(),
        2_000_000,
    );
    defer second_outcome.deinit(allocator);
    const second_response = try second_client.handleDatagram(
        try responseWire(&second_outcome),
        testServerEndpoint(),
        2_000_100,
    );
    try std.testing.expect(second_response == .error_response);
    try std.testing.expectEqual(
        @as(u16, 486),
        second_response.error_response.code,
    );
    try std.testing.expectEqual(@as(usize, 1), server.allocationCount());
}

test "TURN server validates transport, family, nonce and unknown attributes" {
    const allocator = std.testing.allocator;
    var server = try turn_server.TurnServer.init(allocator, testServerConfig());
    defer server.deinit();
    const client_endpoint = testClientEndpoint();

    const unsupported_transport = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(1),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        6,
        null,
        null,
        null,
        null,
        null,
    );
    defer allocator.free(unsupported_transport);
    var transport_outcome = try server.handleClientDatagram(
        unsupported_transport,
        client_endpoint,
        1_000_000,
    );
    defer transport_outcome.deinit(allocator);
    try std.testing.expectEqual(
        @as(u16, 442),
        try parseErrorResponseCode(try responseWire(&transport_outcome)),
    );

    const conflicting_families = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(2),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        .ipv4,
        .ipv6,
        null,
        null,
        null,
    );
    defer allocator.free(conflicting_families);
    var conflict_outcome = try server.handleClientDatagram(
        conflicting_families,
        client_endpoint,
        1_000_100,
    );
    defer conflict_outcome.deinit(allocator);
    try std.testing.expectEqual(
        @as(u16, 400),
        try parseErrorResponseCode(try responseWire(&conflict_outcome)),
    );

    const unknown_attribute_request = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(3),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        null,
        null,
        null,
        null,
        0x1234,
    );
    defer allocator.free(unknown_attribute_request);
    var unknown_outcome = try server.handleClientDatagram(
        unknown_attribute_request,
        client_endpoint,
        1_000_200,
    );
    defer unknown_outcome.deinit(allocator);
    const unknown_wire = try responseWire(&unknown_outcome);
    try std.testing.expectEqual(
        @as(u16, 420),
        try parseErrorResponseCode(unknown_wire),
    );
    const unknown_message = try stun.parseExact(unknown_wire);
    const unknown_attributes = (try unknown_message.find(
        stun.attribute_unknown_attributes,
    )) orelse return error.TestExpectedUnknownAttributes;
    try std.testing.expectEqual(@as(usize, 2), unknown_attributes.value.len);
    try std.testing.expectEqual(
        @as(u16, 0x1234),
        std.mem.readInt(u16, unknown_attributes.value[0..2], .big),
    );

    var stale_client = try turn.client.TurnClient.init(allocator, .{
        .server = testServerEndpoint(),
        .username = "user",
        .password = "pass",
        .realm = "rivulet",
        .nonce = "old-nonce",
        .requested_lifetime_seconds = 1_200,
    });
    defer stale_client.deinit();
    const stale_endpoint = testClientEndpoint2();
    const stale_request = try stale_client.startAllocate(
        allocator,
        testTransaction(4),
        2_000_000,
    );
    defer allocator.free(stale_request);
    var stale_outcome = try server.handleClientDatagram(
        stale_request,
        stale_endpoint,
        2_000_000,
    );
    defer stale_outcome.deinit(allocator);
    const stale_challenge = try stale_client.handleDatagram(
        try responseWire(&stale_outcome),
        testServerEndpoint(),
        2_000_100,
    );
    try std.testing.expect(stale_challenge == .challenge);
    try std.testing.expect(stale_challenge.challenge.stale_nonce);
    try std.testing.expectEqual(
        @as(u16, 438),
        stale_challenge.challenge.error_code,
    );
    const retry_request = try stale_client.startAllocate(
        allocator,
        testTransaction(5),
        2_000_200,
    );
    defer allocator.free(retry_request);
    var retry_outcome = try server.handleClientDatagram(
        retry_request,
        stale_endpoint,
        2_000_200,
    );
    defer retry_outcome.deinit(allocator);
    const allocated = try stale_client.handleDatagram(
        try responseWire(&retry_outcome),
        testServerEndpoint(),
        2_000_300,
    );
    try std.testing.expect(allocated == .allocated);
}

test "TURN server rejects family mismatches, channel conflicts and capacity" {
    const allocator = std.testing.allocator;
    var server = try turn_server.TurnServer.init(allocator, testServerConfig());
    defer server.deinit();
    var client = try turn.client.TurnClient.init(allocator, .{
        .server = testServerEndpoint(),
        .username = "user",
        .password = "pass",
        .realm = "rivulet",
        .nonce = "nonce-1",
        .requested_lifetime_seconds = 1_200,
        .additional_address_family = .ipv6,
    });
    defer client.deinit();
    const client_endpoint = testClientEndpoint();
    try establishDualAllocation(
        allocator,
        &server,
        &client,
        client_endpoint,
        1_000_000,
    );
    const peer4a = testPeerEndpoint(50_000);
    const peer4b = testPeerEndpoint(50_001);
    try createPermission(
        allocator,
        &server,
        &client,
        client_endpoint,
        testTransaction(2),
        1_100_000,
        peer4a,
    );
    try createPermission(
        allocator,
        &server,
        &client,
        client_endpoint,
        testTransaction(3),
        1_100_100,
        peer4b,
    );
    try bindChannel(
        allocator,
        &server,
        &client,
        client_endpoint,
        testTransaction(4),
        1_200_000,
        0x4001,
        peer4a,
    );

    const same_channel_request = try buildAuthenticatedChannelBindRequest(
        allocator,
        testTransaction(5),
        0x4001,
        peer4b,
    );
    defer allocator.free(same_channel_request);
    var same_channel_outcome = try server.handleClientDatagram(
        same_channel_request,
        client_endpoint,
        1_300_000,
    );
    defer same_channel_outcome.deinit(allocator);
    try std.testing.expectEqual(
        @as(u16, 400),
        try parseErrorResponseCode(try responseWire(&same_channel_outcome)),
    );

    const different_channel_request = try buildAuthenticatedChannelBindRequest(
        allocator,
        testTransaction(6),
        0x4002,
        peer4a,
    );
    defer allocator.free(different_channel_request);
    var different_channel_outcome = try server.handleClientDatagram(
        different_channel_request,
        client_endpoint,
        1_400_000,
    );
    defer different_channel_outcome.deinit(allocator);
    try std.testing.expectEqual(
        @as(u16, 400),
        try parseErrorResponseCode(try responseWire(&different_channel_outcome)),
    );

    var capacity_config = testServerConfig();
    capacity_config.ipv6_relay_address = null;
    capacity_config.maximum_permissions_per_allocation = 1;
    var capacity_server = try turn_server.TurnServer.init(allocator, capacity_config);
    defer capacity_server.deinit();
    var capacity_client = try turn.client.TurnClient.init(allocator, .{
        .server = testServerEndpoint(),
        .username = "user",
        .password = "pass",
        .realm = "rivulet",
        .nonce = "nonce-1",
        .requested_lifetime_seconds = 1_200,
    });
    defer capacity_client.deinit();
    const capacity_endpoint = testClientEndpoint2();
    const capacity_request = try capacity_client.startAllocate(
        allocator,
        testTransaction(7),
        2_000_000,
    );
    defer allocator.free(capacity_request);
    var capacity_outcome = try capacity_server.handleClientDatagram(
        capacity_request,
        capacity_endpoint,
        2_000_000,
    );
    defer capacity_outcome.deinit(allocator);
    const capacity_allocated = try capacity_client.handleDatagram(
        try responseWire(&capacity_outcome),
        testServerEndpoint(),
        2_000_100,
    );
    try std.testing.expect(capacity_allocated == .allocated);
    try createPermission(
        allocator,
        &capacity_server,
        &capacity_client,
        capacity_endpoint,
        testTransaction(8),
        2_100_000,
        peer4a,
    );
    const peer4_alt = testPeerEndpointAlt(50_002);
    const capacity_exceeded = try capacity_client.startCreatePermission(
        allocator,
        testTransaction(9),
        2_200_000,
        peer4_alt,
    );
    defer allocator.free(capacity_exceeded);
    var capacity_exceeded_outcome = try capacity_server.handleClientDatagram(
        capacity_exceeded,
        capacity_endpoint,
        2_200_000,
    );
    defer capacity_exceeded_outcome.deinit(allocator);
    const capacity_response = try capacity_client.handleDatagram(
        try responseWire(&capacity_exceeded_outcome),
        testServerEndpoint(),
        2_200_100,
    );
    try std.testing.expect(capacity_response == .error_response);
    try std.testing.expectEqual(
        @as(u16, 508),
        capacity_response.error_response.code,
    );

    const mismatch_peer = testPeerIpv6Endpoint(50_002);
    const mismatch_request = try capacity_client.startCreatePermission(
        allocator,
        testTransaction(10),
        2_300_000,
        mismatch_peer,
    );
    defer allocator.free(mismatch_request);
    var mismatch_outcome = try capacity_server.handleClientDatagram(
        mismatch_request,
        capacity_endpoint,
        2_300_000,
    );
    defer mismatch_outcome.deinit(allocator);
    const mismatch_response = try capacity_client.handleDatagram(
        try responseWire(&mismatch_outcome),
        testServerEndpoint(),
        2_300_100,
    );
    try std.testing.expect(mismatch_response == .error_response);
    try std.testing.expectEqual(
        @as(u16, 443),
        mismatch_response.error_response.code,
    );
}

test "TURN server installs multiple dual-family permissions in one request" {
    const allocator = std.testing.allocator;
    var server = try turn_server.TurnServer.init(allocator, testServerConfig());
    defer server.deinit();
    var client = try turn.client.TurnClient.init(allocator, .{
        .server = testServerEndpoint(),
        .username = "user",
        .password = "pass",
        .realm = "rivulet",
        .nonce = "nonce-1",
        .requested_lifetime_seconds = 1_200,
        .additional_address_family = .ipv6,
    });
    defer client.deinit();
    const client_endpoint = testClientEndpoint();
    try establishDualAllocation(
        allocator,
        &server,
        &client,
        client_endpoint,
        1_000_000,
    );
    const peer4 = testPeerEndpoint(50_000);
    const peer6 = testPeerIpv6Endpoint(50_001);
    const peers = [_]stun.Endpoint{ peer4, peer6 };
    const request = try buildAuthenticatedCreatePermissionRequest(
        allocator,
        testTransaction(2),
        &peers,
    );
    defer allocator.free(request);
    var outcome = try server.handleClientDatagram(
        request,
        client_endpoint,
        1_100_000,
    );
    defer outcome.deinit(allocator);
    const response = try stun.parseExact(try responseWire(&outcome));
    try std.testing.expectEqual(stun.MessageClass.success_response, response.class);
    try std.testing.expectEqual(stun.Method.create_permission, response.method);

    const ipv4_allocation = server.allocationForClientFamily(
        client_endpoint,
        .ipv4,
    ) orelse return error.TestExpectedAllocation;
    const ipv6_allocation = server.allocationForClientFamily(
        client_endpoint,
        .ipv6,
    ) orelse return error.TestExpectedAllocation;
    try std.testing.expectEqual(@as(usize, 1), ipv4_allocation.permissions.items.len);
    try std.testing.expectEqual(@as(usize, 1), ipv6_allocation.permissions.items.len);
    try std.testing.expect(
        ipv4_allocation.permissions.items[0].peer_address.eql(peer4.address),
    );
    try std.testing.expect(
        ipv6_allocation.permissions.items[0].peer_address.eql(peer6.address),
    );
}

test "TURN server refreshes and deletes dual allocations per family" {
    const allocator = std.testing.allocator;
    var server = try turn_server.TurnServer.init(allocator, testServerConfig());
    defer server.deinit();
    var client = try turn.client.TurnClient.init(allocator, .{
        .server = testServerEndpoint(),
        .username = "user",
        .password = "pass",
        .realm = "rivulet",
        .nonce = "nonce-1",
        .requested_lifetime_seconds = 1_200,
        .additional_address_family = .ipv6,
    });
    defer client.deinit();
    const client_endpoint = testClientEndpoint();
    try establishDualAllocation(
        allocator,
        &server,
        &client,
        client_endpoint,
        1_000_000,
    );
    const peer4 = testPeerEndpoint(50_000);
    const peer6 = testPeerIpv6Endpoint(50_001);
    try createPermission(
        allocator,
        &server,
        &client,
        client_endpoint,
        testTransaction(2),
        1_100_000,
        peer4,
    );
    try createPermission(
        allocator,
        &server,
        &client,
        client_endpoint,
        testTransaction(3),
        1_100_100,
        peer6,
    );

    const delete_ipv6 = try buildAuthenticatedRefreshRequest(
        allocator,
        testTransaction(4),
        0,
        .ipv6,
    );
    defer allocator.free(delete_ipv6);
    var delete_outcome = try server.handleClientDatagram(
        delete_ipv6,
        client_endpoint,
        1_200_000,
    );
    defer delete_outcome.deinit(allocator);
    const delete_response = try stun.parseExact(try responseWire(&delete_outcome));
    try std.testing.expectEqual(stun.MessageClass.success_response, delete_response.class);
    try std.testing.expect(server.allocationForClientFamily(client_endpoint, .ipv6) == null);
    const ipv4_allocation = server.allocationForClientFamily(
        client_endpoint,
        .ipv4,
    ) orelse return error.TestExpectedAllocation;
    try std.testing.expectEqual(@as(usize, 1), ipv4_allocation.permissions.items.len);

    const refresh_ipv4 = try buildAuthenticatedRefreshRequest(
        allocator,
        testTransaction(5),
        1_200,
        .ipv4,
    );
    defer allocator.free(refresh_ipv4);
    var refresh_outcome = try server.handleClientDatagram(
        refresh_ipv4,
        client_endpoint,
        1_300_000,
    );
    defer refresh_outcome.deinit(allocator);
    const refreshed = server.allocationForClientFamily(
        client_endpoint,
        .ipv4,
    ) orelse return error.TestExpectedAllocation;
    try std.testing.expectEqual(@as(u32, 1_200), refreshed.lifetime_seconds);
    try std.testing.expectEqual(
        @as(u64, 1_300_000 + 1_200_000_000),
        refreshed.expires_at_us,
    );

    const missing_family = try buildAuthenticatedRefreshRequest(
        allocator,
        testTransaction(6),
        1_200,
        .ipv6,
    );
    defer allocator.free(missing_family);
    var missing_outcome = try server.handleClientDatagram(
        missing_family,
        client_endpoint,
        1_400_000,
    );
    defer missing_outcome.deinit(allocator);
    try std.testing.expectEqual(
        @as(u16, 443),
        try parseErrorResponseCode(try responseWire(&missing_outcome)),
    );
}

test "TURN server honors even-port allocation and rejects incompatible attributes" {
    const allocator = std.testing.allocator;
    var server = try turn_server.TurnServer.init(allocator, testServerConfig());
    defer server.deinit();
    const client1 = testClientEndpoint();
    const even_request = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(1),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        null,
        null,
        false,
        null,
        null,
    );
    defer allocator.free(even_request);
    var even_outcome = try server.handleClientDatagram(
        even_request,
        client1,
        1_000_000,
    );
    defer even_outcome.deinit(allocator);
    const even_wire = try responseWire(&even_outcome);
    const even_message = try stun.parseExact(even_wire);
    try std.testing.expectEqual(
        stun.MessageClass.success_response,
        even_message.class,
    );
    const even_relayed = try firstRelayedAddress(even_wire);
    try std.testing.expect(even_relayed.port % 2 == 0);
    try std.testing.expect(
        (try even_message.find(turn.attributes.attribute_reservation_token)) == null,
    );
    try std.testing.expectEqual(@as(usize, 1), server.allocationCount());
    try std.testing.expectEqual(@as(usize, 0), server.reservationCount());

    const client2 = testClientEndpointAt(50_001);
    const reserve_dual = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(2),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        null,
        .ipv6,
        true,
        null,
        null,
    );
    defer allocator.free(reserve_dual);
    var reserve_dual_outcome = try server.handleClientDatagram(
        reserve_dual,
        client2,
        1_100_000,
    );
    defer reserve_dual_outcome.deinit(allocator);
    try std.testing.expectEqual(
        @as(u16, 400),
        try parseErrorResponseCode(try responseWire(&reserve_dual_outcome)),
    );

    const dummy_token = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const token_even_request = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(3),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        null,
        null,
        false,
        dummy_token,
        null,
    );
    defer allocator.free(token_even_request);
    var token_even_outcome = try server.handleClientDatagram(
        token_even_request,
        client2,
        1_150_000,
    );
    defer token_even_outcome.deinit(allocator);
    try std.testing.expectEqual(
        @as(u16, 400),
        try parseErrorResponseCode(try responseWire(&token_even_outcome)),
    );

    const token_family_request = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(4),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        .ipv4,
        null,
        null,
        dummy_token,
        null,
    );
    defer allocator.free(token_family_request);
    var token_family_outcome = try server.handleClientDatagram(
        token_family_request,
        client2,
        1_175_000,
    );
    defer token_family_outcome.deinit(allocator);
    try std.testing.expectEqual(
        @as(u16, 400),
        try parseErrorResponseCode(try responseWire(&token_family_outcome)),
    );

    const unknown_token_request = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(5),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        null,
        null,
        null,
        dummy_token,
        null,
    );
    defer allocator.free(unknown_token_request);
    var unknown_token_outcome = try server.handleClientDatagram(
        unknown_token_request,
        client2,
        1_190_000,
    );
    defer unknown_token_outcome.deinit(allocator);
    try std.testing.expectEqual(
        @as(u16, 508),
        try parseErrorResponseCode(try responseWire(&unknown_token_outcome)),
    );

    const dual_even_request = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(6),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        null,
        .ipv6,
        false,
        null,
        null,
    );
    defer allocator.free(dual_even_request);
    var dual_even_outcome = try server.handleClientDatagram(
        dual_even_request,
        client2,
        1_200_000,
    );
    defer dual_even_outcome.deinit(allocator);
    const dual_even_wire = try responseWire(&dual_even_outcome);
    const dual_even_message = try stun.parseExact(dual_even_wire);
    try std.testing.expectEqual(
        @as(usize, 2),
        try dual_even_message.count(turn.attributes.attribute_xor_relayed_address),
    );
    var iterator = dual_even_message.attributes();
    var relayed_count: usize = 0;
    while (try iterator.next()) |attribute| {
        if (attribute.type != turn.attributes.attribute_xor_relayed_address) continue;
        const endpoint = try turn.attributes.parseXorRelayedAddress(
            attribute.value,
            dual_even_message.transaction_id,
        );
        try std.testing.expect(endpoint.port % 2 == 0);
        relayed_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), relayed_count);
    try std.testing.expectEqual(@as(usize, 3), server.allocationCount());
}

test "TURN server issues and consumes bounded reservation tokens" {
    const allocator = std.testing.allocator;
    var server = try turn_server.TurnServer.init(allocator, testServerConfig());
    defer server.deinit();
    const client1 = testClientEndpointAt(50_000);
    const reserve_request = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(1),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        null,
        null,
        true,
        null,
        null,
    );
    defer allocator.free(reserve_request);
    var reserve_outcome = try server.handleClientDatagram(
        reserve_request,
        client1,
        1_000_000,
    );
    defer reserve_outcome.deinit(allocator);
    const reserve_wire = try responseWire(&reserve_outcome);
    const reserve_message = try stun.parseExact(reserve_wire);
    const reserve_token_attr = (try reserve_message.find(
        turn.attributes.attribute_reservation_token,
    )) orelse return error.TestExpectedReservationToken;
    const token = try turn.attributes.parseReservationToken(reserve_token_attr.value);
    const reserved_source = try firstRelayedAddress(reserve_wire);
    try std.testing.expect(reserved_source.port % 2 == 0);
    try std.testing.expectEqual(@as(usize, 1), server.reservationCount());
    try std.testing.expectEqual(@as(usize, 1), server.allocationCount());
    try std.testing.expectEqual(
        @as(?u64, 1_000_000 + 30_000_000),
        server.nextExpiryDeadlineUs(),
    );

    const async_client = testClientEndpointAt(50_001);
    const normal_request = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(2),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        null,
        null,
        null,
        null,
        null,
    );
    defer allocator.free(normal_request);
    var normal_outcome = try server.handleClientDatagram(
        normal_request,
        async_client,
        2_000_000,
    );
    defer normal_outcome.deinit(allocator);
    const normal_relayed = try firstRelayedAddress(try responseWire(&normal_outcome));
    try std.testing.expect(normal_relayed.port != reserved_source.port + 1);

    const token_client = testClientEndpointAt(50_002);
    const token_request = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(3),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        null,
        null,
        null,
        token,
        null,
    );
    defer allocator.free(token_request);
    var token_outcome = try server.handleClientDatagram(
        token_request,
        token_client,
        2_500_000,
    );
    defer token_outcome.deinit(allocator);
    const token_wire = try responseWire(&token_outcome);
    const token_message = try stun.parseExact(token_wire);
    try std.testing.expectEqual(
        stun.MessageClass.success_response,
        token_message.class,
    );
    try std.testing.expect(
        (try token_message.find(turn.attributes.attribute_reservation_token)) == null,
    );
    const token_relayed = try firstRelayedAddress(token_wire);
    try std.testing.expectEqual(reserved_source.port + 1, token_relayed.port);
    try std.testing.expect(token_relayed.address.eql(reserved_source.address));
    try std.testing.expectEqual(@as(usize, 0), server.reservationCount());
    try std.testing.expectEqual(@as(usize, 3), server.allocationCount());

    const reuse_client = testClientEndpointAt(50_003);
    var reuse_outcome = try server.handleClientDatagram(
        token_request,
        reuse_client,
        3_000_000,
    );
    defer reuse_outcome.deinit(allocator);
    try std.testing.expectEqual(
        @as(u16, 508),
        try parseErrorResponseCode(try responseWire(&reuse_outcome)),
    );

    const expiring_request = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(4),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        null,
        null,
        true,
        null,
        null,
    );
    defer allocator.free(expiring_request);
    var expiring_outcome = try server.handleClientDatagram(
        expiring_request,
        reuse_client,
        4_000_000,
    );
    defer expiring_outcome.deinit(allocator);
    const expiring_wire = try responseWire(&expiring_outcome);
    const expiring_message = try stun.parseExact(expiring_wire);
    const expiring_token_attr = (try expiring_message.find(
        turn.attributes.attribute_reservation_token,
    )) orelse return error.TestExpectedReservationToken;
    const expiring_token = try turn.attributes.parseReservationToken(
        expiring_token_attr.value,
    );
    try std.testing.expectEqual(@as(usize, 1), server.reservationCount());
    const expired = server.pruneExpired(4_000_000 + 30_000_000);
    try std.testing.expectEqual(@as(usize, 1), expired.reservations_removed);
    try std.testing.expectEqual(@as(usize, 0), server.reservationCount());

    const expired_token_request = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(5),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        null,
        null,
        null,
        expiring_token,
        null,
    );
    defer allocator.free(expired_token_request);
    var expired_token_outcome = try server.handleClientDatagram(
        expired_token_request,
        testClientEndpointAt(50_004),
        34_000_100,
    );
    defer expired_token_outcome.deinit(allocator);
    try std.testing.expectEqual(
        @as(u16, 508),
        try parseErrorResponseCode(try responseWire(&expired_token_outcome)),
    );
}

test "TURN server relays protected ICMP errors with permission and type checks" {
    const allocator = std.testing.allocator;
    var server = try turn_server.TurnServer.init(allocator, testServerConfig());
    defer server.deinit();
    var client = try turn.client.TurnClient.init(allocator, .{
        .server = testServerEndpoint(),
        .username = "user",
        .password = "pass",
        .realm = "rivulet",
        .nonce = "nonce-1",
        .requested_lifetime_seconds = 1_200,
        .additional_address_family = .ipv6,
    });
    defer client.deinit();
    const client_endpoint = testClientEndpoint();
    try establishDualAllocation(
        allocator,
        &server,
        &client,
        client_endpoint,
        1_000_000,
    );
    const allocation = client.currentAllocation() orelse
        return error.TestExpectedAllocation;
    const ipv4_relayed = allocation.relayed_address;
    const ipv6_relayed = allocation.additional_relayed_address orelse
        return error.TestExpectedAdditionalAddress;
    const peer4 = testPeerEndpoint(50_000);
    const peer6 = testPeerIpv6Endpoint(50_001);
    try createPermission(
        allocator,
        &server,
        &client,
        client_endpoint,
        testTransaction(2),
        1_100_000,
        peer4,
    );
    try createPermission(
        allocator,
        &server,
        &client,
        client_endpoint,
        testTransaction(3),
        1_100_100,
        peer6,
    );
    try bindChannel(
        allocator,
        &server,
        &client,
        client_endpoint,
        testTransaction(4),
        1_200_000,
        0x4001,
        peer4,
    );

    var icmp4_outcome = try server.handlePeerIcmp(
        ipv4_relayed,
        .{
            .peer = peer4,
            .icmp_type = 3,
            .code = 4,
            .error_data = .{ 0, 0, 0x05, 0x00 },
        },
        2_000_000,
    );
    defer icmp4_outcome.deinit(allocator);
    const icmp4_relay = try relayToClient(&icmp4_outcome);
    try std.testing.expectEqual(icmp4_relay.destination.port, client_endpoint.port);
    const icmp4_message = try stun.parseExact(icmp4_relay.wire);
    try std.testing.expectEqual(stun.MessageClass.indication, icmp4_message.class);
    try std.testing.expectEqual(stun.Method.data, icmp4_message.method);
    try std.testing.expectEqual(
        @as(usize, 0),
        try icmp4_message.count(turn.attributes.attribute_data),
    );
    const icmp_key = turn.attributes.deriveLongTermCredentialKey("user", "rivulet", "pass");
    try icmp4_message.validateMessageIntegrity(&icmp_key);
    const incoming4 = try client.handleDatagram(
        icmp4_relay.wire,
        testServerEndpoint(),
        2_000_100,
    );
    try std.testing.expect(incoming4 == .data_indication);
    const parsed4 = incoming4.data_indication.icmp orelse
        return error.TestExpectedIcmp;
    try std.testing.expectEqual(@as(u8, 3), parsed4.icmp_type);
    try std.testing.expectEqual(@as(u8, 4), parsed4.code);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0x05, 0x00 },
        &parsed4.error_data,
    );
    try std.testing.expectEqual(@as(usize, 0), incoming4.data_indication.data.len);
    try std.testing.expect(endpointsEqual(incoming4.data_indication.peer, peer4));

    var icmp6_outcome = try server.handlePeerIcmp(
        ipv6_relayed,
        .{
            .peer = peer6,
            .icmp_type = 2,
            .code = 0,
            .error_data = .{ 0, 0, 0x04, 0xD2 },
        },
        2_100_000,
    );
    defer icmp6_outcome.deinit(allocator);
    const icmp6_relay = try relayToClient(&icmp6_outcome);
    const incoming6 = try client.handleDatagram(
        icmp6_relay.wire,
        testServerEndpoint(),
        2_100_100,
    );
    const parsed6 = incoming6.data_indication.icmp orelse
        return error.TestExpectedIcmp;
    try std.testing.expectEqual(@as(u8, 2), parsed6.icmp_type);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0x04, 0xD2 },
        &parsed6.error_data,
    );

    var icmp_zero_outcome = try server.handlePeerIcmp(
        ipv4_relayed,
        .{
            .peer = peer4,
            .icmp_type = 3,
            .code = 3,
            .error_data = .{ 1, 2, 3, 4 },
        },
        2_200_000,
    );
    defer icmp_zero_outcome.deinit(allocator);
    const icmp_zero_relay = try relayToClient(&icmp_zero_outcome);
    const incoming_zero = try client.handleDatagram(
        icmp_zero_relay.wire,
        testServerEndpoint(),
        2_200_100,
    );
    const parsed_zero = incoming_zero.data_indication.icmp orelse
        return error.TestExpectedIcmp;
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 0 },
        &parsed_zero.error_data,
    );

    var invalid_type = try server.handlePeerIcmp(
        ipv4_relayed,
        .{ .peer = peer4, .icmp_type = 8, .code = 0 },
        2_300_000,
    );
    defer invalid_type.deinit(allocator);
    try std.testing.expect(invalid_type == .ignored);

    var no_permission = try server.handlePeerIcmp(
        ipv4_relayed,
        .{
            .peer = testPeerEndpointAlt(50_002),
            .icmp_type = 3,
            .code = 3,
        },
        2_400_000,
    );
    defer no_permission.deinit(allocator);
    try std.testing.expect(no_permission == .ignored);
}

test "TURN server applies DONT-FRAGMENT capability policy" {
    const allocator = std.testing.allocator;
    const client_endpoint = testClientEndpoint();
    const request = try buildAuthenticatedAllocateRequest(
        allocator,
        testTransaction(1),
        "user",
        "rivulet",
        "nonce-1",
        "pass",
        17,
        null,
        null,
        null,
        null,
        turn.attributes.attribute_dont_fragment,
    );
    defer allocator.free(request);

    var server = try turn_server.TurnServer.init(allocator, testServerConfig());
    defer server.deinit();
    var outcome = try server.handleClientDatagram(
        request,
        client_endpoint,
        1_000_000,
    );
    defer outcome.deinit(allocator);
    const response_wire = try responseWire(&outcome);
    try std.testing.expectEqual(
        @as(u16, 420),
        try parseErrorResponseCode(response_wire),
    );
    const response = try stun.parseExact(response_wire);
    const unknown = (try response.find(stun.attribute_unknown_attributes)) orelse
        return error.TestExpectedUnknownAttributes;
    try std.testing.expectEqual(@as(usize, 2), unknown.value.len);
    try std.testing.expectEqual(
        turn.attributes.attribute_dont_fragment,
        std.mem.readInt(u16, unknown.value[0..2], .big),
    );
    try std.testing.expectEqual(@as(usize, 0), server.allocationCount());

    var capable_config = testServerConfig();
    capable_config.supports_dont_fragment = true;
    var capable_server = try turn_server.TurnServer.init(allocator, capable_config);
    defer capable_server.deinit();
    var capable_outcome = try capable_server.handleClientDatagram(
        request,
        client_endpoint,
        1_000_000,
    );
    defer capable_outcome.deinit(allocator);
    const capable_response = try stun.parseExact(
        try responseWire(&capable_outcome),
    );
    try std.testing.expectEqual(
        stun.MessageClass.success_response,
        capable_response.class,
    );
    try std.testing.expectEqual(@as(usize, 1), capable_server.allocationCount());
}
