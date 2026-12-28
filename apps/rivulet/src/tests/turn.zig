const std = @import("std");
const rivulet_config = @import("rivulet-config");
const rivulet_net = @import("rivulet-net");
const rivulet_server = @import("rivulet-server");
const rivulet_crypto_transport = @import("rivulet-crypto-transport");
const rivulet_observability = @import("rivulet-observability");
const endpoints = @import("../endpoints.zig");
const readiness = @import("../readiness.zig");
const turn_service = @import("../services/turn.zig");
const turn_server = @import("../services/turn_server.zig");

const TurnRuntime = turn_service.TurnRuntime;
const TurnServerRuntime = turn_server.TurnServerRuntime;
const stunEndpointFromAddress = endpoints.stunEndpointFromAddress;
const addressFromStunEndpoint = endpoints.addressFromStunEndpoint;
const publishTurnMetrics = turn_service.publishTurnMetrics;
const publishTurnServerMetrics = turn_server.publishTurnServerMetrics;

test "configured TURN runtime allocates, refreshes and publishes metrics" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 1, .low = 1 },
        .{},
    );
    defer server_socket.close(io);
    var server_text_buffer: [64]u8 = undefined;
    const server_text = try std.fmt.bufPrint(
        &server_text_buffer,
        "{f}",
        .{server_socket.localAddress()},
    );

    const stun = rivulet_crypto_transport.webrtc_stun;
    const turn = rivulet_crypto_transport.webrtc_turn;
    var random = std.Random.DefaultPrng.init(0x5455524e);
    var runtime: TurnRuntime = undefined;
    try runtime.init(allocator, io, .{
        .enabled = true,
        .server = server_text,
        .bind = "127.0.0.1:0",
        .address_family = "ipv6",
        .username = "user",
        .password = "pass",
        .initial_retry_ms = 100,
        .maximum_retry_ms = 200,
        .maximum_retransmits = 2,
    }, random.random());
    defer runtime.deinit();

    try runtime.start(1_000_000);
    var first_request = try server_socket.receive(io, allocator, 65_535);
    defer first_request.packet.release();
    const first_message = try stun.parseExact(first_request.packet.bytes());
    const first_family_attribute =
        (try first_message.find(turn.attribute_requested_address_family)) orelse
        return error.TestExpectedAttribute;
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        try turn.parseAddressFamily(first_family_attribute.value),
    );
    const unauthorized = try buildTurnRuntimeTestErrorResponse(
        allocator,
        first_message.transaction_id,
        .allocate,
        401,
        "Unauthorized",
        "realm",
        "nonce-1",
    );
    defer allocator.free(unauthorized);
    try server_socket.send(io, first_request.source, unauthorized);
    _ = try runtime.receiveAndDispatch(1_100_000);

    var second_request = try server_socket.receive(io, allocator, 65_535);
    defer second_request.packet.release();
    const second_message = try stun.parseExact(second_request.packet.bytes());
    const key = turn.deriveLongTermCredentialKey("user", "realm", "pass");
    try second_message.validateMessageIntegrity(&key);
    const relayed: stun.Endpoint = .{
        .address = .{ .ipv6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        } },
        .port = 49_152,
    };
    const allocate_success = try buildTurnRuntimeTestAllocateSuccess(
        allocator,
        second_message.transaction_id,
        &key,
        relayed,
        600,
    );
    defer allocator.free(allocate_success);
    try server_socket.send(io, second_request.source, allocate_success);
    _ = try runtime.receiveAndDispatch(1_200_000);
    try std.testing.expect(runtime.allocationActive());
    try std.testing.expectEqual(@as(u16, 49_152), runtime.relayedEndpoint().?.port);
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        runtime.relayedEndpoint().?.address.family(),
    );
    const refresh_at_us: u64 = 1_200_000 + 300_000_000;
    try std.testing.expectEqual(
        @as(?u64, refresh_at_us),
        runtime.nextTimerDeadlineUs(),
    );

    _ = try runtime.pollTimers(refresh_at_us);
    var refresh_request = try server_socket.receive(io, allocator, 65_535);
    defer refresh_request.packet.release();
    const refresh_message = try stun.parseExact(refresh_request.packet.bytes());
    try std.testing.expectEqual(stun.Method.refresh, refresh_message.method);
    const refresh_success = try buildTurnRuntimeTestRefreshSuccess(
        allocator,
        refresh_message.transaction_id,
        &key,
        600,
    );
    defer allocator.free(refresh_success);
    try server_socket.send(io, refresh_request.source, refresh_success);
    _ = try runtime.receiveAndDispatch(refresh_at_us + 100);
    try std.testing.expectEqual(
        @as(?u64, refresh_at_us + 100 + 300_000_000),
        runtime.nextTimerDeadlineUs(),
    );

    var metrics = rivulet_observability.MetricRegistry.init(allocator);
    defer metrics.deinit();
    publishTurnMetrics(&runtime, &metrics);
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("rivulet_turn_allocation_active").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("rivulet_turn_challenge_retries_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 3),
        metrics.value("rivulet_turn_requests_sent_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 0),
        metrics.value("rivulet_turn_pending_requests").?,
    );
    try std.testing.expectEqual(
        @as(f64, 0),
        metrics.value("rivulet_turn_icmp_indications_received_total").?,
    );
}

test "configured TURN runtime requests and records dual address allocation" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 1, .low = 3 },
        .{},
    );
    defer server_socket.close(io);
    var server_text_buffer: [64]u8 = undefined;
    const server_text = try std.fmt.bufPrint(
        &server_text_buffer,
        "{f}",
        .{server_socket.localAddress()},
    );

    const stun = rivulet_crypto_transport.webrtc_stun;
    const turn = rivulet_crypto_transport.webrtc_turn;
    var random = std.Random.DefaultPrng.init(0x5455524e);
    var runtime: TurnRuntime = undefined;
    try runtime.init(allocator, io, .{
        .enabled = true,
        .server = server_text,
        .bind = "127.0.0.1:0",
        .additional_address_family = "ipv6",
        .username = "user",
        .password = "pass",
        .realm = "realm",
        .nonce = "nonce",
        .initial_retry_ms = 100,
        .maximum_retry_ms = 200,
        .maximum_retransmits = 2,
    }, random.random());
    defer runtime.deinit();

    try runtime.start(1_000_000);
    var request = try server_socket.receive(io, allocator, 65_535);
    defer request.packet.release();
    const request_message = try stun.parseExact(request.packet.bytes());
    const additional_attribute = (try request_message.find(
        turn.attribute_additional_address_family,
    )) orelse return error.TestExpectedAttribute;
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        try turn.parseAddressFamily(additional_attribute.value),
    );
    try std.testing.expect(
        !(try request_message.has(turn.attribute_requested_address_family)),
    );
    const key = turn.deriveLongTermCredentialKey("user", "realm", "pass");
    try request_message.validateMessageIntegrity(&key);

    const ipv4_relayed: stun.Endpoint = .{
        .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .port = 49_152,
    };
    const ipv6_relayed: stun.Endpoint = .{
        .address = .{ .ipv6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        } },
        .port = 49_153,
    };
    const allocate_success = try buildTurnRuntimeTestDualAllocateSuccess(
        allocator,
        request_message.transaction_id,
        &key,
        ipv4_relayed,
        ipv6_relayed,
        600,
    );
    defer allocator.free(allocate_success);
    try server_socket.send(io, request.source, allocate_success);
    _ = try runtime.receiveAndDispatch(1_100_000);
    try std.testing.expect(runtime.allocationActive());
    try std.testing.expectEqual(
        @as(u16, 49_152),
        runtime.relayedEndpoint().?.port,
    );
    try std.testing.expectEqual(
        @as(u16, 49_153),
        runtime.additionalRelayedEndpoint().?.port,
    );
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        runtime.additionalRelayedEndpoint().?.address.family(),
    );
}

test "configured TURN server runtime allocates relays and publishes metrics" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var credentials = [_]rivulet_config.TurnServerCredential{.{
        .username = "server-user",
        .password = "server-pass",
    }};
    var runtime: TurnServerRuntime = undefined;
    var initialized = false;
    var attempt: usize = 0;
    while (attempt < 64) : (attempt += 1) {
        const relay_port_start: u16 = @intCast(50_000 + attempt * 4);
        runtime.init(
            allocator,
            io,
            .{
                .enabled = true,
                .listen = "127.0.0.1:0",
                .realm = "rivulet-test",
                .nonce = "",
                .software = "Rivulet Test TURN",
                .credentials = &credentials,
                .ipv4_relay_address = "127.0.0.1",
                .ipv6_relay_address = "",
                .relay_port_start = relay_port_start,
                .relay_port_end = relay_port_start + 3,
                .maximum_allocations = 16,
                .maximum_allocations_per_user = 4,
                .maximum_permissions_per_allocation = 4,
                .maximum_channels_per_allocation = 4,
                .maximum_reservations = 8,
                .supports_dont_fragment = false,
                .tcp_listen = "127.0.0.1:0",
            },
        ) catch |err| {
            if (err == error.AddressInUse) continue;
            return err;
        };
        initialized = true;
        break;
    }
    if (!initialized) return error.AddressInUse;
    defer runtime.deinit();

    try std.testing.expectEqual(@as(usize, 4), runtime.server.relayCount());
    try std.testing.expectEqual(@as(usize, 32), runtime.nonce.len);
    try std.testing.expect(
        runtime.credentials[0].password.ptr != credentials[0].password.ptr,
    );
    const reservation_token_key =
        runtime.server.coreConst().config.reservation_token_key;
    try std.testing.expect(!std.mem.allEqual(
        u8,
        &reservation_token_key,
        0,
    ));

    const control_address = runtime.server.controlAddress();
    const server_endpoint = stunEndpointFromAddress(
        control_address,
        control_address.getPort(),
    ) orelse return error.TestExpectedServerAddress;
    const client_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5553_5256, .low = 1 },
        .{},
    );
    var client_random = std.Random.DefaultPrng.init(0x5553_5257);
    var client = try rivulet_server.TurnUdpClient.init(
        allocator,
        io,
        client_socket,
        client_random.random(),
        .{
            .server = server_endpoint,
            .username = "server-user",
            .password = "server-pass",
            .requested_lifetime_seconds = 600,
        },
    );
    defer client.deinit();

    var turn_server_relays: [rivulet_server.max_turn_relay_sockets]bool =
        @splat(false);
    var turn_server_tcp_connections: [
        rivulet_server.max_turn_tcp_connections
    ]bool = @splat(false);
    var sip_tcp_connections: [
        rivulet_server.max_sip_tcp_connections
    ]bool = @splat(false);
    try client.startAllocate(1_000_000);
    const first_readiness = try readiness.poll(
        null,
        null,
        null,
        null,
        null,
        &runtime.server,
        null,
        &turn_server_relays,
        &turn_server_tcp_connections,
        &sip_tcp_connections,
        50,
    );
    try std.testing.expect(first_readiness.turn_server_control);
    try std.testing.expectEqual(
        rivulet_server.TurnUdpServerControlOutcome.responded,
        try runtime.server.receiveAndDispatchControl(1_000_100),
    );
    try std.testing.expectEqual(
        rivulet_server.TurnUdpDispatchOutcome.challenge_retried,
        try client.receiveAndDispatch(1_000_200),
    );
    try std.testing.expectEqual(
        rivulet_server.TurnUdpServerControlOutcome.responded,
        try runtime.server.receiveAndDispatchControl(1_000_300),
    );
    try std.testing.expectEqual(
        rivulet_server.TurnUdpDispatchOutcome.allocated,
        try client.receiveAndDispatch(1_000_400),
    );
    const tcp_address = runtime.server.tcpAddress() orelse
        return error.TestExpectedTurnTcpAddress;
    var tcp_connection = try rivulet_net.TcpSession.connect(
        io,
        tcp_address,
        .{ .high = 0x5553_5259, .low = 1 },
    );
    defer tcp_connection.close(io);
    const accept_readiness = try readiness.poll(
        null,
        null,
        null,
        null,
        null,
        &runtime.server,
        null,
        &turn_server_relays,
        &turn_server_tcp_connections,
        &sip_tcp_connections,
        50,
    );
    try std.testing.expect(accept_readiness.turn_server_tcp);
    try std.testing.expect(try runtime.server.acceptTcpConnection());
    try tcp_connection.writeAll(io, &.{0});
    const connection_readiness = try readiness.poll(
        null,
        null,
        null,
        null,
        null,
        &runtime.server,
        null,
        &turn_server_relays,
        &turn_server_tcp_connections,
        &sip_tcp_connections,
        50,
    );
    try std.testing.expect(!connection_readiness.turn_server_tcp);
    try std.testing.expect(turn_server_tcp_connections[0]);
    try std.testing.expect(
        try runtime.server.receiveAndDispatchTcp(0, 1_000_500),
    );
    try std.testing.expect(
        client.turnClientConst().currentState() == .allocated,
    );
    const allocation = client.turnClientConst().currentAllocation() orelse
        return error.TestExpectedAllocation;
    const relayed = allocation.relayed_address;

    var relay_index: ?usize = null;
    for (0..runtime.server.relayCount()) |index| {
        const endpoint = runtime.server.relayEndpoint(index) orelse continue;
        if (endpoint.port == relayed.port and endpoint.address.eql(relayed.address)) {
            relay_index = index;
            break;
        }
    }
    const active_relay_index = relay_index orelse
        return error.TestExpectedRelaySocket;

    var peer_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5553_5258, .low = 2 },
        .{},
    );
    defer peer_socket.close(io);
    const peer_address = peer_socket.localAddress();
    const peer_endpoint = stunEndpointFromAddress(
        peer_address,
        peer_address.getPort(),
    ) orelse return error.TestExpectedPeerAddress;

    try client.createPermission(2_000_000, peer_endpoint);
    try std.testing.expectEqual(
        rivulet_server.TurnUdpServerControlOutcome.responded,
        try runtime.server.receiveAndDispatchControl(2_000_100),
    );
    try std.testing.expectEqual(
        rivulet_server.TurnUdpDispatchOutcome.permission_created,
        try client.receiveAndDispatch(2_000_200),
    );

    try client.sendData(2_100_000, peer_endpoint, "server ping");
    try std.testing.expectEqual(
        rivulet_server.TurnUdpServerControlOutcome.relayed_to_peer,
        try runtime.server.receiveAndDispatchControl(2_100_100),
    );
    var peer_packet = try peer_socket.receive(io, allocator, 65_535);
    defer peer_packet.packet.release();
    try std.testing.expectEqualStrings("server ping", peer_packet.packet.bytes());
    try std.testing.expectEqual(relayed.port, peer_packet.source.getPort());

    try peer_socket.send(io, addressFromStunEndpoint(relayed), "server pong");
    const relay_readiness = try readiness.poll(
        null,
        null,
        null,
        null,
        null,
        &runtime.server,
        null,
        &turn_server_relays,
        &turn_server_tcp_connections,
        &sip_tcp_connections,
        50,
    );
    try std.testing.expect(!relay_readiness.turn_server_control);
    try std.testing.expect(turn_server_relays[active_relay_index]);
    try std.testing.expectEqual(
        rivulet_server.TurnUdpServerRelayOutcome.relayed_to_client,
        try runtime.server.receiveAndDispatchRelay(
            active_relay_index,
            2_200_000,
        ),
    );
    try std.testing.expectEqual(
        rivulet_server.TurnUdpDispatchOutcome.data,
        try client.receiveAndDispatch(2_200_100),
    );
    var received = client.takeReceivedData() orelse
        return error.TestExpectedReceivedData;
    defer received.deinit(allocator);
    try std.testing.expectEqualStrings("server pong", received.payload);

    var metrics = rivulet_observability.MetricRegistry.init(allocator);
    defer metrics.deinit();
    publishTurnServerMetrics(&runtime, &metrics);
    try std.testing.expectEqual(
        @as(f64, 4),
        metrics.value("rivulet_turn_server_relay_sockets").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("rivulet_turn_server_active_allocations").?,
    );
    try std.testing.expectEqual(
        @as(f64, 0),
        metrics.value("rivulet_turn_server_active_reservations").?,
    );
    try std.testing.expectEqual(
        @as(f64, 4),
        metrics.value(
            "rivulet_turn_server_control_datagrams_received_total",
        ).?,
    );
    try std.testing.expectEqual(
        @as(f64, 3),
        metrics.value("rivulet_turn_server_control_responses_sent_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("rivulet_turn_server_control_relays_sent_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value(
            "rivulet_turn_server_relay_datagrams_received_total",
        ).?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value(
            "rivulet_turn_server_relay_client_messages_sent_total",
        ).?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("rivulet_turn_server_tcp_connections_active").?,
    );
}

fn buildTurnRuntimeTestErrorResponse(
    allocator: std.mem.Allocator,
    transaction_id: [rivulet_crypto_transport.webrtc_stun.transaction_id_length]u8,
    method: rivulet_crypto_transport.webrtc_stun.Method,
    code: u16,
    reason: []const u8,
    realm: ?[]const u8,
    nonce: ?[]const u8,
) ![]u8 {
    const stun = rivulet_crypto_transport.webrtc_stun;
    var builder = try stun.Builder.init(
        allocator,
        .error_response,
        method,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addErrorCode(code, reason);
    if (realm) |value| try builder.addText(stun.attribute_realm, value);
    if (nonce) |value| try builder.addText(stun.attribute_nonce, value);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildTurnRuntimeTestAllocateSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [rivulet_crypto_transport.webrtc_stun.transaction_id_length]u8,
    key: []const u8,
    relayed: rivulet_crypto_transport.webrtc_stun.Endpoint,
    lifetime: u32,
) ![]u8 {
    const stun = rivulet_crypto_transport.webrtc_stun;
    const turn = rivulet_crypto_transport.webrtc_turn;
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .allocate,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(turn.attribute_xor_relayed_address, relayed);
    const lifetime_value = turn.encodeLifetime(lifetime);
    try builder.addAttribute(turn.attribute_lifetime, &lifetime_value);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildTurnRuntimeTestDualAllocateSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [rivulet_crypto_transport.webrtc_stun.transaction_id_length]u8,
    key: []const u8,
    ipv4_relayed: rivulet_crypto_transport.webrtc_stun.Endpoint,
    ipv6_relayed: rivulet_crypto_transport.webrtc_stun.Endpoint,
    lifetime: u32,
) ![]u8 {
    const stun = rivulet_crypto_transport.webrtc_stun;
    const turn = rivulet_crypto_transport.webrtc_turn;
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .allocate,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(turn.attribute_xor_relayed_address, ipv4_relayed);
    try builder.addXorAddress(turn.attribute_xor_relayed_address, ipv6_relayed);
    const lifetime_value = turn.encodeLifetime(lifetime);
    try builder.addAttribute(turn.attribute_lifetime, &lifetime_value);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildTurnRuntimeTestRefreshSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [rivulet_crypto_transport.webrtc_stun.transaction_id_length]u8,
    key: []const u8,
    lifetime: u32,
) ![]u8 {
    const stun = rivulet_crypto_transport.webrtc_stun;
    const turn = rivulet_crypto_transport.webrtc_turn;
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .refresh,
        transaction_id,
    );
    defer builder.deinit();
    const lifetime_value = turn.encodeLifetime(lifetime);
    try builder.addAttribute(turn.attribute_lifetime, &lifetime_value);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}
