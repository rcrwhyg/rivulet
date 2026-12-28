const std = @import("std");
const turn = @import("rivulet_turn");
const stun = @import("rivulet_stun");

fn endpointsEqual(left: stun.Endpoint, right: stun.Endpoint) bool {
    return left.port == right.port and left.address.eql(right.address);
}

test "TURN codecs encode attributes, channel data and long-term credentials" {
    const allocator = std.testing.allocator;
    const key = turn.attributes.deriveLongTermCredentialKey("user", "realm", "pass");
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0x84, 0x93, 0xFB, 0xC5, 0x3B, 0xA5, 0x82, 0xFB,
            0x4C, 0x04, 0x4C, 0x45, 0x6B, 0xDC, 0x40, 0xEB,
        },
        &key,
    );

    const channel_bytes = try turn.attributes.encodeChannelNumber(0x4001);
    try std.testing.expectEqualSlices(u8, &.{ 0x40, 0x01, 0, 0 }, &channel_bytes);
    try std.testing.expectEqual(@as(u16, 0x4001), try turn.attributes.parseChannelNumber(&channel_bytes));
    try std.testing.expectError(error.InvalidChannel, turn.attributes.encodeChannelNumber(0x3FFF));
    try std.testing.expectError(
        error.InvalidAttribute,
        turn.attributes.parseChannelNumber(&.{ 0x40, 0x01, 0, 1 }),
    );
    const maximum_channel = try turn.attributes.encodeChannelNumber(turn.attributes.channel_number_max);
    try std.testing.expectEqual(
        turn.attributes.channel_number_max,
        try turn.attributes.parseChannelNumber(&maximum_channel),
    );
    try std.testing.expectError(
        error.InvalidChannel,
        turn.attributes.encodeChannelNumber(0x5000),
    );

    const lifetime = turn.attributes.encodeLifetime(600);
    try std.testing.expectEqual(@as(u32, 600), try turn.attributes.parseLifetime(&lifetime));
    try std.testing.expectError(error.InvalidAttribute, turn.attributes.parseLifetime(&.{ 0, 1 }));

    const transport = turn.attributes.encodeRequestedTransport(.udp);
    try std.testing.expectEqualSlices(u8, &.{ 17, 0, 0, 0 }, &transport);
    try std.testing.expectEqual(turn.attributes.Transport.udp, try turn.attributes.parseRequestedTransport(&transport));
    try std.testing.expectError(
        error.UnsupportedTransport,
        turn.attributes.parseRequestedTransport(&.{ 6, 0, 0, 0 }),
    );
    try std.testing.expectError(
        error.InvalidAttribute,
        turn.attributes.parseRequestedTransport(&.{ 17, 0, 1, 0 }),
    );

    const family = turn.attributes.encodeAddressFamily(.ipv6);
    try std.testing.expectEqualSlices(u8, &.{ 2, 0, 0, 0 }, &family);
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        try turn.attributes.parseAddressFamily(&family),
    );
    try std.testing.expectError(
        error.InvalidAttribute,
        turn.attributes.parseAddressFamily(&.{ 2, 0, 1, 0 }),
    );
    try std.testing.expectError(
        error.InvalidAttribute,
        turn.attributes.parseAddressFamily(&.{ 3, 0, 0, 0 }),
    );

    const address_error = try turn.attributes.encodeAddressErrorCode(
        allocator,
        .ipv6,
        440,
        "Address Family not Supported",
    );
    defer allocator.free(address_error);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 2, 0, 4, 40 },
        address_error[0..4],
    );
    const parsed_address_error = try turn.attributes.parseAddressErrorCode(address_error);
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        parsed_address_error.family,
    );
    try std.testing.expectEqual(@as(u16, 440), parsed_address_error.code);
    try std.testing.expectEqualStrings(
        "Address Family not Supported",
        parsed_address_error.reason,
    );
    var reserved_error = address_error[0..4].*;
    reserved_error[1] = 0xff;
    reserved_error[2] |= 0xe0;
    const parsed_reserved = try turn.attributes.parseAddressErrorCode(&reserved_error);
    try std.testing.expectEqual(@as(u16, 440), parsed_reserved.code);
    try std.testing.expectError(
        error.InvalidAddress,
        turn.attributes.parseAddressErrorCode(&.{ 3, 0, 4, 40 }),
    );
    try std.testing.expectError(
        error.InvalidErrorCode,
        turn.attributes.parseAddressErrorCode(&.{ 2, 0, 2, 40 }),
    );
    try std.testing.expectError(
        error.InvalidErrorCode,
        turn.attributes.parseAddressErrorCode(&.{ 2, 0, 4 }),
    );
    try std.testing.expectError(
        error.InvalidErrorCode,
        turn.attributes.encodeAddressErrorCode(allocator, .ipv6, 700, "invalid"),
    );

    const icmp_value = turn.attributes.encodeIcmp(3, 4, .{ 0, 0, 5, 220 });
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 3, 4, 0, 0, 5, 220 },
        &icmp_value,
    );
    const parsed_icmp = try turn.attributes.parseIcmp(&icmp_value);
    try std.testing.expectEqual(@as(u8, 3), parsed_icmp.icmp_type);
    try std.testing.expectEqual(@as(u8, 4), parsed_icmp.code);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 5, 220 },
        &parsed_icmp.error_data,
    );
    var reserved_icmp = icmp_value;
    reserved_icmp[0] = 0xff;
    reserved_icmp[1] = 0xee;
    try std.testing.expectEqual(
        @as(u8, 3),
        (try turn.attributes.parseIcmp(&reserved_icmp)).icmp_type,
    );
    try std.testing.expectError(
        error.InvalidAttribute,
        turn.attributes.parseIcmp(&.{ 0, 0, 3, 4 }),
    );

    try std.testing.expect(try turn.attributes.parseEvenPort(&.{0x80}));
    try std.testing.expect(!(try turn.attributes.parseEvenPort(&.{0})));
    try std.testing.expectError(error.InvalidAttribute, turn.attributes.parseEvenPort(&.{1}));
    const token = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    try std.testing.expectEqual(token, try turn.attributes.parseReservationToken(&token));
    try std.testing.expectError(error.InvalidAttribute, turn.attributes.parseReservationToken(token[0..7]));

    const channel_data = try turn.framing.encodeChannelData(allocator, 0x4001, "abc");
    defer allocator.free(channel_data);
    try std.testing.expectEqual(@as(usize, 8), channel_data.len);
    try std.testing.expectEqual(@as(u8, 0), channel_data[7]);
    const parsed_channel_data = try turn.framing.parseChannelDataExact(channel_data);
    try std.testing.expectEqual(@as(u16, 0x4001), parsed_channel_data.channel);
    try std.testing.expectEqualStrings("abc", parsed_channel_data.data);
    try std.testing.expectError(
        error.Truncated,
        turn.framing.parseChannelDataExact(channel_data[0..7]),
    );
    try std.testing.expectError(
        error.InvalidChannel,
        turn.framing.parseChannelDataExact(&.{ 0x50, 0x00, 0, 4, 1, 2, 3, 4 }),
    );
    const trailing = try allocator.alloc(u8, channel_data.len + 1);
    defer allocator.free(trailing);
    @memcpy(trailing[0..channel_data.len], channel_data);
    trailing[channel_data.len] = 0;
    try std.testing.expectError(error.TrailingData, turn.framing.parseChannelDataExact(trailing));
}

test "TURN TCP framing distinguishes STUN and padded ChannelData" {
    var stun_header: [stun.header_length]u8 = @splat(0);
    stun_header[0] = 0x00;
    stun_header[1] = 0x01;
    std.mem.writeInt(u16, stun_header[2..4], 8, .big);
    const stun_frame = try turn.framing.parseTcpFrameHeader(&stun_header);
    try std.testing.expectEqual(turn.framing.TcpFrameKind.stun, stun_frame.kind);
    try std.testing.expectEqual(@as(usize, 28), stun_frame.total_length);

    var channel_header = [_]u8{ 0x40, 0x01, 0x00, 0x05 };
    const channel_frame = try turn.framing.parseTcpFrameHeader(&channel_header);
    try std.testing.expectEqual(
        turn.framing.TcpFrameKind.channel_data,
        channel_frame.kind,
    );
    try std.testing.expectEqual(@as(usize, 12), channel_frame.total_length);
    channel_header[2] = 0;
    channel_header[3] = 0;
    const empty_frame = try turn.framing.parseTcpFrameHeader(&channel_header);
    try std.testing.expectEqual(@as(usize, 4), empty_frame.total_length);

    try std.testing.expectError(
        error.Truncated,
        turn.framing.parseTcpFrameHeader(channel_header[0..3]),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        turn.framing.parseTcpFrameHeader(&.{ 0x80, 0, 0, 0 }),
    );
    try std.testing.expectError(
        error.InvalidChannel,
        turn.framing.parseTcpFrameHeader(&.{ 0x50, 0, 0, 4 }),
    );
    stun_header[2] = 0;
    stun_header[3] = 2;
    try std.testing.expectError(
        error.ProtocolViolation,
        turn.framing.parseTcpFrameHeader(&stun_header),
    );
}

test "TURN client handles authentication challenge, allocation and refresh" {
    const allocator = std.testing.allocator;
    const server = testEndpoint(3478);
    const relayed = testEndpoint(49152);
    var client = try turn.client.TurnClient.init(allocator, .{
        .server = server,
        .username = "user",
        .password = "pass",
        .requested_lifetime_seconds = 600,
    });
    defer client.deinit();
    try std.testing.expectEqual(turn.client.ClientState.idle, client.currentState());

    const first_allocate = try client.startAllocate(
        allocator,
        testTransaction(1),
        1_000_000,
    );
    defer allocator.free(first_allocate);
    const first_message = try stun.parseExact(first_allocate);
    try std.testing.expectEqual(stun.Method.allocate, first_message.method);
    try std.testing.expectEqual(stun.MessageClass.request, first_message.class);
    try std.testing.expect(!(try first_message.has(stun.attribute_username)));
    try std.testing.expect(!(try first_message.has(stun.attribute_message_integrity)));
    const requested_transport = (try first_message.find(turn.attributes.attribute_requested_transport)).?;
    try std.testing.expectEqual(
        turn.attributes.Transport.udp,
        try turn.attributes.parseRequestedTransport(requested_transport.value),
    );
    const requested_lifetime = (try first_message.find(turn.attributes.attribute_lifetime)).?;
    try std.testing.expectEqual(@as(u32, 600), try turn.attributes.parseLifetime(requested_lifetime.value));
    try first_message.validateFingerprint();

    const unauthorized = try buildErrorResponse(
        allocator,
        testTransaction(1),
        .allocate,
        401,
        "Unauthorized",
        "realm",
        "nonce-1",
    );
    defer allocator.free(unauthorized);
    const challenge = try client.handleDatagram(unauthorized, server, 1_100_000);
    try std.testing.expect(challenge == .challenge);
    const challenge_transaction = testTransaction(1);
    try std.testing.expectEqualSlices(
        u8,
        &challenge_transaction,
        &challenge.challenge.transaction_id,
    );
    try std.testing.expectEqual(@as(u16, 401), challenge.challenge.error_code);
    try std.testing.expect(!challenge.challenge.stale_nonce);
    try std.testing.expectEqualStrings("realm", challenge.challenge.realm);
    try std.testing.expectEqualStrings("nonce-1", challenge.challenge.nonce);
    try std.testing.expectEqual(turn.client.ClientState.idle, client.currentState());

    const second_allocate = try client.startAllocate(
        allocator,
        testTransaction(2),
        1_200_000,
    );
    defer allocator.free(second_allocate);
    const second_message = try stun.parseExact(second_allocate);
    try std.testing.expectEqualStrings(
        "user",
        (try second_message.find(stun.attribute_username)).?.value,
    );
    try std.testing.expectEqualStrings(
        "realm",
        (try second_message.find(stun.attribute_realm)).?.value,
    );
    try std.testing.expectEqualStrings(
        "nonce-1",
        (try second_message.find(stun.attribute_nonce)).?.value,
    );
    const key = turn.attributes.deriveLongTermCredentialKey("user", "realm", "pass");
    try second_message.validateMessageIntegrity(&key);
    try second_message.validateFingerprint();
    try std.testing.expectEqual(turn.client.ClientState.allocating, client.currentState());

    const tampered_success = try buildAllocateSuccess(
        allocator,
        testTransaction(2),
        &key,
        relayed,
        900,
    );
    defer allocator.free(tampered_success);
    const tampered = try allocator.dupe(u8, tampered_success);
    defer allocator.free(tampered);
    tampered[tampered.len - 1] ^= 1;
    try std.testing.expectError(
        error.InvalidFingerprint,
        client.handleDatagram(tampered, server, 1_250_000),
    );
    try std.testing.expectEqual(turn.client.ClientState.allocating, client.currentState());

    const unsigned_success = try buildAllocateSuccess(
        allocator,
        testTransaction(2),
        null,
        relayed,
        900,
    );
    defer allocator.free(unsigned_success);
    try std.testing.expectError(
        error.InvalidMessageIntegrity,
        client.handleDatagram(unsigned_success, server, 1_275_000),
    );
    try std.testing.expectEqual(turn.client.ClientState.allocating, client.currentState());

    const allocate_success = try buildAllocateSuccess(
        allocator,
        testTransaction(2),
        &key,
        relayed,
        900,
    );
    defer allocator.free(allocate_success);
    const allocated = try client.handleDatagram(allocate_success, server, 1_300_000);
    try std.testing.expect(allocated == .allocated);
    const allocated_transaction = testTransaction(2);
    try std.testing.expectEqualSlices(
        u8,
        &allocated_transaction,
        &allocated.allocated.transaction_id,
    );
    try std.testing.expectEqual(@as(u32, 900), allocated.allocated.lifetime_seconds);
    try std.testing.expectEqual(
        @as(u64, 1_300_000 + 900_000_000),
        allocated.allocated.expires_at_us,
    );
    try std.testing.expectEqual(turn.client.ClientState.allocated, client.currentState());
    try std.testing.expectEqual(relayed.port, client.currentAllocation().?.relayed_address.port);
    try std.testing.expect(relayed.address.eql(
        client.currentAllocation().?.relayed_address.address,
    ));
    try std.testing.expectEqual(
        @as(?u64, 1_300_000 + 450_000_000),
        client.allocationRefreshAtUs(),
    );

    const refresh = try client.startRefresh(
        allocator,
        testTransaction(3),
        1_400_000,
        300,
    );
    defer allocator.free(refresh);
    const refresh_message = try stun.parseExact(refresh);
    try refresh_message.validateMessageIntegrity(&key);
    try std.testing.expectEqual(
        @as(u32, 300),
        try turn.attributes.parseLifetime((try refresh_message.find(turn.attributes.attribute_lifetime)).?.value),
    );

    const stale_nonce = try buildErrorResponse(
        allocator,
        testTransaction(3),
        .refresh,
        438,
        "Stale Nonce",
        null,
        "nonce-2",
    );
    defer allocator.free(stale_nonce);
    const stale_outcome = try client.handleDatagram(stale_nonce, server, 1_500_000);
    try std.testing.expect(stale_outcome == .challenge);
    try std.testing.expect(stale_outcome.challenge.stale_nonce);
    try std.testing.expectEqualStrings("nonce-2", stale_outcome.challenge.nonce);
    try std.testing.expectEqual(turn.client.ClientState.allocated, client.currentState());

    const retried_refresh = try client.startRefresh(
        allocator,
        testTransaction(4),
        1_600_000,
        300,
    );
    defer allocator.free(retried_refresh);
    const retried_message = try stun.parseExact(retried_refresh);
    try std.testing.expectEqualStrings(
        "nonce-2",
        (try retried_message.find(stun.attribute_nonce)).?.value,
    );
    try retried_message.validateMessageIntegrity(&key);
    const refresh_success = try buildRefreshSuccess(
        allocator,
        testTransaction(4),
        &key,
        300,
    );
    defer allocator.free(refresh_success);
    const refreshed = try client.handleDatagram(refresh_success, server, 1_700_000);
    try std.testing.expect(refreshed == .refreshed);
    try std.testing.expect(refreshed.refreshed.active);
    try std.testing.expectEqual(
        @as(u64, 1_700_000 + 300_000_000),
        refreshed.refreshed.expires_at_us.?,
    );
}

test "TURN client requests and validates allocation address family" {
    const allocator = std.testing.allocator;
    const server = testEndpoint(3478);
    const key = turn.attributes.deriveLongTermCredentialKey("user", "realm", "pass");
    var client = try turn.client.TurnClient.init(allocator, .{
        .server = server,
        .username = "user",
        .password = "pass",
        .realm = "realm",
        .nonce = "nonce",
        .requested_address_family = .ipv6,
    });
    defer client.deinit();

    const request = try client.startAllocate(
        allocator,
        testTransaction(1),
        1_000_000,
    );
    defer allocator.free(request);
    const message = try stun.parseExact(request);
    const family_attribute =
        (try message.find(turn.attributes.attribute_requested_address_family)) orelse
        return error.TestExpectedAttribute;
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        try turn.attributes.parseAddressFamily(family_attribute.value),
    );

    const ipv6_relayed: stun.Endpoint = .{
        .address = .{ .ipv6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        } },
        .port = 49_152,
    };
    const success = try buildAllocateSuccess(
        allocator,
        testTransaction(1),
        &key,
        ipv6_relayed,
        600,
    );
    defer allocator.free(success);
    const outcome = try client.handleDatagram(success, server, 1_100_000);
    try std.testing.expect(outcome == .allocated);
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        outcome.allocated.relayed_address.address.family(),
    );

    var mismatch = try turn.client.TurnClient.init(allocator, .{
        .server = server,
        .username = "user",
        .password = "pass",
        .realm = "realm",
        .nonce = "nonce",
        .requested_address_family = .ipv6,
    });
    defer mismatch.deinit();
    const mismatch_request = try mismatch.startAllocate(
        allocator,
        testTransaction(2),
        1_000_000,
    );
    defer allocator.free(mismatch_request);
    const mismatch_success = try buildAllocateSuccess(
        allocator,
        testTransaction(2),
        &key,
        testEndpoint(49_152),
        600,
    );
    defer allocator.free(mismatch_success);
    try std.testing.expectError(
        error.InvalidAddress,
        mismatch.handleDatagram(mismatch_success, server, 1_100_000),
    );
}

test "TURN client handles dual allocation and partial address errors" {
    const allocator = std.testing.allocator;
    const server = testEndpoint(3478);
    const key = turn.attributes.deriveLongTermCredentialKey("user", "realm", "pass");
    const ipv4_relayed = testEndpoint(49_152);
    const ipv6_relayed: stun.Endpoint = .{
        .address = .{ .ipv6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        } },
        .port = 49_153,
    };
    var client = try initDualTurnClient(allocator, server);
    defer client.deinit();
    const request = try client.startAllocate(
        allocator,
        testTransaction(1),
        1_000_000,
    );
    defer allocator.free(request);
    const request_message = try stun.parseExact(request);
    const additional_attribute =
        (try request_message.find(turn.attributes.attribute_additional_address_family)) orelse
        return error.TestExpectedAttribute;
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        try turn.attributes.parseAddressFamily(additional_attribute.value),
    );
    try std.testing.expect(
        !(try request_message.has(turn.attributes.attribute_requested_address_family)),
    );

    const dual_success = try buildAllocateSuccessDual(
        allocator,
        testTransaction(1),
        &key,
        ipv6_relayed,
        ipv4_relayed,
        600,
    );
    defer allocator.free(dual_success);
    const dual_outcome = try client.handleDatagram(
        dual_success,
        server,
        1_100_000,
    );
    try std.testing.expect(dual_outcome == .allocated);
    try std.testing.expectEqual(
        stun.AddressFamily.ipv4,
        dual_outcome.allocated.relayed_address.address.family(),
    );
    try std.testing.expectEqual(
        ipv4_relayed.port,
        dual_outcome.allocated.relayed_address.port,
    );
    const additional = dual_outcome.allocated.additional_relayed_address orelse
        return error.TestExpectedAdditionalAddress;
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        additional.address.family(),
    );
    try std.testing.expectEqual(ipv6_relayed.port, additional.port);
    try std.testing.expect(dual_outcome.allocated.address_error == null);
    try std.testing.expect(
        client.currentAllocation().?.additional_relayed_address != null,
    );
    try std.testing.expect(client.currentAllocation().?.address_error == null);

    var partial_client = try initDualTurnClient(allocator, server);
    defer partial_client.deinit();
    const partial_request = try partial_client.startAllocate(
        allocator,
        testTransaction(2),
        2_000_000,
    );
    defer allocator.free(partial_request);
    const partial_success = try buildAllocateSuccessPartial(
        allocator,
        testTransaction(2),
        &key,
        ipv4_relayed,
        .ipv6,
        440,
        "Address Family not Supported",
        600,
    );
    defer allocator.free(partial_success);
    const partial_outcome = try partial_client.handleDatagram(
        partial_success,
        server,
        2_100_000,
    );
    try std.testing.expect(partial_outcome == .allocated);
    try std.testing.expect(
        partial_outcome.allocated.additional_relayed_address == null,
    );
    const partial_error = partial_outcome.allocated.address_error orelse
        return error.TestExpectedAddressError;
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        partial_error.family,
    );
    try std.testing.expectEqual(@as(u16, 440), partial_error.code);
    try std.testing.expect(
        partial_client.currentAllocation().?.address_error != null,
    );

    var single_address_client = try initDualTurnClient(allocator, server);
    defer single_address_client.deinit();
    const single_address_request = try single_address_client.startAllocate(
        allocator,
        testTransaction(3),
        3_000_000,
    );
    defer allocator.free(single_address_request);
    const single_address_success = try buildAllocateSuccess(
        allocator,
        testTransaction(3),
        &key,
        ipv4_relayed,
        600,
    );
    defer allocator.free(single_address_success);
    const single_address_outcome = try single_address_client.handleDatagram(
        single_address_success,
        server,
        3_100_000,
    );
    try std.testing.expect(single_address_outcome == .allocated);
    try std.testing.expect(
        single_address_outcome.allocated.additional_relayed_address == null,
    );
    try std.testing.expect(single_address_outcome.allocated.address_error == null);

    var duplicate_client = try initDualTurnClient(allocator, server);
    defer duplicate_client.deinit();
    const duplicate_request = try duplicate_client.startAllocate(
        allocator,
        testTransaction(4),
        4_000_000,
    );
    defer allocator.free(duplicate_request);
    const duplicate_success = try buildAllocateSuccessDual(
        allocator,
        testTransaction(4),
        &key,
        ipv4_relayed,
        ipv4_relayed,
        600,
    );
    defer allocator.free(duplicate_success);
    try std.testing.expectError(
        error.InvalidAddress,
        duplicate_client.handleDatagram(
            duplicate_success,
            server,
            4_100_000,
        ),
    );

    var mismatch_client = try initDualTurnClient(allocator, server);
    defer mismatch_client.deinit();
    const mismatch_request = try mismatch_client.startAllocate(
        allocator,
        testTransaction(5),
        5_000_000,
    );
    defer allocator.free(mismatch_request);
    const mismatch_success = try buildAllocateSuccessPartial(
        allocator,
        testTransaction(5),
        &key,
        ipv4_relayed,
        .ipv4,
        508,
        "Insufficient Capacity",
        600,
    );
    defer allocator.free(mismatch_success);
    try std.testing.expectError(
        error.InvalidAddress,
        mismatch_client.handleDatagram(
            mismatch_success,
            server,
            5_100_000,
        ),
    );

    var unsupported_error_client = try initDualTurnClient(allocator, server);
    defer unsupported_error_client.deinit();
    const unsupported_error_request = try unsupported_error_client.startAllocate(
        allocator,
        testTransaction(6),
        6_000_000,
    );
    defer allocator.free(unsupported_error_request);
    const unsupported_error_success = try buildAllocateSuccessPartial(
        allocator,
        testTransaction(6),
        &key,
        ipv4_relayed,
        .ipv6,
        400,
        "Bad Request",
        600,
    );
    defer allocator.free(unsupported_error_success);
    try std.testing.expectError(
        error.InvalidErrorCode,
        unsupported_error_client.handleDatagram(
            unsupported_error_success,
            server,
            6_100_000,
        ),
    );
}

test "TURN client manages permissions, channels and relayed data" {
    const allocator = std.testing.allocator;
    const server = testEndpoint(3478);
    const relayed = testEndpoint(49152);
    const peer = testEndpoint(50000);
    const key = turn.attributes.deriveLongTermCredentialKey("user", "realm", "pass");
    var client = try turn.client.TurnClient.init(allocator, .{
        .server = server,
        .username = "user",
        .password = "pass",
        .realm = "realm",
        .nonce = "nonce-1",
        .requested_lifetime_seconds = 600,
    });
    defer client.deinit();

    const allocate = try client.startAllocate(
        allocator,
        testTransaction(1),
        1_000_000,
    );
    defer allocator.free(allocate);
    const allocate_success = try buildAllocateSuccess(
        allocator,
        testTransaction(1),
        &key,
        relayed,
        1200,
    );
    defer allocator.free(allocate_success);
    _ = try client.handleDatagram(allocate_success, server, 1_100_000);

    const permission_request = try client.startCreatePermission(
        allocator,
        testTransaction(2),
        1_200_000,
        peer,
    );
    defer allocator.free(permission_request);
    const permission_message = try stun.parseExact(permission_request);
    try permission_message.validateMessageIntegrity(&key);
    const peer_attribute = (try permission_message.find(turn.attributes.attribute_xor_peer_address)).?;
    const parsed_peer = try turn.attributes.parseXorPeerAddress(
        peer_attribute.value,
        permission_message.transaction_id,
    );
    try std.testing.expect(endpointsEqual(peer, parsed_peer));
    const permission_success = try buildSimpleSuccess(
        allocator,
        testTransaction(2),
        .create_permission,
        &key,
    );
    defer allocator.free(permission_success);
    const permission_outcome = try client.handleDatagram(
        permission_success,
        server,
        1_300_000,
    );
    try std.testing.expect(permission_outcome == .permission_created);
    try std.testing.expect(client.permission(peer) != null);
    try std.testing.expectEqual(
        @as(u64, 1_300_000 + 300_000_000),
        client.permission(peer).?.expires_at_us,
    );
    try std.testing.expectEqual(
        @as(?u64, 1_300_000 + 300_000_000),
        client.nextTimerDeadlineUs(),
    );

    const channel_request = try client.startChannelBind(
        allocator,
        testTransaction(3),
        1_400_000,
        0x4001,
        peer,
    );
    defer allocator.free(channel_request);
    const channel_message = try stun.parseExact(channel_request);
    try channel_message.validateMessageIntegrity(&key);
    try std.testing.expectEqual(
        @as(u16, 0x4001),
        try turn.attributes.parseChannelNumber(
            (try channel_message.find(turn.attributes.attribute_channel_number)).?.value,
        ),
    );
    const channel_success = try buildSimpleSuccess(
        allocator,
        testTransaction(3),
        .channel_bind,
        &key,
    );
    defer allocator.free(channel_success);
    const channel_outcome = try client.handleDatagram(
        channel_success,
        server,
        1_500_000,
    );
    try std.testing.expect(channel_outcome == .channel_bound);
    try std.testing.expect(client.channel(0x4001) != null);
    try std.testing.expect(client.permission(peer) != null);
    try std.testing.expectEqual(
        @as(?u64, 1_500_000 + 300_000_000),
        client.nextTimerDeadlineUs(),
    );

    const indication = try client.sendIndication(
        allocator,
        testTransaction(4),
        peer,
        "relay me",
        1_600_000,
    );
    defer allocator.free(indication);
    const indication_message = try stun.parseExact(indication);
    try std.testing.expectEqual(stun.MessageClass.indication, indication_message.class);
    try std.testing.expectEqual(stun.Method.send, indication_message.method);
    try std.testing.expectEqualStrings(
        "relay me",
        (try indication_message.find(turn.attributes.attribute_data)).?.value,
    );
    try std.testing.expect(!(try indication_message.has(stun.attribute_message_integrity)));
    const indication_peer = try turn.attributes.parseXorPeerAddress(
        (try indication_message.find(turn.attributes.attribute_xor_peer_address)).?.value,
        indication_message.transaction_id,
    );
    try std.testing.expect(endpointsEqual(peer, indication_peer));

    const channel_data = try client.sendChannelData(
        allocator,
        0x4001,
        "channel payload",
        1_600_000,
    );
    defer allocator.free(channel_data);
    const parsed_channel = try turn.framing.parseChannelDataExact(channel_data);
    try std.testing.expectEqual(@as(u16, 0x4001), parsed_channel.channel);
    try std.testing.expectEqualStrings("channel payload", parsed_channel.data);

    const inbound_indication = try buildDataIndication(
        allocator,
        testTransaction(5),
        peer,
        "from peer",
        &key,
    );
    defer allocator.free(inbound_indication);
    const data_outcome = try client.handleDatagram(
        inbound_indication,
        server,
        1_600_000,
    );
    try std.testing.expect(data_outcome == .data_indication);
    try std.testing.expectEqualStrings("from peer", data_outcome.data_indication.data);
    try std.testing.expect(endpointsEqual(peer, data_outcome.data_indication.peer));

    const inbound_channel_data = try turn.framing.encodeChannelData(
        allocator,
        0x4001,
        "channel from peer",
    );
    defer allocator.free(inbound_channel_data);
    const channel_data_outcome = try client.handleDatagram(
        inbound_channel_data,
        server,
        1_600_000,
    );
    try std.testing.expect(channel_data_outcome == .channel_data);
    try std.testing.expectEqualStrings(
        "channel from peer",
        channel_data_outcome.channel_data.data,
    );
    try std.testing.expect(endpointsEqual(peer, channel_data_outcome.channel_data.peer));
    try std.testing.expectError(
        error.UnknownServer,
        client.handleDatagram(inbound_channel_data, testEndpoint(3479), 1_600_000),
    );

    const after_permission_expiry: u64 = 1_500_000 + 300_000_000;
    const expired_permissions = client.pruneExpired(after_permission_expiry);
    try std.testing.expect(!expired_permissions.allocation_expired);
    try std.testing.expectEqual(@as(usize, 1), expired_permissions.permissions_removed);
    try std.testing.expectEqual(@as(usize, 0), expired_permissions.channels_removed);
    try std.testing.expectError(
        error.PermissionMissing,
        client.sendIndication(
            allocator,
            testTransaction(6),
            peer,
            "blocked",
            after_permission_expiry,
        ),
    );
    const still_bound = try client.sendChannelData(
        allocator,
        0x4001,
        "still bound",
        after_permission_expiry,
    );
    defer allocator.free(still_bound);

    const after_channel_expiry: u64 = 1_500_000 + 600_000_000;
    const expired_channels = client.pruneExpired(after_channel_expiry);
    try std.testing.expectEqual(@as(usize, 1), expired_channels.channels_removed);
    try std.testing.expectError(
        error.ChannelNotBound,
        client.sendChannelData(
            allocator,
            0x4001,
            "expired",
            after_channel_expiry,
        ),
    );

    const delete_refresh = try client.startRefresh(
        allocator,
        testTransaction(7),
        after_channel_expiry,
        0,
    );
    defer allocator.free(delete_refresh);
    const delete_message = try stun.parseExact(delete_refresh);
    try std.testing.expectEqual(
        @as(u32, 0),
        try turn.attributes.parseLifetime((try delete_message.find(turn.attributes.attribute_lifetime)).?.value),
    );
    const delete_success = try buildRefreshSuccess(
        allocator,
        testTransaction(7),
        &key,
        0,
    );
    defer allocator.free(delete_success);
    const deleted = try client.handleDatagram(
        delete_success,
        server,
        after_channel_expiry + 1_000_000,
    );
    try std.testing.expect(deleted == .refreshed);
    try std.testing.expect(!deleted.refreshed.active);
    try std.testing.expect(client.currentAllocation() == null);
    try std.testing.expectEqual(turn.client.ClientState.idle, client.currentState());
    try std.testing.expectEqual(@as(usize, 0), client.permissionCount());
    try std.testing.expectEqual(@as(usize, 0), client.channelCount());
}

test "TURN client parses ICMP Data indications and rejects ambiguous payloads" {
    const allocator = std.testing.allocator;
    const server = testEndpoint(3478);
    const peer = testEndpoint(50000);
    const key = turn.attributes.deriveLongTermCredentialKey("user", "realm", "pass");
    var client = try turn.client.TurnClient.init(allocator, .{
        .server = server,
        .username = "user",
        .password = "pass",
        .realm = "realm",
        .nonce = "nonce",
    });
    defer client.deinit();

    const icmp_value = turn.attributes.encodeIcmp(3, 4, .{ 0, 0, 5, 220 });
    var icmp_builder = try stun.Builder.init(
        allocator,
        .indication,
        .data,
        testTransaction(1),
    );
    defer icmp_builder.deinit();
    try icmp_builder.addXorAddress(turn.attributes.attribute_xor_peer_address, peer);
    try icmp_builder.addAttribute(turn.attributes.attribute_icmp, &icmp_value);
    try icmp_builder.addMessageIntegrity(&key);
    try icmp_builder.addFingerprint();
    const icmp_wire = try icmp_builder.finish();
    defer allocator.free(icmp_wire);
    const outcome = try client.handleDatagram(icmp_wire, server, 1_000_000);
    try std.testing.expect(outcome == .data_indication);
    const icmp = outcome.data_indication.icmp orelse
        return error.TestExpectedIcmp;
    try std.testing.expectEqual(@as(u8, 3), icmp.icmp_type);
    try std.testing.expectEqual(@as(u8, 4), icmp.code);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 5, 220 },
        &icmp.error_data,
    );
    try std.testing.expectEqual(@as(usize, 0), outcome.data_indication.data.len);
    try std.testing.expect(endpointsEqual(outcome.data_indication.peer, peer));

    var both_builder = try stun.Builder.init(
        allocator,
        .indication,
        .data,
        testTransaction(2),
    );
    defer both_builder.deinit();
    try both_builder.addXorAddress(turn.attributes.attribute_xor_peer_address, peer);
    try both_builder.addAttribute(turn.attributes.attribute_data, "ambiguous");
    try both_builder.addAttribute(turn.attributes.attribute_icmp, &icmp_value);
    try both_builder.addMessageIntegrity(&key);
    try both_builder.addFingerprint();
    const both_wire = try both_builder.finish();
    defer allocator.free(both_wire);
    try std.testing.expectError(
        error.InvalidAttribute,
        client.handleDatagram(both_wire, server, 1_000_100),
    );

    var empty_builder = try stun.Builder.init(
        allocator,
        .indication,
        .data,
        testTransaction(3),
    );
    defer empty_builder.deinit();
    try empty_builder.addXorAddress(turn.attributes.attribute_xor_peer_address, peer);
    try empty_builder.addMessageIntegrity(&key);
    try empty_builder.addFingerprint();
    const empty_wire = try empty_builder.finish();
    defer allocator.free(empty_wire);
    try std.testing.expectError(
        error.InvalidAttribute,
        client.handleDatagram(empty_wire, server, 1_000_200),
    );
}

test "TURN client records allocation reservation tokens" {
    const allocator = std.testing.allocator;
    const server = testEndpoint(3478);
    const relayed = testEndpoint(49_152);
    const key = turn.attributes.deriveLongTermCredentialKey("user", "realm", "pass");
    var client = try turn.client.TurnClient.init(allocator, .{
        .server = server,
        .username = "user",
        .password = "pass",
        .realm = "realm",
        .nonce = "nonce",
    });
    defer client.deinit();
    const request = try client.startAllocate(
        allocator,
        testTransaction(1),
        1_000_000,
    );
    defer allocator.free(request);
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .allocate,
        testTransaction(1),
    );
    defer builder.deinit();
    try builder.addXorAddress(turn.attributes.attribute_xor_relayed_address, relayed);
    const token = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    try builder.addAttribute(turn.attributes.attribute_reservation_token, &token);
    const lifetime_value = turn.attributes.encodeLifetime(600);
    try builder.addAttribute(turn.attributes.attribute_lifetime, &lifetime_value);
    try builder.addMessageIntegrity(&key);
    try builder.addFingerprint();
    const success = try builder.finish();
    defer allocator.free(success);
    const outcome = try client.handleDatagram(success, server, 1_100_000);
    try std.testing.expect(outcome == .allocated);
    try std.testing.expectEqual(
        @as(?[8]u8, token),
        outcome.allocated.reservation_token,
    );
    try std.testing.expectEqual(
        @as(?[8]u8, token),
        client.currentAllocation().?.reservation_token,
    );
}

test "TURN client rejects invalid configuration, transactions and integrity" {
    const allocator = std.testing.allocator;
    const server = testEndpoint(3478);
    try std.testing.expectError(
        error.InvalidConfig,
        turn.client.TurnClient.init(allocator, .{
            .server = server,
            .username = "",
            .password = "pass",
        }),
    );
    try std.testing.expectError(
        error.InvalidConfig,
        turn.client.TurnClient.init(allocator, .{
            .server = server,
            .username = "user",
            .password = "pass",
            .nonce = "nonce",
        }),
    );
    try std.testing.expectError(
        error.InvalidConfig,
        turn.client.TurnClient.init(allocator, .{
            .server = server,
            .username = "user",
            .password = "pass",
            .additional_address_family = .ipv4,
        }),
    );
    try std.testing.expectError(
        error.InvalidConfig,
        turn.client.TurnClient.init(allocator, .{
            .server = server,
            .username = "user",
            .password = "pass",
            .requested_address_family = .ipv4,
            .additional_address_family = .ipv6,
        }),
    );
    try std.testing.expectError(
        error.InvalidLifetime,
        turn.client.TurnClient.init(allocator, .{
            .server = server,
            .username = "user",
            .password = "pass",
            .requested_lifetime_seconds = 3601,
        }),
    );

    var client = try turn.client.TurnClient.init(allocator, .{
        .server = server,
        .username = "user",
        .password = "pass",
        .realm = "realm",
        .nonce = "nonce",
        .max_transactions = 1,
        .max_permissions = 1,
        .max_channels = 1,
    });
    defer client.deinit();
    const allocate = try client.startAllocate(
        allocator,
        testTransaction(1),
        1_000_000,
    );
    defer allocator.free(allocate);
    try std.testing.expectError(
        error.AllocationAlreadyActive,
        client.startAllocate(allocator, testTransaction(2), 1_000_000),
    );
    try std.testing.expect(client.cancelTransaction(testTransaction(1)));
    try std.testing.expect(!client.cancelTransaction(testTransaction(1)));
    try std.testing.expectEqual(turn.client.ClientState.idle, client.currentState());

    const key = turn.attributes.deriveLongTermCredentialKey("user", "realm", "pass");
    const allocate_retry = try client.startAllocate(
        allocator,
        testTransaction(1),
        1_100_000,
    );
    defer allocator.free(allocate_retry);
    const allocate_success = try buildAllocateSuccess(
        allocator,
        testTransaction(1),
        &key,
        testEndpoint(49152),
        600,
    );
    defer allocator.free(allocate_success);
    _ = try client.handleDatagram(allocate_success, server, 1_200_000);
    try std.testing.expectEqual(turn.client.ClientState.allocated, client.currentState());

    const permission_request = try client.startCreatePermission(
        allocator,
        testTransaction(2),
        1_300_000,
        testEndpoint(50000),
    );
    defer allocator.free(permission_request);
    try std.testing.expectError(
        error.DuplicateTransaction,
        client.startRefresh(
            allocator,
            testTransaction(2),
            1_300_000,
            null,
        ),
    );
    try std.testing.expectError(
        error.OutOfCapacity,
        client.startRefresh(
            allocator,
            testTransaction(3),
            1_300_000,
            null,
        ),
    );
    try std.testing.expect(client.cancelTransaction(testTransaction(2)));
    try std.testing.expect(!client.cancelTransaction(testTransaction(2)));

    const unknown_transaction = try buildSimpleSuccess(
        allocator,
        testTransaction(99),
        .allocate,
        null,
    );
    defer allocator.free(unknown_transaction);
    const ignored = try client.handleDatagram(unknown_transaction, server, 1_100_000);
    try std.testing.expect(ignored == .ignored);

    const bad_channel_data = [_]u8{ 0x40, 0x01, 0x00, 0x04, 1, 2, 3 };
    try std.testing.expectError(
        error.Truncated,
        turn.framing.parseChannelDataExact(&bad_channel_data),
    );
    try std.testing.expectError(
        error.InvalidChannel,
        turn.framing.encodeChannelData(allocator, 0x8000, "bad"),
    );

    try std.testing.expectError(
        error.InvalidChannel,
        client.startChannelBind(
            allocator,
            testTransaction(3),
            1_300_000,
            0x3FFF,
            testEndpoint(50000),
        ),
    );

    var indication_builder = try stun.Builder.init(
        allocator,
        .indication,
        .data,
        testTransaction(4),
    );
    defer indication_builder.deinit();
    try indication_builder.addXorAddress(
        turn.attributes.attribute_xor_peer_address,
        testEndpoint(50000),
    );
    try indication_builder.addAttribute(turn.attributes.attribute_data, "tampered");
    try indication_builder.addMessageIntegrity(&key);
    const indication = try indication_builder.finish();
    defer allocator.free(indication);
    const tampered = try allocator.dupe(u8, indication);
    defer allocator.free(tampered);
    tampered[tampered.len - 1] ^= 1;
    try std.testing.expectError(
        error.InvalidMessageIntegrity,
        client.handleDatagram(tampered, server, 1_400_000),
    );
}

test "TURN client enforces permission and channel bounds and allocation expiry" {
    const allocator = std.testing.allocator;
    const server = testEndpoint(3478);
    const relayed = testEndpoint(49152);
    const peer_a = testEndpoint(50000);
    const peer_b: stun.Endpoint = .{
        .address = .{ .ipv4 = .{ 192, 0, 2, 11 } },
        .port = 50001,
    };
    const key = turn.attributes.deriveLongTermCredentialKey("user", "realm", "pass");
    var client = try turn.client.TurnClient.init(allocator, .{
        .server = server,
        .username = "user",
        .password = "pass",
        .realm = "realm",
        .nonce = "nonce",
        .max_permissions = 1,
        .max_channels = 1,
    });
    defer client.deinit();

    const allocate = try client.startAllocate(
        allocator,
        testTransaction(1),
        1_000_000,
    );
    defer allocator.free(allocate);
    const allocate_success = try buildAllocateSuccess(
        allocator,
        testTransaction(1),
        &key,
        relayed,
        600,
    );
    defer allocator.free(allocate_success);
    _ = try client.handleDatagram(allocate_success, server, 1_100_000);

    const permission_a = try client.startCreatePermission(
        allocator,
        testTransaction(2),
        1_200_000,
        peer_a,
    );
    defer allocator.free(permission_a);
    const permission_success = try buildSimpleSuccess(
        allocator,
        testTransaction(2),
        .create_permission,
        &key,
    );
    defer allocator.free(permission_success);
    _ = try client.handleDatagram(permission_success, server, 1_300_000);
    try std.testing.expectError(
        error.OutOfCapacity,
        client.startCreatePermission(
            allocator,
            testTransaction(3),
            1_300_000,
            peer_b,
        ),
    );

    const channel_a = try client.startChannelBind(
        allocator,
        testTransaction(4),
        1_400_000,
        0x4001,
        peer_a,
    );
    defer allocator.free(channel_a);
    const channel_success = try buildSimpleSuccess(
        allocator,
        testTransaction(4),
        .channel_bind,
        &key,
    );
    defer allocator.free(channel_success);
    _ = try client.handleDatagram(channel_success, server, 1_500_000);
    try std.testing.expectError(
        error.OutOfCapacity,
        client.startChannelBind(
            allocator,
            testTransaction(5),
            1_500_000,
            0x4002,
            peer_a,
        ),
    );
    try std.testing.expectError(
        error.ChannelAlreadyBound,
        client.startChannelBind(
            allocator,
            testTransaction(6),
            1_500_000,
            0x4001,
            peer_b,
        ),
    );

    const expired = client.pruneExpired(1_100_000 + 600_000_000);
    try std.testing.expect(expired.allocation_expired);
    try std.testing.expectEqual(@as(usize, 1), expired.permissions_removed);
    try std.testing.expectEqual(@as(usize, 1), expired.channels_removed);
    try std.testing.expect(client.currentAllocation() == null);
    try std.testing.expectEqual(turn.client.ClientState.idle, client.currentState());
    try std.testing.expectEqual(@as(usize, 0), client.permissionCount());
    try std.testing.expectEqual(@as(usize, 0), client.channelCount());
    try std.testing.expectEqual(@as(usize, 0), client.transactionCount());
}

fn testTransaction(value: u8) [stun.transaction_id_length]u8 {
    var transaction: [stun.transaction_id_length]u8 = @splat(value);
    transaction[0] = value;
    transaction[stun.transaction_id_length - 1] = value +% 1;
    return transaction;
}

fn testEndpoint(port: u16) stun.Endpoint {
    return .{
        .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .port = port,
    };
}

fn buildErrorResponse(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    method: stun.Method,
    code: u16,
    reason: []const u8,
    realm: ?[]const u8,
    nonce: ?[]const u8,
) ![]u8 {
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

fn buildAllocateSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    key: ?[]const u8,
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
    try builder.addXorAddress(turn.attributes.attribute_xor_relayed_address, relayed);
    const lifetime_value = turn.attributes.encodeLifetime(lifetime);
    try builder.addAttribute(turn.attributes.attribute_lifetime, &lifetime_value);
    if (key) |value| try builder.addMessageIntegrity(value);
    try builder.addFingerprint();
    return builder.finish();
}

fn initDualTurnClient(
    allocator: std.mem.Allocator,
    server: stun.Endpoint,
) !turn.client.TurnClient {
    return turn.client.TurnClient.init(allocator, .{
        .server = server,
        .username = "user",
        .password = "pass",
        .realm = "realm",
        .nonce = "nonce",
        .additional_address_family = .ipv6,
    });
}

fn buildAllocateSuccessDual(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    key: ?[]const u8,
    first: stun.Endpoint,
    second: stun.Endpoint,
    lifetime: u32,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .allocate,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(turn.attributes.attribute_xor_relayed_address, first);
    try builder.addXorAddress(turn.attributes.attribute_xor_relayed_address, second);
    const lifetime_value = turn.attributes.encodeLifetime(lifetime);
    try builder.addAttribute(turn.attributes.attribute_lifetime, &lifetime_value);
    if (key) |value| try builder.addMessageIntegrity(value);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildAllocateSuccessPartial(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    key: ?[]const u8,
    relayed: stun.Endpoint,
    error_family: stun.AddressFamily,
    error_code: u16,
    error_reason: []const u8,
    lifetime: u32,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .allocate,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(turn.attributes.attribute_xor_relayed_address, relayed);
    const error_value = try turn.attributes.encodeAddressErrorCode(
        allocator,
        error_family,
        error_code,
        error_reason,
    );
    defer allocator.free(error_value);
    try builder.addAttribute(turn.attributes.attribute_address_error_code, error_value);
    const lifetime_value = turn.attributes.encodeLifetime(lifetime);
    try builder.addAttribute(turn.attributes.attribute_lifetime, &lifetime_value);
    if (key) |value| try builder.addMessageIntegrity(value);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildRefreshSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    key: []const u8,
    lifetime: u32,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .refresh,
        transaction_id,
    );
    defer builder.deinit();
    const lifetime_value = turn.attributes.encodeLifetime(lifetime);
    try builder.addAttribute(turn.attributes.attribute_lifetime, &lifetime_value);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildSimpleSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    method: stun.Method,
    key: ?[]const u8,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        method,
        transaction_id,
    );
    defer builder.deinit();
    if (key) |value| try builder.addMessageIntegrity(value);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildDataIndication(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    peer: stun.Endpoint,
    data: []const u8,
    key: []const u8,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .indication,
        .data,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(turn.attributes.attribute_xor_peer_address, peer);
    try builder.addAttribute(turn.attributes.attribute_data, data);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

test "TURN exposes explicit client, server and framing submodules" {
    try std.testing.expectEqual(@as(u16, 0x000D), turn.attributes.attribute_lifetime);
    try std.testing.expect(turn.framing.TcpFrameHeader != void);
    try std.testing.expect(turn.client.TurnClient != void);
    try std.testing.expect(turn.server.TurnServer != void);
}
