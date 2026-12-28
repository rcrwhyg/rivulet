const std = @import("std");
const stun = @import("rivulet_stun");
const turn = @import("rivulet_turn");
const turn_server = @import("rivulet_turn").server;

const seed = 0x5455524E;

fn mutations(
    allocator: std.mem.Allocator,
    input: []const u8,
    maximum: usize,
) std.mem.Allocator.Error![]const []const u8 {
    var outputs: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer {
        for (outputs.items) |item| allocator.free(item);
        outputs.deinit(allocator);
    }
    try outputs.append(allocator, try allocator.dupe(u8, &.{}));
    try outputs.append(allocator, try allocator.dupe(u8, input[0..@min(input.len, 4)]));
    try outputs.append(allocator, try allocator.dupe(u8, input[0..@min(input.len, 20)]));
    try outputs.append(allocator, try allocator.dupe(u8, input));
    var rng = std.Random.DefaultPrng.init(seed);
    const random = rng.random();
    var index: usize = 0;
    while (index < maximum) : (index += 1) {
        const copy = try allocator.dupe(u8, input);
        const position = random.uintLessThan(usize, copy.len);
        switch (random.uintLessThan(u4, 8)) {
            0 => copy[position] ^= 0xff,
            1 => copy[position] = 0,
            2 => copy[position] = 0xff,
            3 => copy[position] ^= 1,
            4 => copy[position] = random.int(u8),
            5 => std.mem.swap(u8, &copy[position], &copy[random.uintLessThan(usize, copy.len)]),
            6 => copy[position] = @truncate(position * 131),
            else => copy[position] = @truncate(random.int(u8) +% 1),
        }
        try outputs.append(allocator, copy);
    }
    return outputs.toOwnedSlice(allocator);
}

fn freeMutations(allocator: std.mem.Allocator, items: []const []const u8) void {
    for (items) |item| allocator.free(item);
    allocator.free(items);
}

test "TURN client survives deterministic malformed datagrams" {
    const allocator = std.testing.allocator;
    const server: stun.Endpoint = .{
        .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .port = 3478,
    };
    var client = try turn.client.TurnClient.init(allocator, .{
        .server = server,
        .username = "user",
        .password = "pass",
        .realm = "realm",
        .nonce = "nonce",
    });
    defer client.deinit();

    const key = turn.attributes.deriveLongTermCredentialKey("user", "realm", "pass");
    var builder = try stun.Builder.init(
        allocator,
        .indication,
        .data,
        [stun.transaction_id_length]u8{
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        },
    );
    defer builder.deinit();
    try builder.addXorAddress(turn.attributes.attribute_xor_peer_address, .{
        .address = .{ .ipv4 = .{ 198, 51, 100, 7 } },
        .port = 50_000,
    });
    try builder.addAttribute(turn.attributes.attribute_data, "relay payload");
    try builder.addMessageIntegrity(&key);
    try builder.addFingerprint();
    const indication = try builder.finish();
    defer allocator.free(indication);
    const channel_data = try turn.framing.encodeChannelData(allocator, 0x4001, "channel payload");
    defer allocator.free(channel_data);
    var icmp_builder = try stun.Builder.init(
        allocator,
        .indication,
        .data,
        [_]u8{ 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 },
    );
    defer icmp_builder.deinit();
    try icmp_builder.addXorAddress(turn.attributes.attribute_xor_peer_address, .{
        .address = .{ .ipv4 = .{ 198, 51, 100, 7 } },
        .port = 50_000,
    });
    const icmp_value = turn.attributes.encodeIcmp(3, 4, .{ 0, 0, 5, 0 });
    try icmp_builder.addAttribute(turn.attributes.attribute_icmp, &icmp_value);
    try icmp_builder.addMessageIntegrity(&key);
    try icmp_builder.addFingerprint();
    const icmp_indication = try icmp_builder.finish();
    defer allocator.free(icmp_indication);

    for ([_][]const u8{ indication, channel_data, icmp_indication }) |valid| {
        const corpus = try mutations(allocator, valid, 96);
        defer freeMutations(allocator, corpus);
        for (corpus) |payload| {
            _ = client.handleDatagram(payload, server, 0) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => continue,
            };
        }
    }

    const dual_transaction: [stun.transaction_id_length]u8 = .{
        9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2,
    };
    var dual_builder = try stun.Builder.init(
        allocator,
        .success_response,
        .allocate,
        dual_transaction,
    );
    defer dual_builder.deinit();
    try dual_builder.addXorAddress(turn.attributes.attribute_xor_relayed_address, .{
        .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .port = 49_152,
    });
    try dual_builder.addXorAddress(turn.attributes.attribute_xor_relayed_address, .{
        .address = .{ .ipv6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        } },
        .port = 49_153,
    });
    const lifetime_value = turn.attributes.encodeLifetime(600);
    try dual_builder.addAttribute(turn.attributes.attribute_lifetime, &lifetime_value);
    try dual_builder.addMessageIntegrity(&key);
    try dual_builder.addFingerprint();
    const dual_response = try dual_builder.finish();
    defer allocator.free(dual_response);

    const dual_corpus = try mutations(allocator, dual_response, 96);
    defer freeMutations(allocator, dual_corpus);
    for (dual_corpus) |payload| {
        var dual_client = try turn.client.TurnClient.init(allocator, .{
            .server = server,
            .username = "user",
            .password = "pass",
            .realm = "realm",
            .nonce = "nonce",
            .additional_address_family = .ipv6,
        });
        defer dual_client.deinit();
        const request = try dual_client.startAllocate(
            allocator,
            dual_transaction,
            0,
        );
        defer allocator.free(request);
        _ = dual_client.handleDatagram(payload, server, 0) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => continue,
        };
    }
}

test "TURN server survives deterministic malformed Allocate datagrams" {
    const allocator = std.testing.allocator;
    const credentials = [_]turn_server.Credential{.{
        .username = "user",
        .password = "pass",
    }};
    const config: turn_server.Config = .{
        .realm = "realm",
        .nonce = "nonce",
        .credentials = &credentials,
        .ipv4_relay_address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .ipv6_relay_address = .{ .ipv6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        } },
        .relay_port_start = 49_152,
        .relay_port_end = 49_160,
        .reservation_token_key = .{
            0x72, 0x69, 0x76, 0x75, 0x6c, 0x65, 0x74, 0x2d,
            0x74, 0x75, 0x72, 0x6e, 0x2d, 0x6b, 0x65, 0x79,
        },
    };
    const transaction_id: [stun.transaction_id_length]u8 = .{
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    };
    const key = turn.attributes.deriveLongTermCredentialKey("user", "realm", "pass");
    var builder = try stun.Builder.init(
        allocator,
        .request,
        .allocate,
        transaction_id,
    );
    defer builder.deinit();
    const transport_value = turn.attributes.encodeRequestedTransport(.udp);
    try builder.addAttribute(turn.attributes.attribute_requested_transport, &transport_value);
    const family_value = turn.attributes.encodeAddressFamily(.ipv6);
    try builder.addAttribute(
        turn.attributes.attribute_additional_address_family,
        &family_value,
    );
    try builder.addText(stun.attribute_username, "user");
    try builder.addText(stun.attribute_realm, "realm");
    try builder.addText(stun.attribute_nonce, "nonce");
    try builder.addMessageIntegrity(&key);
    try builder.addFingerprint();
    const request = try builder.finish();
    defer allocator.free(request);

    const corpus = try mutations(allocator, request, 96);
    defer freeMutations(allocator, corpus);
    for (corpus) |payload| {
        var server = try turn_server.TurnServer.init(allocator, config);
        defer server.deinit();
        var outcome = server.handleClientDatagram(
            payload,
            .{
                .address = .{ .ipv4 = .{ 127, 0, 0, 1 } },
                .port = 50_000,
            },
            0,
        ) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => continue,
        };
        outcome.deinit(allocator);
    }
}
