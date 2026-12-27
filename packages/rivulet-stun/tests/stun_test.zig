const std = @import("std");
const stun = @import("rivulet_stun");

test "rivulet_stun binding request round trips attributes and fingerprint" {
    const allocator = std.testing.allocator;
    var transaction: [stun.transaction_id_length]u8 = @splat(0);
    for (&transaction, 0..) |*byte, index| byte.* = @truncate(index + 1);
    var builder = try stun.Builder.init(
        allocator,
        .request,
        .binding,
        transaction,
    );
    defer builder.deinit();
    try builder.addText(stun.attribute_username, "local-ufrag:remote-ufrag");
    var priority: [4]u8 = undefined;
    std.mem.writeInt(u32, &priority, 1_234_567, .big);
    try builder.addAttribute(stun.attribute_priority, &priority);
    try builder.addText(stun.attribute_software, "Rivulet");
    try builder.addFingerprint();
    const wire = try builder.finish();
    defer allocator.free(wire);
    try std.testing.expectEqual(@as(usize, 76), wire.len);

    const message = try stun.parseExact(wire);
    try std.testing.expectEqual(stun.MessageClass.request, message.class);
    try std.testing.expectEqual(stun.Method.binding, message.method);
    try std.testing.expectEqual(transaction, message.transaction_id);
    const username = (try message.find(stun.attribute_username)).?;
    try std.testing.expectEqualStrings(
        "local-ufrag:remote-ufrag",
        username.value,
    );
    const priority_value = (try message.find(stun.attribute_priority)).?;
    try std.testing.expectEqual(
        @as(u32, 1_234_567),
        std.mem.readInt(u32, priority_value.value[0..4], .big),
    );
    try std.testing.expect(try message.has(stun.attribute_software));
    try message.validateFingerprint();
    wire[wire.len - 1] ^= 1;
    try std.testing.expectError(
        error.InvalidFingerprint,
        message.validateFingerprint(),
    );
}

test "rivulet_stun round trips IPv6 mapped and XOR mapped addresses" {
    const allocator = std.testing.allocator;
    var transaction: [12]u8 = @splat(0);
    for (&transaction, 0..) |*byte, index| byte.* = @truncate(index * 17 + 3);
    const endpoint = stun.Endpoint{
        .address = .{ .ipv6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        } },
        .port = 3478,
    };
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .binding,
        transaction,
    );
    defer builder.deinit();
    try builder.addAddress(stun.attribute_mapped_address, endpoint);
    try builder.addXorAddress(stun.attribute_xor_mapped_address, endpoint);
    const wire = try builder.finish();
    defer allocator.free(wire);
    const message = try stun.parseExact(wire);
    const mapped_value = (try message.find(
        stun.attribute_mapped_address,
    )).?.value;
    const mapped = try stun.parseMappedAddress(mapped_value);
    try std.testing.expectEqual(endpoint.port, mapped.port);
    try std.testing.expect(endpoint.address.eql(mapped.address));
    const xored_value = (try message.find(
        stun.attribute_xor_mapped_address,
    )).?.value;
    const xored = try stun.parseXorMappedAddress(xored_value, transaction);
    try std.testing.expectEqual(endpoint.port, xored.port);
    try std.testing.expect(endpoint.address.eql(xored.address));
}

test "rivulet_stun rejects truncated, bad cookie and trailing datagrams" {
    const allocator = std.testing.allocator;
    const transaction: [12]u8 = @splat(1);
    var builder = try stun.Builder.init(
        allocator,
        .request,
        .binding,
        transaction,
    );
    defer builder.deinit();
    try builder.addText(stun.attribute_software, "Rivulet");
    const wire = try builder.finish();
    defer allocator.free(wire);
    try std.testing.expectError(
        error.Truncated,
        stun.parseExact(wire[0 .. wire.len - 1]),
    );
    const bad_cookie = try allocator.dupe(u8, wire);
    defer allocator.free(bad_cookie);
    bad_cookie[4] = 0;
    try std.testing.expectError(
        error.UnsupportedVersion,
        stun.parseExact(bad_cookie),
    );
    const prefix = try stun.parsePrefix(wire);
    try std.testing.expectEqual(wire.len, prefix.wire.len);

    const with_extra = try allocator.alloc(u8, wire.len + 1);
    defer allocator.free(with_extra);
    @memcpy(with_extra[0..wire.len], wire);
    with_extra[wire.len] = 0;
    try std.testing.expectError(
        error.TrailingData,
        stun.parseExact(with_extra),
    );

    const unaligned = try allocator.dupe(u8, wire);
    defer allocator.free(unaligned);
    std.mem.writeInt(u16, unaligned[2..4], 1, .big);
    try std.testing.expectError(
        error.Truncated,
        stun.parseExact(unaligned),
    );

    const oversized: [stun.max_message + 4]u8 = @splat(0);
    try std.testing.expectError(
        error.PacketTooLarge,
        stun.parsePrefix(&oversized),
    );
    try std.testing.expectError(error.Truncated, stun.parsePrefix(&.{}));
}

test "rivulet_stun wire format uses RFC 5389 network byte order" {
    const allocator = std.testing.allocator;
    const transaction = [stun.transaction_id_length]u8{
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    };
    const ipv4_endpoint = stun.Endpoint{
        .address = .{ .ipv4 = .{ 192, 0, 2, 1 } },
        .port = 32_853,
    };

    var ipv4_builder = try stun.Builder.init(
        allocator,
        .success_response,
        .binding,
        transaction,
    );
    defer ipv4_builder.deinit();
    try ipv4_builder.addXorAddress(
        stun.attribute_xor_mapped_address,
        ipv4_endpoint,
    );
    const ipv4_wire = try ipv4_builder.finish();
    defer allocator.free(ipv4_wire);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x21, 0x12, 0xA4, 0x42 },
        ipv4_wire[4..8],
    );
    const ipv4_message = try stun.parseExact(ipv4_wire);
    const ipv4_attribute = (try ipv4_message.find(
        stun.attribute_xor_mapped_address,
    )).?;
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x01, 0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43 },
        ipv4_attribute.value,
    );
    const decoded_ipv4 = try stun.parseXorMappedAddress(
        ipv4_attribute.value,
        transaction,
    );
    try std.testing.expectEqual(ipv4_endpoint.port, decoded_ipv4.port);
    try std.testing.expect(ipv4_endpoint.address.eql(decoded_ipv4.address));

    const literal = [_]u8{
        0x00, 0x01, 0x00, 0x00,
        0x21, 0x12, 0xA4, 0x42,
        0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B, 0x0C,
    };
    const literal_message = try stun.parseExact(&literal);
    try std.testing.expectEqual(stun.MessageClass.request, literal_message.class);
    try std.testing.expectEqual(stun.Method.binding, literal_message.method);
    try std.testing.expectEqual(transaction, literal_message.transaction_id);

    const ipv6_endpoint = stun.Endpoint{
        .address = .{ .ipv6 = .{
            0x20, 0x01, 0x0D, 0xB8, 0xDE, 0xAD, 0xBE, 0xEF,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        } },
        .port = 32_853,
    };
    var ipv6_builder = try stun.Builder.init(
        allocator,
        .success_response,
        .binding,
        transaction,
    );
    defer ipv6_builder.deinit();
    try ipv6_builder.addXorAddress(
        stun.attribute_xor_mapped_address,
        ipv6_endpoint,
    );
    const ipv6_wire = try ipv6_builder.finish();
    defer allocator.free(ipv6_wire);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x21, 0x12, 0xA4, 0x42 },
        ipv6_wire[4..8],
    );
    const ipv6_message = try stun.parseExact(ipv6_wire);
    const ipv6_attribute = (try ipv6_message.find(
        stun.attribute_xor_mapped_address,
    )).?;
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0x00, 0x02, 0xA1, 0x47, 0x01, 0x13, 0xA9, 0xFA,
            0xDF, 0xAF, 0xBD, 0xEB, 0x05, 0x06, 0x07, 0x08,
            0x09, 0x0A, 0x0B, 0x0D,
        },
        ipv6_attribute.value,
    );
    const decoded_ipv6 = try stun.parseXorMappedAddress(
        ipv6_attribute.value,
        transaction,
    );
    try std.testing.expectEqual(ipv6_endpoint.port, decoded_ipv6.port);
    try std.testing.expect(ipv6_endpoint.address.eql(decoded_ipv6.address));
}

test "rivulet_stun message type preserves all method and class bits" {
    const allocator = std.testing.allocator;
    try std.testing.expectEqual(
        @as(u16, 0x0001),
        stun.encodeMessageType(.request, .binding),
    );
    try std.testing.expectEqual(
        @as(u16, 0x0011),
        stun.encodeMessageType(.indication, .binding),
    );
    try std.testing.expectEqual(
        @as(u16, 0x0101),
        stun.encodeMessageType(.success_response, .binding),
    );
    try std.testing.expectEqual(
        @as(u16, 0x0111),
        stun.encodeMessageType(.error_response, .binding),
    );

    const synthetic_method: stun.Method = @fromBackingInt(0xABC);
    try std.testing.expectEqual(
        @as(u16, 0x2A6C),
        stun.encodeMessageType(.request, synthetic_method),
    );
    try std.testing.expectEqual(
        @as(u16, 0x2A7C),
        stun.encodeMessageType(.indication, synthetic_method),
    );
    try std.testing.expectEqual(
        @as(u16, 0x2B6C),
        stun.encodeMessageType(.success_response, synthetic_method),
    );
    try std.testing.expectEqual(
        @as(u16, 0x2B7C),
        stun.encodeMessageType(.error_response, synthetic_method),
    );

    const transaction: [stun.transaction_id_length]u8 = @splat(7);
    var builder = try stun.Builder.init(
        allocator,
        .error_response,
        synthetic_method,
        transaction,
    );
    defer builder.deinit();
    const wire = try builder.finish();
    defer allocator.free(wire);
    try std.testing.expectEqualSlices(u8, &.{ 0x2B, 0x7C }, wire[0..2]);
    const message = try stun.parseExact(wire);
    try std.testing.expectEqual(stun.MessageClass.error_response, message.class);
    try std.testing.expectEqual(@as(u12, 0xABC), @backingInt(message.method));
}

test "rivulet_stun parses TURN methods and error-code attributes" {
    try std.testing.expectEqual(
        @as(u16, 0x0003),
        stun.encodeMessageType(.request, .allocate),
    );
    try std.testing.expectEqual(
        @as(u16, 0x0004),
        stun.encodeMessageType(.request, .refresh),
    );
    try std.testing.expectEqual(
        @as(u16, 0x0016),
        stun.encodeMessageType(.indication, .send),
    );
    try std.testing.expectEqual(
        @as(u16, 0x0017),
        stun.encodeMessageType(.indication, .data),
    );
    try std.testing.expectEqual(
        @as(u16, 0x0008),
        stun.encodeMessageType(.request, .create_permission),
    );
    try std.testing.expectEqual(
        @as(u16, 0x0009),
        stun.encodeMessageType(.request, .channel_bind),
    );

    const parsed = try stun.parseErrorCode(
        &.{ 0, 0, 4, 1, 'U', 'n', 'a', 'u', 't', 'h' },
    );
    try std.testing.expectEqual(@as(u16, 401), parsed.code);
    try std.testing.expectEqualStrings("Unauth", parsed.reason);
    try std.testing.expectError(
        error.InvalidErrorCode,
        stun.parseErrorCode(&.{ 0, 1, 4, 1 }),
    );
    try std.testing.expectError(
        error.InvalidErrorCode,
        stun.parseErrorCode(&.{ 0, 0, 2, 99 }),
    );
    try std.testing.expectError(
        error.InvalidErrorCode,
        stun.parseErrorCode(&.{ 0, 0, 7, 0 }),
    );
    try std.testing.expectError(
        error.InvalidErrorCode,
        stun.parseErrorCode(&.{ 0, 0, 4 }),
    );
}

test "rivulet_stun unknown attributes and attribute counts round trip" {
    const allocator = std.testing.allocator;
    const transaction = [stun.transaction_id_length]u8{
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
    };
    var builder = try stun.Builder.init(
        allocator,
        .error_response,
        .binding,
        transaction,
    );
    defer builder.deinit();
    try builder.addErrorCode(420, "Unknown Attribute");
    try builder.addUnknownAttributes(&.{ 0x0026, 0x0033 });
    try builder.addText(stun.attribute_software, "Rivulet");
    try builder.addAttribute(0x7FFE, "opaque");
    try builder.addFingerprint();
    const wire = try builder.finish();
    defer allocator.free(wire);

    const message = try stun.parseExact(wire);
    const unknown = (try message.find(
        stun.attribute_unknown_attributes,
    )).?;
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x26, 0x00, 0x33 },
        unknown.value,
    );
    try std.testing.expectEqual(
        @as(usize, 1),
        try message.count(stun.attribute_unknown_attributes),
    );
    try std.testing.expectEqual(@as(usize, 0), try message.count(0x0026));
    try std.testing.expectEqual(
        @as(usize, 1),
        try message.count(stun.attribute_software),
    );
    try std.testing.expectEqualStrings(
        "opaque",
        (try message.find(0x7FFE)).?.value,
    );

    var empty_builder = try stun.Builder.init(
        allocator,
        .error_response,
        .binding,
        transaction,
    );
    defer empty_builder.deinit();
    try std.testing.expectError(
        error.InvalidAttribute,
        empty_builder.addUnknownAttributes(&.{}),
    );
}

test "rivulet_stun validates addresses and rejects malformed encodings" {
    const ipv4: stun.Address = .{ .ipv4 = .{ 127, 0, 0, 1 } };
    const ipv4_same: stun.Address = .{ .ipv4 = .{ 127, 0, 0, 1 } };
    const ipv6: stun.Address = .{ .ipv6 = @splat(0) };
    try std.testing.expect(ipv4.eql(ipv4_same));
    try std.testing.expect(!ipv4.eql(ipv6));
    try std.testing.expectEqual(stun.AddressFamily.ipv4, ipv4.family());
    try std.testing.expectEqual(stun.AddressFamily.ipv6, ipv6.family());
    try std.testing.expectEqual(@as(usize, 4), ipv4.byteLength());
    try std.testing.expectEqual(@as(usize, 16), ipv6.byteLength());

    try std.testing.expectError(error.InvalidAddress, stun.parseMappedAddress(&.{}));
    try std.testing.expectError(
        error.InvalidAddress,
        stun.parseMappedAddress(&.{ 0, 3, 0, 0, 0, 0, 0, 0 }),
    );
    try std.testing.expectError(
        error.InvalidAddress,
        stun.parseMappedAddress(&.{ 1, 1, 0x0d, 0x96, 127, 0, 0, 1 }),
    );
    try std.testing.expectError(
        error.InvalidAddress,
        stun.parseMappedAddress(&.{
            0, 1, 0x0d, 0x96, 127, 0, 0, 1,
            0, 0, 0,    0,    0,   0, 0, 0,
            0, 0, 0,    0,
        }),
    );
    try std.testing.expectError(
        error.InvalidAddress,
        stun.parseXorMappedAddress(
            &.{ 0, 2, 0, 0, 0, 0, 0, 0 },
            @splat(0),
        ),
    );
}

test "rivulet_stun builder enforces input limits and lifecycle" {
    const allocator = std.testing.allocator;
    const transaction: [stun.transaction_id_length]u8 = @splat(9);
    const zero_transaction: [stun.transaction_id_length]u8 = @splat(0);
    try std.testing.expectError(
        error.InvalidTransaction,
        stun.Builder.init(allocator, .request, .binding, zero_transaction),
    );

    var builder = try stun.Builder.init(
        allocator,
        .request,
        .binding,
        transaction,
    );
    defer builder.deinit();
    try std.testing.expectError(
        error.InvalidAttribute,
        builder.addText(stun.attribute_username, ""),
    );
    try std.testing.expectError(
        error.InvalidAttribute,
        builder.addUnknownAttributes(&.{}),
    );
    try std.testing.expectError(
        error.InvalidErrorCode,
        builder.addErrorCode(299, "bad"),
    );
    try std.testing.expectError(
        error.InvalidErrorCode,
        builder.addErrorCode(700, "bad"),
    );
    try std.testing.expectError(
        error.InvalidErrorCode,
        builder.addErrorCode(400, ""),
    );
    const too_long = try allocator.alloc(u8, stun.max_message + 1);
    defer allocator.free(too_long);
    @memset(too_long, 'a');
    try std.testing.expectError(
        error.PacketTooLarge,
        builder.addAttribute(stun.attribute_software, too_long),
    );
    const wire = try builder.finish();
    defer allocator.free(wire);
    try std.testing.expectError(error.InvalidState, builder.finish());
    try std.testing.expectError(
        error.InvalidState,
        builder.addAttribute(stun.attribute_username, "x"),
    );

    var integrity_builder = try stun.Builder.init(
        allocator,
        .request,
        .binding,
        transaction,
    );
    defer integrity_builder.deinit();
    try std.testing.expectError(
        error.InvalidAttribute,
        integrity_builder.addMessageIntegrity(""),
    );
    try integrity_builder.addMessageIntegrity("key");
    try std.testing.expectError(
        error.InvalidAttribute,
        integrity_builder.addMessageIntegrity("key"),
    );
    try integrity_builder.addFingerprint();
    try std.testing.expectError(
        error.InvalidAttribute,
        integrity_builder.addFingerprint(),
    );
    const integrity_wire = try integrity_builder.finish();
    defer allocator.free(integrity_wire);

    var fingerprint_builder = try stun.Builder.init(
        allocator,
        .request,
        .binding,
        transaction,
    );
    defer fingerprint_builder.deinit();
    try fingerprint_builder.addFingerprint();
    try std.testing.expectError(
        error.InvalidAttribute,
        fingerprint_builder.addMessageIntegrity("key"),
    );
    try std.testing.expectError(
        error.InvalidAttribute,
        fingerprint_builder.addFingerprint(),
    );
    const fingerprint_wire = try fingerprint_builder.finish();
    defer allocator.free(fingerprint_wire);
}

test "rivulet_stun validates message integrity and fingerprint coverage" {
    const allocator = std.testing.allocator;
    const key = "shared-secret";
    var transaction: [12]u8 = @splat(0);
    for (&transaction, 0..) |*byte, index| byte.* = @truncate(index + 1);
    var builder = try stun.Builder.init(
        allocator,
        .request,
        .binding,
        transaction,
    );
    defer builder.deinit();
    try builder.addText(stun.attribute_username, "local:remote");
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    const wire = try builder.finish();
    defer allocator.free(wire);

    const message = try stun.parseExact(wire);
    try message.validateMessageIntegrity(key);
    try message.validateFingerprint();
    try std.testing.expectError(
        error.InvalidAttribute,
        message.validateMessageIntegrity(""),
    );
    try std.testing.expectError(
        error.InvalidMessageIntegrity,
        message.validateMessageIntegrity("wrong"),
    );

    const tampered = try allocator.dupe(u8, wire);
    defer allocator.free(tampered);
    tampered[stun.header_length + 4 + 1] ^= 1;
    const tampered_message = try stun.parseExact(tampered);
    try std.testing.expectError(
        error.InvalidMessageIntegrity,
        tampered_message.validateMessageIntegrity(key),
    );
    try std.testing.expectError(
        error.InvalidFingerprint,
        tampered_message.validateFingerprint(),
    );

    var plain_builder = try stun.Builder.init(
        allocator,
        .request,
        .binding,
        transaction,
    );
    defer plain_builder.deinit();
    try plain_builder.addText(stun.attribute_username, "local:remote");
    const plain_wire = try plain_builder.finish();
    defer allocator.free(plain_wire);
    const plain_message = try stun.parseExact(plain_wire);
    try std.testing.expectError(
        error.InvalidAttribute,
        plain_message.validateMessageIntegrity(key),
    );
    try std.testing.expectError(
        error.InvalidFingerprint,
        plain_message.validateFingerprint(),
    );

    var trailing_builder = try stun.Builder.init(
        allocator,
        .request,
        .binding,
        transaction,
    );
    defer trailing_builder.deinit();
    try trailing_builder.addText(stun.attribute_username, "local:remote");
    try trailing_builder.addFingerprint();
    try trailing_builder.addText(stun.attribute_software, "after-fingerprint");
    const trailing_wire = try trailing_builder.finish();
    defer allocator.free(trailing_wire);
    const trailing_message = try stun.parseExact(trailing_wire);
    try std.testing.expectError(
        error.InvalidFingerprint,
        trailing_message.validateFingerprint(),
    );
}

test "rivulet_stun rejects truncated and mutated datagrams without leaks" {
    const allocator = std.testing.allocator;
    const key = "mutation-secret";
    const transaction: [stun.transaction_id_length]u8 = @splat(0x27);
    var builder = try stun.Builder.init(
        allocator,
        .request,
        .binding,
        transaction,
    );
    defer builder.deinit();
    try builder.addText(stun.attribute_username, "local:remote");
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    const wire = try builder.finish();
    defer allocator.free(wire);

    var prefix_index: usize = 0;
    while (prefix_index <= wire.len) : (prefix_index += 1) {
        _ = stun.parseExact(wire[0..prefix_index]) catch {};
    }

    const mutated = try allocator.dupe(u8, wire);
    defer allocator.free(mutated);
    var index: usize = 0;
    while (index < mutated.len) : (index += 1) {
        mutated[index] ^= 0xFF;
        _ = stun.parseExact(mutated) catch {};
        mutated[index] ^= 0xFF;
    }

    const full_message = try stun.parseExact(wire);
    try full_message.validateMessageIntegrity(key);
    try full_message.validateFingerprint();
}
