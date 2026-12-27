const std = @import("std");
const stun = @import("webrtc_stun.zig");

/// Sans-I/O extraction of RFC 8656 Section 11.5 ICMP error metadata from raw
/// IPv4/IPv6 packets or OS-supplied ICMP message payloads.
pub const ParseError = error{
    Truncated,
    UnsupportedVersion,
    InvalidHeader,
    UnsupportedProtocol,
    NonUdp,
    InvalidIcmpType,
    InvalidLength,
};

pub const ParsedError = struct {
    relayed_address: stun.Endpoint,
    peer: stun.Endpoint,
    icmp_type: u8,
    code: u8,
    error_data: [4]u8,
};

/// Parses a complete raw IP packet containing an ICMPv4 or ICMPv6 error.
/// The outer IP version determines the address family.
pub fn parseRawIpPacket(packet: []const u8) ParseError!ParsedError {
    if (packet.len == 0) return error.Truncated;
    return switch (packet[0] >> 4) {
        4 => parseOuterIpv4(packet),
        6 => parseOuterIpv6(packet),
        else => error.UnsupportedVersion,
    };
}

/// Parses an OS-supplied ICMP message that starts at the ICMP type field
/// rather than at an outer IP header.
pub fn parseIcmpPayload(
    family: stun.AddressFamily,
    message: []const u8,
) ParseError!ParsedError {
    return switch (family) {
        .ipv4 => parseIcmpv4(message),
        .ipv6 => parseIcmpv6(message),
    };
}

fn parseOuterIpv4(packet: []const u8) ParseError!ParsedError {
    if (packet.len < 20) return error.Truncated;
    const header_len = @as(usize, packet[0] & 0x0f) * 4;
    if (header_len < 20) return error.InvalidHeader;
    if (packet.len < header_len + 8) return error.Truncated;
    const total_length = std.mem.readInt(u16, packet[2..4], .big);
    const total_length_usize: usize = total_length;
    if (total_length_usize < header_len + 8) return error.InvalidLength;
    if (packet.len < total_length_usize) return error.Truncated;
    const flags_fragment = std.mem.readInt(u16, packet[6..8], .big);
    if ((flags_fragment & 0x3fff) != 0) return error.InvalidHeader;
    if (packet[9] != 1) return error.UnsupportedProtocol;
    return parseIcmpv4(packet[header_len..total_length_usize]);
}

fn parseOuterIpv6(packet: []const u8) ParseError!ParsedError {
    if (packet.len < 40) return error.Truncated;
    const payload_length = std.mem.readInt(u16, packet[4..6], .big);
    const payload_length_usize: usize = payload_length;
    if (payload_length_usize < 8) return error.InvalidLength;
    const total_length = 40 + payload_length_usize;
    if (packet.len < total_length) return error.Truncated;
    if (packet[6] != 58) return error.UnsupportedProtocol;
    return parseIcmpv6(packet[40..total_length]);
}

fn parseIcmpv4(message: []const u8) ParseError!ParsedError {
    if (message.len < 8) return error.Truncated;
    const icmp_type = message[0];
    const code = message[1];
    if (icmp_type != 3 and icmp_type != 11) return error.InvalidIcmpType;
    var error_data: [4]u8 = @splat(0);
    if (icmp_type == 3 and code == 4) {
        const mtu = std.mem.readInt(u16, message[6..8], .big);
        error_data = .{ 0, 0, @truncate(mtu >> 8), @truncate(mtu) };
    }

    const inner = message[8..];
    if (inner.len < 20) return error.Truncated;
    if ((inner[0] >> 4) != 4) return error.InvalidHeader;
    const inner_ihl = inner[0] & 0x0f;
    if (inner_ihl < 5) return error.InvalidHeader;
    const inner_header_len = @as(usize, inner_ihl) * 4;
    if (inner.len < inner_header_len + 8) return error.Truncated;
    if (inner[9] != 17) return error.NonUdp;
    const inner_total_length = std.mem.readInt(u16, inner[2..4], .big);
    const inner_total_length_usize: usize = inner_total_length;
    if (inner_total_length_usize < inner_header_len + 8) {
        return error.InvalidLength;
    }
    const flags_fragment = std.mem.readInt(u16, inner[6..8], .big);
    if ((flags_fragment & 0x1fff) != 0) return error.InvalidHeader;

    const udp = inner[inner_header_len..][0..8];
    const source_port = std.mem.readInt(u16, udp[0..2], .big);
    const destination_port = std.mem.readInt(u16, udp[2..4], .big);
    const udp_length = std.mem.readInt(u16, udp[4..6], .big);
    if (udp_length < 8) return error.InvalidLength;
    if (@as(usize, udp_length) >
        inner_total_length_usize - inner_header_len)
    {
        return error.InvalidLength;
    }
    return .{
        .relayed_address = .{
            .address = .{ .ipv4 = inner[12..16].* },
            .port = source_port,
        },
        .peer = .{
            .address = .{ .ipv4 = inner[16..20].* },
            .port = destination_port,
        },
        .icmp_type = icmp_type,
        .code = code,
        .error_data = error_data,
    };
}

fn parseIcmpv6(message: []const u8) ParseError!ParsedError {
    if (message.len < 8) return error.Truncated;
    const icmp_type = message[0];
    const code = message[1];
    if (icmp_type < 1 or icmp_type > 3) return error.InvalidIcmpType;
    var error_data: [4]u8 = @splat(0);
    if (icmp_type == 2) error_data = message[4..8].*;

    const inner = message[8..];
    if (inner.len < 48) return error.Truncated;
    if ((inner[0] >> 4) != 6) return error.InvalidHeader;
    const payload_length = std.mem.readInt(u16, inner[4..6], .big);
    const payload_length_usize: usize = payload_length;
    if (payload_length_usize < 8) return error.InvalidLength;
    if (inner[6] != 17) return error.NonUdp;

    const udp = inner[40..48];
    const source_port = std.mem.readInt(u16, udp[0..2], .big);
    const destination_port = std.mem.readInt(u16, udp[2..4], .big);
    const udp_length = std.mem.readInt(u16, udp[4..6], .big);
    if (udp_length < 8) return error.InvalidLength;
    if (@as(usize, udp_length) > payload_length_usize) return error.InvalidLength;
    return .{
        .relayed_address = .{
            .address = .{ .ipv6 = inner[8..24].* },
            .port = source_port,
        },
        .peer = .{
            .address = .{ .ipv6 = inner[24..40].* },
            .port = destination_port,
        },
        .icmp_type = icmp_type,
        .code = code,
        .error_data = error_data,
    };
}

fn testRawIpv4Packet(
    icmp_type: u8,
    code: u8,
    mtu: u16,
    inner_protocol: u8,
) [56]u8 {
    var packet: [56]u8 = @splat(0);
    packet[0] = 0x45;
    std.mem.writeInt(u16, packet[2..4], 56, .big);
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].* = .{ 203, 0, 113, 1 };
    packet[16..20].* = .{ 203, 0, 113, 2 };

    packet[20] = icmp_type;
    packet[21] = code;
    std.mem.writeInt(u16, packet[26..28], mtu, .big);
    const inner = packet[28..];
    inner[0] = 0x45;
    std.mem.writeInt(u16, inner[2..4], 28, .big);
    inner[8] = 64;
    inner[9] = inner_protocol;
    inner[12..16].* = .{ 192, 0, 2, 10 };
    inner[16..20].* = .{ 198, 51, 100, 7 };
    std.mem.writeInt(u16, inner[20..22], 49_152, .big);
    std.mem.writeInt(u16, inner[22..24], 50_000, .big);
    std.mem.writeInt(u16, inner[24..26], 8, .big);
    return packet;
}

fn testRawIpv6Packet(
    icmp_type: u8,
    code: u8,
    mtu: u32,
    inner_next_header: u8,
) [96]u8 {
    var packet: [96]u8 = @splat(0);
    packet[0] = 0x60;
    std.mem.writeInt(u16, packet[4..6], 56, .big);
    packet[6] = 58;
    packet[7] = 64;
    packet[8..24].* = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    packet[24..40].* = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };

    packet[40] = icmp_type;
    packet[41] = code;
    std.mem.writeInt(u32, packet[44..48], mtu, .big);
    const inner = packet[48..];
    inner[0] = 0x60;
    std.mem.writeInt(u16, inner[4..6], 8, .big);
    inner[6] = inner_next_header;
    inner[7] = 64;
    inner[8..24].* = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 };
    inner[24..40].* = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7 };
    std.mem.writeInt(u16, inner[40..42], 49_153, .big);
    std.mem.writeInt(u16, inner[42..44], 50_001, .big);
    std.mem.writeInt(u16, inner[44..46], 8, .big);
    return packet;
}

test "TURN ICMP parser extracts IPv4 and IPv6 embedded UDP endpoints" {
    const ipv4_packet = testRawIpv4Packet(3, 4, 1_280, 17);
    const parsed4 = try parseRawIpPacket(&ipv4_packet);
    try std.testing.expectEqual(
        stun.AddressFamily.ipv4,
        parsed4.relayed_address.address.family(),
    );
    try std.testing.expectEqual(
        @as(u16, 49_152),
        parsed4.relayed_address.port,
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 192, 0, 2, 10 },
        &parsed4.relayed_address.address.ipv4,
    );
    try std.testing.expectEqual(@as(u16, 50_000), parsed4.peer.port);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 198, 51, 100, 7 },
        &parsed4.peer.address.ipv4,
    );
    try std.testing.expectEqual(@as(u8, 3), parsed4.icmp_type);
    try std.testing.expectEqual(@as(u8, 4), parsed4.code);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0x05, 0x00 },
        &parsed4.error_data,
    );

    const parsed4_payload = try parseIcmpPayload(.ipv4, ipv4_packet[20..]);
    try std.testing.expectEqual(parsed4.relayed_address.port, parsed4_payload.relayed_address.port);
    try std.testing.expectEqualSlices(
        u8,
        &parsed4.error_data,
        &parsed4_payload.error_data,
    );

    const ipv6_packet = testRawIpv6Packet(2, 0, 1_500, 17);
    const parsed6 = try parseRawIpPacket(&ipv6_packet);
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        parsed6.relayed_address.address.family(),
    );
    try std.testing.expectEqual(
        @as(u16, 49_153),
        parsed6.relayed_address.port,
    );
    try std.testing.expectEqual(@as(u16, 50_001), parsed6.peer.port);
    try std.testing.expectEqual(@as(u8, 2), parsed6.icmp_type);
    try std.testing.expectEqual(@as(u8, 0), parsed6.code);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0x05, 0xdc },
        &parsed6.error_data,
    );
    const parsed6_payload = try parseIcmpPayload(.ipv6, ipv6_packet[40..]);
    try std.testing.expectEqual(parsed6.peer.port, parsed6_payload.peer.port);
    try std.testing.expectEqualSlices(
        u8,
        &parsed6.error_data,
        &parsed6_payload.error_data,
    );

    const icmpv4_time_exceeded = testRawIpv4Packet(11, 0, 1_500, 17);
    const parsed_time_exceeded = try parseRawIpPacket(&icmpv4_time_exceeded);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 0 },
        &parsed_time_exceeded.error_data,
    );
    const icmpv6_time_exceeded = testRawIpv6Packet(3, 1, 1_500, 17);
    const parsed_time_exceeded6 = try parseRawIpPacket(&icmpv6_time_exceeded);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 0 },
        &parsed_time_exceeded6.error_data,
    );
}

test "TURN ICMP parser rejects malformed and truncated packets" {
    const ipv4_packet = testRawIpv4Packet(3, 4, 1_280, 17);
    const ipv6_packet = testRawIpv6Packet(2, 0, 1_500, 17);
    for (0..ipv4_packet.len) |length| {
        if (parseRawIpPacket(ipv4_packet[0..length])) |_| {
            return error.TestExpectedTruncation;
        } else |_| {}
    }
    for (0..ipv6_packet.len) |length| {
        if (parseRawIpPacket(ipv6_packet[0..length])) |_| {
            return error.TestExpectedTruncation;
        } else |_| {}
    }

    var bad_version = ipv4_packet;
    bad_version[0] = 0x55;
    try std.testing.expectError(
        error.UnsupportedVersion,
        parseRawIpPacket(&bad_version),
    );
    var bad_protocol = ipv4_packet;
    bad_protocol[9] = 6;
    try std.testing.expectError(
        error.UnsupportedProtocol,
        parseRawIpPacket(&bad_protocol),
    );
    var bad_icmp_type = ipv4_packet;
    bad_icmp_type[20] = 8;
    try std.testing.expectError(
        error.InvalidIcmpType,
        parseRawIpPacket(&bad_icmp_type),
    );
    var bad_inner_protocol = ipv4_packet;
    bad_inner_protocol[28 + 9] = 6;
    try std.testing.expectError(
        error.NonUdp,
        parseRawIpPacket(&bad_inner_protocol),
    );
    var bad_inner_ihl = ipv4_packet;
    bad_inner_ihl[28] = 0x44;
    try std.testing.expectError(
        error.InvalidHeader,
        parseRawIpPacket(&bad_inner_ihl),
    );
    var bad_udp_length = ipv4_packet;
    std.mem.writeInt(u16, bad_udp_length[28 + 24 .. 28 + 26], 7, .big);
    try std.testing.expectError(
        error.InvalidLength,
        parseRawIpPacket(&bad_udp_length),
    );

    var bad_v6_next_header = ipv6_packet;
    bad_v6_next_header[6] = 17;
    try std.testing.expectError(
        error.UnsupportedProtocol,
        parseRawIpPacket(&bad_v6_next_header),
    );
    var bad_v6_inner_next = ipv6_packet;
    bad_v6_inner_next[48 + 6] = 6;
    try std.testing.expectError(
        error.NonUdp,
        parseRawIpPacket(&bad_v6_inner_next),
    );
    var bad_v6_payload_length = ipv6_packet;
    std.mem.writeInt(u16, bad_v6_payload_length[48 + 4 .. 48 + 6], 4, .big);
    try std.testing.expectError(
        error.InvalidLength,
        parseRawIpPacket(&bad_v6_payload_length),
    );
}

test "TURN ICMP parser survives deterministic byte mutations" {
    const ipv4_packet = testRawIpv4Packet(3, 4, 1_280, 17);
    const ipv6_packet = testRawIpv6Packet(2, 0, 1_500, 17);
    var prng = std.Random.DefaultPrng.init(0x1c4d);
    const random = prng.random();
    var iteration: usize = 0;
    while (iteration < 512) : (iteration += 1) {
        var mutated_v4 = ipv4_packet;
        const index4 = random.uintLessThan(usize, mutated_v4.len);
        mutated_v4[index4] ^= @truncate(random.int(u8) | 1);
        _ = parseRawIpPacket(&mutated_v4) catch {};

        var mutated_v6 = ipv6_packet;
        const index6 = random.uintLessThan(usize, mutated_v6.len);
        mutated_v6[index6] ^= @truncate(random.int(u8) | 1);
        _ = parseRawIpPacket(&mutated_v6) catch {};
    }
}
