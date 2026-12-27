const std = @import("std");

/// A bounded sans-I/O SRT wire model for Phase 5. It owns no sockets, timers,
/// retransmission queues or encryption keys.
pub const SrtError = error{
    InvalidState,
    InvalidArgument,
    OutOfMemory,
    ProtocolViolation,
    UnsupportedControl,
    Truncated,
    TrailingData,
    PacketTooLarge,
    InvalidTimestamp,
    InvalidStreamId,
};

pub const header_length = 16;
pub const max_mtu = 1500;
pub const max_payload = max_mtu - header_length;
pub const max_stream_id = 512;
pub const max_stream_component = 255;
pub const sequence_modulus: u64 = 1 << 31;
pub const sequence_mask: u32 = 0x7fff_ffff;
pub const message_mask: u32 = 0x03ff_ffff;

pub const ControlType = enum(u16) {
    handshake = 0,
    keepalive = 1,
    ack = 2,
    nak = 3,
    congestion_warning = 4,
    shutdown = 5,
    ack_ack = 6,
    drop_request = 7,
    peer_error = 8,
    user = 9,
    _,

    pub fn fromRaw(raw: u16) SrtError!ControlType {
        if (raw > @backingInt(ControlType.user)) return error.UnsupportedControl;
        return std.enums.fromInt(ControlType, raw) orelse error.UnsupportedControl;
    }
};

pub const PacketPosition = enum(u2) {
    middle = 0,
    first = 1,
    last = 2,
    single = 3,
};

pub const Encryption = enum(u2) {
    none = 0,
    even = 1,
    odd = 2,
    _,
};

pub const DataPacket = struct {
    sequence: u32,
    position: PacketPosition,
    ordered: bool,
    retransmitted: bool,
    encryption: Encryption,
    message_number: u32,
    timestamp_microseconds: u32,
    destination_socket_id: u32,
    payload: []const u8,

    pub fn nextSequence(self: *const DataPacket) u32 {
        return @intCast((@as(u64, self.sequence) + 1) % sequence_modulus);
    }

    pub fn distance(self: *const DataPacket, later_sequence: u32) u32 {
        const self_wide: u64 = self.sequence;
        const later_wide: u64 = later_sequence;
        const forward = if (later_wide >= self_wide)
            later_wide - self_wide
        else
            sequence_modulus - self_wide + later_wide;
        return @intCast(forward % sequence_modulus);
    }
};

pub const ControlPacket = struct {
    control_type: ControlType,
    subtype: u16,
    type_specific_info: u32,
    timestamp_microseconds: u32,
    destination_socket_id: u32,
    payload: []const u8,
};

pub const Packet = union(enum) {
    data: DataPacket,
    control: ControlPacket,
};

pub fn encodeData(
    allocator: std.mem.Allocator,
    packet: DataPacket,
) (SrtError || std.mem.Allocator.Error)![]u8 {
    var wire: [header_length]u8 = undefined;
    try encodeDataHeader(packet, &wire);

    var output = try allocator.alloc(u8, header_length + packet.payload.len);
    errdefer allocator.free(output);
    @memcpy(output[0..header_length], &wire);
    @memcpy(output[header_length..], packet.payload);
    return output;
}

pub fn encodeDataHeader(
    packet: DataPacket,
    wire: *[header_length]u8,
) SrtError!void {
    if (packet.sequence >= sequence_modulus) return error.InvalidArgument;
    if (packet.timestamp_microseconds != @as(u32, @truncate(packet.timestamp_microseconds))) {
        return error.InvalidTimestamp;
    }
    if (packet.message_number > message_mask) return error.InvalidArgument;
    if (packet.payload.len > max_payload) return error.PacketTooLarge;

    std.mem.writeInt(u32, wire[0..4], packet.sequence, .big);
    const first_word: u32 = (@as(u32, @backingInt(packet.position)) << 30) |
        (@as(u32, @intFromBool(packet.ordered)) << 29) |
        (@as(u32, @backingInt(packet.encryption)) << 27);
    const retransmit_word: u32 = @as(u32, @intFromBool(packet.retransmitted)) << 26;
    std.mem.writeInt(u32, wire[4..8], first_word | retransmit_word | packet.message_number, .big);
    std.mem.writeInt(u32, wire[8..12], packet.timestamp_microseconds, .big);
    std.mem.writeInt(u32, wire[12..16], packet.destination_socket_id, .big);
}

pub fn encodeControl(
    allocator: std.mem.Allocator,
    packet: ControlPacket,
) (SrtError || std.mem.Allocator.Error)![]u8 {
    if (packet.payload.len > max_payload) return error.PacketTooLarge;
    var wire: [header_length]u8 = undefined;
    std.mem.writeInt(
        u32,
        wire[0..4],
        0x8000_0000 | (@as(u32, @backingInt(packet.control_type)) << 16) | packet.subtype,
        .big,
    );
    std.mem.writeInt(u32, wire[4..8], packet.type_specific_info, .big);
    std.mem.writeInt(u32, wire[8..12], packet.timestamp_microseconds, .big);
    std.mem.writeInt(u32, wire[12..16], packet.destination_socket_id, .big);

    const output = try allocator.alloc(u8, header_length + packet.payload.len);
    errdefer allocator.free(output);
    @memcpy(output[0..header_length], &wire);
    @memcpy(output[header_length..], packet.payload);
    return output;
}

pub fn parseExact(input: []const u8) SrtError!Packet {
    const parsed = try parsePrefix(input);
    if (input.len != parsed.wire_length) return error.TrailingData;
    return parsed.packet;
}

pub const Prefix = struct {
    packet: Packet,
    wire_length: usize,
};

pub fn parsePrefix(input: []const u8) SrtError!Prefix {
    if (input.len < header_length) return error.Truncated;
    if (input.len > max_mtu) return error.PacketTooLarge;
    const first = std.mem.readInt(u32, input[0..4], .big);
    const timestamp = std.mem.readInt(u32, input[8..12], .big);
    const destination = std.mem.readInt(u32, input[12..16], .big);
    if ((first & 0x8000_0000) == 0) {
        const second = std.mem.readInt(u32, input[4..8], .big);
        const payload_length = input.len - header_length;
        if (payload_length > max_payload) return error.PacketTooLarge;
        const packet: DataPacket = .{
            .sequence = first & sequence_mask,
            .position = std.enums.fromInt(
                PacketPosition,
                (second >> 30) & 0x03,
            ) orelse return error.ProtocolViolation,
            .ordered = (second & 0x2000_0000) != 0,
            .retransmitted = (second & 0x0400_0000) != 0,
            .encryption = std.enums.fromInt(
                Encryption,
                (second >> 27) & 0x03,
            ) orelse return error.ProtocolViolation,
            .message_number = second & message_mask,
            .timestamp_microseconds = timestamp,
            .destination_socket_id = destination,
            .payload = input[header_length..],
        };
        return .{ .packet = .{ .data = packet }, .wire_length = input.len };
    }

    const raw_type: u16 = @intCast((first >> 16) & 0x7fff);
    const packet: ControlPacket = .{
        .control_type = try ControlType.fromRaw(raw_type),
        .subtype = @truncate(first & 0xffff),
        .type_specific_info = std.mem.readInt(u32, input[4..8], .big),
        .timestamp_microseconds = timestamp,
        .destination_socket_id = destination,
        .payload = input[header_length..],
    };
    return .{ .packet = .{ .control = packet }, .wire_length = input.len };
}

test "SRT data packet header round trips sequence wrapping fields" {
    const payload = "opaque-media";
    const packet: DataPacket = .{
        .sequence = 0x7fff_ffff,
        .position = .first,
        .ordered = true,
        .retransmitted = false,
        .encryption = .even,
        .message_number = message_mask,
        .timestamp_microseconds = 0x1234_5678,
        .destination_socket_id = 0x5352_5401,
        .payload = payload,
    };
    const wire = try encodeData(std.testing.allocator, packet);
    defer std.testing.allocator.free(wire);
    try std.testing.expectEqual(@as(usize, header_length + payload.len), wire.len);
    const parsed = try parseExact(wire);
    const data = parsed.data;
    try std.testing.expectEqual(packet.sequence, data.sequence);
    try std.testing.expectEqual(PacketPosition.first, data.position);
    try std.testing.expect(data.ordered);
    try std.testing.expectEqual(Encryption.even, data.encryption);
    try std.testing.expectEqual(packet.message_number, data.message_number);
    try std.testing.expectEqual(packet.timestamp_microseconds, data.timestamp_microseconds);
    try std.testing.expectEqual(packet.destination_socket_id, data.destination_socket_id);
    try std.testing.expectEqualStrings(payload, data.payload);
    try std.testing.expectEqual(@as(u32, 0), data.nextSequence());
    try std.testing.expectEqual(@as(u32, 2), data.distance(1));
}

test "SRT control packet header and unknown type round trips" {
    const payload = &.{ 1, 2, 3, 4, 5, 6 };
    const packet: ControlPacket = .{
        .control_type = .ack_ack,
        .subtype = 0x1234,
        .type_specific_info = 0x0102_0304,
        .timestamp_microseconds = 0x1122_3344,
        .destination_socket_id = 0x5352_5402,
        .payload = payload,
    };
    const wire = try encodeControl(std.testing.allocator, packet);
    defer std.testing.allocator.free(wire);
    const parsed = try parseExact(wire);
    const control = parsed.control;
    try std.testing.expectEqual(ControlType.ack_ack, control.control_type);
    try std.testing.expectEqual(packet.subtype, control.subtype);
    try std.testing.expectEqual(packet.type_specific_info, control.type_specific_info);
    try std.testing.expectEqualStrings(payload, control.payload);

    wire[0] = 0x80;
    wire[1] = 10;
    try std.testing.expectError(error.UnsupportedControl, parseExact(wire));
}

test "SRT packet codec rejects oversized, truncated and trailing datagrams" {
    const wire = try encodeData(std.testing.allocator, .{
        .sequence = 1,
        .position = .single,
        .ordered = false,
        .retransmitted = true,
        .encryption = .none,
        .message_number = 2,
        .timestamp_microseconds = 3,
        .destination_socket_id = 4,
        .payload = "abc",
    });
    defer std.testing.allocator.free(wire);
    try std.testing.expectError(error.Truncated, parseExact(wire[0 .. header_length - 1]));
    const prefix = try parsePrefix(wire);
    try std.testing.expectEqual(header_length + 3, prefix.wire_length);
    try std.testing.expectEqual(header_length + 3, (try parsePrefix(wire)).wire_length);

    const oversized = try std.testing.allocator.alloc(u8, max_mtu + 1);
    defer std.testing.allocator.free(oversized);
    @memcpy(oversized[0..wire.len], wire);
    try std.testing.expectError(error.PacketTooLarge, parseExact(oversized));
}
