const std = @import("std");
const stun = @import("rivulet_stun");
const errors = @import("errors.zig");
const TurnError = errors.TurnError;

pub const default_lifetime_seconds: u32 = 600;
pub const maximum_lifetime_seconds: u32 = 3600;
pub const permission_lifetime_seconds: u32 = 300;
pub const channel_lifetime_seconds: u32 = 600;
pub const channel_number_min: u16 = 0x4000;
pub const channel_number_max: u16 = 0x4FFF;
pub const maximum_channel_data_length: usize = 65_535;
pub const maximum_tcp_frame_length: usize =
    4 + ((maximum_channel_data_length + 3) & ~@as(usize, 3));

pub const max_username_length: usize = 512;
pub const max_password_length: usize = 1024;
pub const max_realm_length: usize = 256;
pub const max_nonce_length: usize = 256;
pub const max_software_length: usize = 128;
pub const max_permissions_limit: usize = 1_024;
pub const max_channels_limit: usize = 1_024;
pub const max_transactions_limit: usize = 256;

pub const attribute_channel_number: u16 = 0x000C;
pub const attribute_lifetime: u16 = 0x000D;
pub const attribute_xor_peer_address: u16 = 0x0012;
pub const attribute_data: u16 = 0x0013;
pub const attribute_xor_relayed_address: u16 = 0x0016;
pub const attribute_requested_address_family: u16 = 0x0017;
pub const attribute_even_port: u16 = 0x0018;
pub const attribute_requested_transport: u16 = 0x0019;
pub const attribute_dont_fragment: u16 = 0x001A;
pub const attribute_reservation_token: u16 = 0x0022;
pub const attribute_additional_address_family: u16 = 0x8000;
pub const attribute_address_error_code: u16 = 0x8001;
pub const attribute_icmp: u16 = 0x8004;
const max_address_error_reason_bytes: usize = 509;

pub const Transport = enum(u8) {
    udp = 17,
};

pub const AddressErrorCode = struct {
    family: stun.AddressFamily,
    code: u16,
    reason: []const u8,
};

pub const Icmp = struct {
    icmp_type: u8,
    code: u8,
    error_data: [4]u8,
};

pub const TcpFrameKind = enum {
    stun,
    channel_data,
};

pub const TcpFrameHeader = struct {
    kind: TcpFrameKind,
    total_length: usize,
};

/// Determines the complete framing length for one message carried over a TURN
/// TCP or TLS-over-TCP connection. STUN messages are self-delimiting through
/// their 16-bit length field; ChannelData frames use their own 4-byte header
/// and are padded to a four-byte boundary on stream transports.
pub fn parseTcpFrameHeader(prefix: []const u8) TurnError!TcpFrameHeader {
    if (prefix.len < 4) return error.Truncated;
    const first = prefix[0];
    if ((first & 0xC0) == 0) {
        if (prefix.len < stun.header_length) return error.Truncated;
        const payload_length = std.mem.readInt(u16, prefix[2..4], .big);
        if (payload_length % 4 != 0) return error.ProtocolViolation;
        const total: usize = stun.header_length + payload_length;
        if (total > stun.max_message) return error.PacketTooLarge;
        return .{ .kind = .stun, .total_length = total };
    }
    if ((first & 0xC0) == 0x40) {
        const channel_number = std.mem.readInt(u16, prefix[0..2], .big);
        if (!isValidChannel(channel_number)) return error.InvalidChannel;
        const payload_length: usize = std.mem.readInt(u16, prefix[2..4], .big);
        const padded_payload = (payload_length + 3) & ~@as(usize, 3);
        const total = 4 + padded_payload;
        if (total > maximum_tcp_frame_length) return error.PacketTooLarge;
        return .{ .kind = .channel_data, .total_length = total };
    }
    return error.ProtocolViolation;
}

pub const ChannelData = struct {
    channel: u16,
    data: []const u8,
};

pub fn encodeChannelNumber(channel_number: u16) TurnError![4]u8 {
    if (!isValidChannel(channel_number)) return error.InvalidChannel;
    return .{
        @truncate(channel_number >> 8),
        @truncate(channel_number),
        0,
        0,
    };
}

pub fn parseChannelNumber(value: []const u8) TurnError!u16 {
    if (value.len != 4 or value[2] != 0 or value[3] != 0) {
        return error.InvalidAttribute;
    }
    const channel_number = std.mem.readInt(u16, value[0..2], .big);
    if (!isValidChannel(channel_number)) return error.InvalidChannel;
    return channel_number;
}

pub fn isValidChannel(channel_number: u16) bool {
    return channel_number >= channel_number_min and
        channel_number <= channel_number_max;
}

pub fn encodeLifetime(seconds: u32) [4]u8 {
    var value: [4]u8 = undefined;
    std.mem.writeInt(u32, &value, seconds, .big);
    return value;
}

pub fn parseLifetime(value: []const u8) TurnError!u32 {
    if (value.len != 4) return error.InvalidAttribute;
    return std.mem.readInt(u32, value[0..4], .big);
}

pub fn encodeRequestedTransport(transport: Transport) [4]u8 {
    return .{ @backingInt(transport), 0, 0, 0 };
}

pub fn parseRequestedTransport(value: []const u8) TurnError!Transport {
    if (value.len != 4 or value[1] != 0 or value[2] != 0 or value[3] != 0) {
        return error.InvalidAttribute;
    }
    if (value[0] != @backingInt(Transport.udp)) return error.UnsupportedTransport;
    return .udp;
}

pub fn encodeAddressFamily(family: stun.AddressFamily) [4]u8 {
    return .{ @backingInt(family), 0, 0, 0 };
}

pub fn parseAddressFamily(value: []const u8) TurnError!stun.AddressFamily {
    if (value.len != 4 or value[1] != 0 or value[2] != 0 or value[3] != 0) {
        return error.InvalidAttribute;
    }
    return std.enums.fromInt(stun.AddressFamily, value[0]) orelse
        error.InvalidAttribute;
}

pub fn encodeAddressErrorCode(
    allocator: std.mem.Allocator,
    family: stun.AddressFamily,
    code: u16,
    reason: []const u8,
) TurnError![]u8 {
    if (code < 300 or code > 699) return error.InvalidErrorCode;
    if (reason.len > max_address_error_reason_bytes) return error.InvalidAttribute;
    const output = try allocator.alloc(u8, 4 + reason.len);
    errdefer allocator.free(output);
    output[0] = @backingInt(family);
    output[1] = 0;
    output[2] = @truncate(code / 100);
    output[3] = @truncate(code % 100);
    @memcpy(output[4..], reason);
    return output;
}

pub fn parseAddressErrorCode(value: []const u8) TurnError!AddressErrorCode {
    if (value.len < 4 or value.len > 4 + max_address_error_reason_bytes) {
        return error.InvalidErrorCode;
    }
    const family = std.enums.fromInt(stun.AddressFamily, value[0]) orelse
        return error.InvalidAddress;
    const error_class = value[2] & 0x07;
    const error_number = value[3];
    if (error_class < 3 or error_class > 6 or error_number > 99) {
        return error.InvalidErrorCode;
    }
    return .{
        .family = family,
        .code = @as(u16, error_class) * 100 + error_number,
        .reason = value[4..],
    };
}

pub fn encodeIcmp(
    icmp_type: u8,
    code: u8,
    error_data: [4]u8,
) [8]u8 {
    return .{
        0,
        0,
        icmp_type,
        code,
        error_data[0],
        error_data[1],
        error_data[2],
        error_data[3],
    };
}

pub fn parseIcmp(value: []const u8) TurnError!Icmp {
    if (value.len != 8) return error.InvalidAttribute;
    return .{
        .icmp_type = value[2],
        .code = value[3],
        .error_data = value[4..8].*,
    };
}

pub fn parseEvenPort(value: []const u8) TurnError!bool {
    if (value.len != 1 or (value[0] & 0x7F) != 0) return error.InvalidAttribute;
    return (value[0] & 0x80) != 0;
}

pub fn parseReservationToken(value: []const u8) TurnError![8]u8 {
    if (value.len != 8) return error.InvalidAttribute;
    return value[0..8].*;
}

pub fn parseXorPeerAddress(
    value: []const u8,
    transaction_id: [stun.transaction_id_length]u8,
) TurnError!stun.Endpoint {
    return stun.parseXorMappedAddress(value, transaction_id);
}

pub fn parseXorRelayedAddress(
    value: []const u8,
    transaction_id: [stun.transaction_id_length]u8,
) TurnError!stun.Endpoint {
    return stun.parseXorMappedAddress(value, transaction_id);
}

pub fn encodeChannelData(
    allocator: std.mem.Allocator,
    channel_number: u16,
    data: []const u8,
) TurnError![]u8 {
    if (!isValidChannel(channel_number)) return error.InvalidChannel;
    if (data.len > maximum_channel_data_length) return error.PacketTooLarge;
    const padded_length = (data.len + 3) & ~@as(usize, 3);
    const output = try allocator.alloc(u8, 4 + padded_length);
    errdefer allocator.free(output);
    std.mem.writeInt(u16, output[0..2], channel_number, .big);
    std.mem.writeInt(u16, output[2..4], @intCast(data.len), .big);
    @memcpy(output[4..][0..data.len], data);
    if (padded_length > data.len) {
        @memset(output[4 + data.len ..], 0);
    }
    return output;
}

pub fn parseChannelDataExact(input: []const u8) TurnError!ChannelData {
    if (input.len < 4) return error.Truncated;
    const channel_number = std.mem.readInt(u16, input[0..2], .big);
    if (!isValidChannel(channel_number)) return error.InvalidChannel;
    const data_length = std.mem.readInt(u16, input[2..4], .big);
    const padded_length = (@as(usize, data_length) + 3) & ~@as(usize, 3);
    if (input.len < 4 + padded_length) return error.Truncated;
    if (input.len > 4 + padded_length) return error.TrailingData;
    return .{
        .channel = channel_number,
        .data = input[4..][0..@as(usize, data_length)],
    };
}

pub fn deriveLongTermCredentialKey(
    username: []const u8,
    realm: []const u8,
    password: []const u8,
) [16]u8 {
    var hasher = std.crypto.hash.Md5.init(.{});
    hasher.update(username);
    hasher.update(":");
    hasher.update(realm);
    hasher.update(":");
    hasher.update(password);
    var key: [16]u8 = undefined;
    hasher.final(&key);
    std.crypto.secureZero(u8, std.mem.asBytes(&hasher));
    return key;
}

pub fn validateLifetime(seconds: u32, allow_zero: bool) TurnError!void {
    if (allow_zero and seconds == 0) return;
    if (seconds == 0 or seconds > maximum_lifetime_seconds) {
        return error.InvalidLifetime;
    }
}
