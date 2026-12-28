const std = @import("std");
const stun = @import("rivulet_stun");
const errors = @import("errors.zig");
const attributes = @import("attributes.zig");
const TurnError = errors.TurnError;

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
        if (!attributes.isValidChannel(channel_number)) return error.InvalidChannel;
        const payload_length: usize = std.mem.readInt(u16, prefix[2..4], .big);
        const padded_payload = (payload_length + 3) & ~@as(usize, 3);
        const total = 4 + padded_payload;
        if (total > attributes.maximum_tcp_frame_length) return error.PacketTooLarge;
        return .{ .kind = .channel_data, .total_length = total };
    }
    return error.ProtocolViolation;
}

pub const ChannelData = struct {
    channel: u16,
    data: []const u8,
};

pub fn encodeChannelData(
    allocator: std.mem.Allocator,
    channel_number: u16,
    data: []const u8,
) TurnError![]u8 {
    if (!attributes.isValidChannel(channel_number)) return error.InvalidChannel;
    if (data.len > attributes.maximum_channel_data_length) return error.PacketTooLarge;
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
    if (!attributes.isValidChannel(channel_number)) return error.InvalidChannel;
    const data_length = std.mem.readInt(u16, input[2..4], .big);
    const padded_length = (@as(usize, data_length) + 3) & ~@as(usize, 3);
    if (input.len < 4 + padded_length) return error.Truncated;
    if (input.len > 4 + padded_length) return error.TrailingData;
    return .{
        .channel = channel_number,
        .data = input[4..][0..@as(usize, data_length)],
    };
}
