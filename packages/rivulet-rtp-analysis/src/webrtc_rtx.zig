const std = @import("std");
const rtp = @import("rivulet_rtp");

pub const Error = rtp.Error || std.mem.Allocator.Error || error{
    ProtocolViolation,
    PacketTooLarge,
};

pub const maximum_packet = 1500;
pub const overhead = 2;

pub const Decapsulated = struct {
    original_sequence: u16,
    original_rtp: []const u8,
};

/// Encapsulates a complete original RTP packet as an RFC 4588 RTX payload.
pub fn encode(
    allocator: std.mem.Allocator,
    original_rtp: []const u8,
    rtx_sequence: u16,
    rtx_ssrc: u32,
    rtx_payload_type: u7,
) Error![]u8 {
    if (rtx_ssrc == 0) return error.ProtocolViolation;
    if (original_rtp.len + 12 + overhead > maximum_packet) return error.PacketTooLarge;
    const original = try rtp.parse(original_rtp);
    const output = try allocator.alloc(u8, 12 + overhead + original_rtp.len);
    output[0] = 0x80;
    output[1] = @intCast(rtx_payload_type);
    std.mem.writeInt(u16, output[2..4], rtx_sequence, .big);
    std.mem.writeInt(u32, output[4..8], original.timestamp, .big);
    std.mem.writeInt(u32, output[8..12], rtx_ssrc, .big);
    std.mem.writeInt(u16, output[12..14], original.sequence, .big);
    @memcpy(output[14..], original_rtp);
    return output;
}

/// Extracts the original RTP packet from an RTX payload and verifies that the
/// OS N field matches the original RTP sequence number.
pub fn decode(input: []const u8) Error!Decapsulated {
    if (input.len <= 14) return error.ProtocolViolation;
    const packet = try rtp.parse(input);
    if (packet.payload_type == 0 or packet.payload.len <= overhead) {
        return error.ProtocolViolation;
    }
    const original_sequence = std.mem.readInt(u16, packet.payload[0..2], .big);
    const original_rtp = packet.payload[2..];
    const original = try rtp.parse(original_rtp);
    if (original.sequence != original_sequence) return error.ProtocolViolation;
    return .{ .original_sequence = original_sequence, .original_rtp = original_rtp };
}

test "RFC 4588 RTX round trips the original RTP packet" {
    const allocator = std.testing.allocator;
    const original = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 321,
        .timestamp = 90_000,
        .ssrc = 0x1111_1111,
        .payload = "media",
    });
    defer allocator.free(original);
    const rtx = try encode(allocator, original, 7, 0x2222_2222, 97);
    defer allocator.free(rtx);
    const packet = try rtp.parse(rtx);
    try std.testing.expectEqual(@as(u7, 97), packet.payload_type);
    try std.testing.expectEqual(@as(u16, 7), packet.sequence);
    try std.testing.expectEqual(@as(u32, 0x2222_2222), packet.ssrc);
    const decoded = try decode(rtx);
    try std.testing.expectEqual(@as(u16, 321), decoded.original_sequence);
    try std.testing.expectEqualSlices(u8, original, decoded.original_rtp);
}

test "RFC 4588 RTX rejects mismatched original sequences" {
    const allocator = std.testing.allocator;
    const original = try rtp.encode(allocator, .{
        .payload_type = 96,
        .sequence = 321,
        .timestamp = 1,
        .ssrc = 2,
        .payload = "x",
    });
    defer allocator.free(original);
    const rtx = try encode(allocator, original, 7, 3, 97);
    defer allocator.free(rtx);
    std.mem.writeInt(u16, rtx[12..14], 999, .big);
    try std.testing.expectError(error.ProtocolViolation, decode(rtx));
}
