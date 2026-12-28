//! Sans-I/O RFC 4588 RTP retransmission payload codec.

const std = @import("std");
const span_mod = @import("span.zig");
const rtp = @import("root.zig");

pub const Span = span_mod.Span;
pub const Error = rtp.Error || std.mem.Allocator.Error || error{
    ProtocolViolation,
    PacketTooLarge,
};

pub const maximum_packet = 1500;
pub const overhead = 2;

pub const Offsets = struct {
    fixed_header: Span,
    csrc: Span,
    extension_header: ?Span,
    extension_data: ?Span,
    rtx_payload: Span,
    original_sequence: Span,
    original_payload: Span,
    padding: Span,
};

pub const Decapsulated = struct {
    original_sequence: u16,
    timestamp: u32,
    marker: bool,
    csrc: [15]u32,
    csrc_count: u4,
    extension: ?rtp.Extension,
    payload: []const u8,
    offsets: Offsets,

    pub fn csrcValues(self: *const Decapsulated) []const u32 {
        return self.csrc[0..self.csrc_count];
    }
};

/// Encapsulates the RFC 4588 payload as OSN followed by the original RTP
/// payload. The retransmission header copies M, CSRC, timestamp and the RTP
/// header extension, and omits original RTP padding.
pub fn encode(
    allocator: std.mem.Allocator,
    original_rtp: []const u8,
    rtx_sequence: u16,
    rtx_ssrc: u32,
    rtx_payload_type: u7,
) Error![]u8 {
    if (rtx_ssrc == 0 or rtx_payload_type == 0) {
        return error.ProtocolViolation;
    }
    const original = try rtp.parse(original_rtp);
    const csrc_len: usize = @as(usize, original.csrc_count) * 4;
    var extension_len: usize = 0;
    if (original.offsets.extension_header) |extension_header| {
        const extension_data = original.offsets.extension_data orelse
            return error.ProtocolViolation;
        extension_len = extension_header.len() + extension_data.len();
    }

    var header_len: usize = 12;
    if (csrc_len > maximum_packet - header_len) return error.PacketTooLarge;
    header_len += csrc_len;
    if (extension_len > maximum_packet - header_len) return error.PacketTooLarge;
    header_len += extension_len;
    if (overhead > maximum_packet - header_len) return error.PacketTooLarge;
    header_len += overhead;
    if (original.payload.len > maximum_packet - header_len) {
        return error.PacketTooLarge;
    }
    const total_len = header_len + original.payload.len;

    const output = allocator.alloc(u8, total_len) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    errdefer allocator.free(output);

    output[0] = 0x80 |
        (if (original.extension != null) @as(u8, 0x10) else 0) |
        @as(u8, original.csrc_count);
    output[1] = (if (original.marker) @as(u8, 0x80) else 0) |
        @as(u8, rtx_payload_type);
    std.mem.writeInt(u16, output[2..4], rtx_sequence, .big);
    std.mem.writeInt(u32, output[4..8], original.timestamp, .big);
    std.mem.writeInt(u32, output[8..12], rtx_ssrc, .big);

    var cursor: usize = 12;
    if (csrc_len != 0) {
        @memcpy(output[cursor..][0..csrc_len], original_rtp[12..][0..csrc_len]);
        cursor += csrc_len;
    }
    if (original.offsets.extension_header) |extension_header| {
        const extension_end = original.offsets.extension_data.?.end;
        const extension_bytes = original_rtp[extension_header.start..extension_end];
        @memcpy(output[cursor..][0..extension_bytes.len], extension_bytes);
        cursor += extension_bytes.len;
    }
    std.mem.writeInt(u16, output[cursor..][0..2], original.sequence, .big);
    cursor += overhead;
    if (original.payload.len != 0) {
        @memcpy(output[cursor..][0..original.payload.len], original.payload);
        cursor += original.payload.len;
    }
    if (cursor != output.len) return error.ProtocolViolation;
    return output;
}

/// Extracts the borrowed original payload and copied header metadata from an
/// RFC 4588 retransmission packet.
pub fn decode(input: []const u8) Error!Decapsulated {
    const packet = try rtp.parse(input);
    if (packet.payload_type == 0 or packet.payload.len < overhead) {
        return error.ProtocolViolation;
    }
    const rtx_payload = packet.offsets.payload;
    const sequence_span: Span = .{
        .start = rtx_payload.start,
        .end = rtx_payload.start + overhead,
    };
    const original_payload_span: Span = .{
        .start = sequence_span.end,
        .end = rtx_payload.end,
    };
    var csrc: [15]u32 = @splat(0);
    for (0..packet.csrcCount()) |index| csrc[index] = packet.csrc[index];
    return .{
        .original_sequence = std.mem.readInt(
            u16,
            input[sequence_span.start..][0..overhead],
            .big,
        ),
        .timestamp = packet.timestamp,
        .marker = packet.marker,
        .csrc = csrc,
        .csrc_count = packet.csrc_count,
        .extension = packet.extension,
        .payload = input[original_payload_span.start..original_payload_span.end],
        .offsets = .{
            .fixed_header = packet.offsets.fixed_header,
            .csrc = packet.offsets.csrc,
            .extension_header = packet.offsets.extension_header,
            .extension_data = packet.offsets.extension_data,
            .rtx_payload = rtx_payload,
            .original_sequence = sequence_span,
            .original_payload = original_payload_span,
            .padding = packet.offsets.padding,
        },
    };
}

/// Rebuilds an original RTP datagram using the payload type and SSRC known
/// from the receiver's stream association. RFC 4588 does not carry either
/// field in the retransmission stream.
pub fn reconstruct(
    allocator: std.mem.Allocator,
    decoded: Decapsulated,
    original_payload_type: u7,
    original_ssrc: u32,
) Error![]u8 {
    const csrc_len: usize = @as(usize, decoded.csrc_count) * 4;
    var extension_len: usize = 0;
    if (decoded.extension) |extension| {
        if (extension.bytes.len % 4 != 0 or
            extension.bytes.len / 4 > std.math.maxInt(u16))
        {
            return error.ProtocolViolation;
        }
        try rtp.header_extensions.validateProfile(
            extension.profile,
            extension.bytes,
        );
        extension_len = 4 + extension.bytes.len;
    }
    if (csrc_len > std.math.maxInt(usize) - 12) return error.PacketTooLarge;
    var header_len = 12 + csrc_len;
    if (extension_len > std.math.maxInt(usize) - header_len) {
        return error.PacketTooLarge;
    }
    header_len += extension_len;
    if (decoded.payload.len > std.math.maxInt(usize) - header_len) {
        return error.PacketTooLarge;
    }
    const total_len = header_len + decoded.payload.len;

    const output = allocator.alloc(u8, total_len) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    errdefer allocator.free(output);

    output[0] = 0x80 |
        (if (decoded.extension != null) @as(u8, 0x10) else 0) |
        @as(u8, decoded.csrc_count);
    output[1] = (if (decoded.marker) @as(u8, 0x80) else 0) |
        @as(u8, original_payload_type);
    std.mem.writeInt(u16, output[2..4], decoded.original_sequence, .big);
    std.mem.writeInt(u32, output[4..8], decoded.timestamp, .big);
    std.mem.writeInt(u32, output[8..12], original_ssrc, .big);

    var cursor: usize = 12;
    for (decoded.csrcValues()) |source| {
        std.mem.writeInt(u32, output[cursor..][0..4], source, .big);
        cursor += 4;
    }
    if (decoded.extension) |extension| {
        std.mem.writeInt(u16, output[cursor..][0..2], extension.profile, .big);
        std.mem.writeInt(
            u16,
            output[cursor + 2 ..][0..2],
            @intCast(extension.bytes.len / 4),
            .big,
        );
        cursor += 4;
        @memcpy(output[cursor..][0..extension.bytes.len], extension.bytes);
        cursor += extension.bytes.len;
    }
    if (decoded.payload.len != 0) {
        @memcpy(output[cursor..][0..decoded.payload.len], decoded.payload);
        cursor += decoded.payload.len;
    }
    if (cursor != output.len) return error.ProtocolViolation;
    return output;
}

test "RFC 4588 RTX carries OSN plus payload and copies header fields" {
    const allocator = std.testing.allocator;
    const original = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 0x1234,
        .timestamp = 0x01020304,
        .ssrc = 0x11111111,
        .csrc = &.{ 0x11111111, 0x22222222 },
        .payload = &.{ 0xaa, 0xbb },
        .extension_profile = 0xbede,
        .extension_bytes = &.{ 0x10, 'x', 0x00, 0x00 },
        .padding_bytes = 3,
    });
    defer allocator.free(original);

    const wire = try encode(allocator, original, 7, 0x22222222, 97);
    defer allocator.free(wire);
    const expected = [_]u8{
        0x92, 0xe1, 0x00, 0x07, 0x01, 0x02, 0x03, 0x04,
        0x22, 0x22, 0x22, 0x22, 0x11, 0x11, 0x11, 0x11,
        0x22, 0x22, 0x22, 0x22, 0xbe, 0xde, 0x00, 0x01,
        0x10, 'x',  0x00, 0x00, 0x12, 0x34, 0xaa, 0xbb,
    };
    try std.testing.expectEqualSlices(u8, &expected, wire);

    const decoded = try decode(wire);
    try std.testing.expectEqual(@as(u16, 0x1234), decoded.original_sequence);
    try std.testing.expectEqual(@as(u32, 0x01020304), decoded.timestamp);
    try std.testing.expect(decoded.marker);
    try std.testing.expectEqual(@as(u4, 2), decoded.csrc_count);
    try std.testing.expectEqualSlices(
        u32,
        &.{ 0x11111111, 0x22222222 },
        decoded.csrcValues(),
    );
    try std.testing.expectEqual(@as(u16, 0xbede), decoded.extension.?.profile);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x10, 'x', 0x00, 0x00 },
        decoded.extension.?.bytes,
    );
    try std.testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb }, decoded.payload);
    try std.testing.expectEqual(@as(usize, 28), decoded.offsets.rtx_payload.start);
    try std.testing.expectEqual(@as(usize, 30), decoded.offsets.original_payload.start);
    try std.testing.expectEqual(@as(usize, 32), decoded.offsets.original_payload.end);
    try std.testing.expect(decoded.offsets.padding.isEmpty());

    const reconstructed = try reconstruct(allocator, decoded, 96, 0x11111111);
    defer allocator.free(reconstructed);
    const expected_original = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 0x1234,
        .timestamp = 0x01020304,
        .ssrc = 0x11111111,
        .csrc = &.{ 0x11111111, 0x22222222 },
        .payload = &.{ 0xaa, 0xbb },
        .extension_profile = 0xbede,
        .extension_bytes = &.{ 0x10, 'x', 0x00, 0x00 },
    });
    defer allocator.free(expected_original);
    try std.testing.expectEqualSlices(u8, expected_original, reconstructed);
}

test "RFC 4588 RTX round trips header metadata without padding" {
    const allocator = std.testing.allocator;
    const original = try rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 321,
        .timestamp = 90_000,
        .ssrc = 0x11111111,
        .csrc = &.{0x33333333},
        .payload = "media",
        .extension_profile = 0xbede,
        .extension_bytes = &.{ 0x10, 'm', 0x00, 0x00 },
    });
    defer allocator.free(original);
    const wire = try encode(allocator, original, 5, 0x22222222, 97);
    defer allocator.free(wire);
    const decoded = try decode(wire);
    try std.testing.expectEqual(@as(u16, 321), decoded.original_sequence);
    try std.testing.expectEqualSlices(u8, "media", decoded.payload);
    const reconstructed = try reconstruct(allocator, decoded, 96, 0x11111111);
    defer allocator.free(reconstructed);
    try std.testing.expectEqualSlices(u8, original, reconstructed);
}

test "RFC 4588 RTX handles empty payload and rejects malformed inputs" {
    const allocator = std.testing.allocator;
    const empty = try rtp.encode(allocator, .{
        .payload_type = 96,
        .sequence = 10,
        .timestamp = 11,
        .ssrc = 12,
        .payload = &.{},
    });
    defer allocator.free(empty);
    const rtx = try encode(allocator, empty, 1, 13, 97);
    defer allocator.free(rtx);
    const decoded = try decode(rtx);
    try std.testing.expectEqual(@as(usize, 0), decoded.payload.len);
    const reconstructed = try reconstruct(allocator, decoded, 96, 12);
    defer allocator.free(reconstructed);
    try std.testing.expectEqualSlices(u8, empty, reconstructed);

    const padded_payload = [_]u8{ 0x12, 0x34, 'a', 'b' };
    const padded_rtx = try rtp.encode(allocator, .{
        .payload_type = 97,
        .sequence = 9,
        .timestamp = 100,
        .ssrc = 13,
        .payload = &padded_payload,
        .padding_bytes = 4,
    });
    defer allocator.free(padded_rtx);
    const padded = try decode(padded_rtx);
    try std.testing.expectEqual(@as(u16, 0x1234), padded.original_sequence);
    try std.testing.expectEqualSlices(u8, "ab", padded.payload);
    try std.testing.expectEqual(@as(usize, 4), padded.offsets.padding.len());

    try std.testing.expectError(error.ProtocolViolation, encode(
        allocator,
        empty,
        1,
        0,
        97,
    ));
    try std.testing.expectError(error.ProtocolViolation, encode(
        allocator,
        empty,
        1,
        13,
        0,
    ));

    const short_payload = try rtp.encode(allocator, .{
        .payload_type = 97,
        .sequence = 1,
        .timestamp = 2,
        .ssrc = 3,
        .payload = &.{0x12},
    });
    defer allocator.free(short_payload);
    try std.testing.expectError(error.ProtocolViolation, decode(short_payload));

    const zero_pt = try rtp.encode(allocator, .{
        .payload_type = 0,
        .sequence = 1,
        .timestamp = 2,
        .ssrc = 3,
        .payload = "ab",
    });
    defer allocator.free(zero_pt);
    try std.testing.expectError(error.ProtocolViolation, decode(zero_pt));

    const oversized_payload: [1487]u8 = @splat(0);
    const oversized_rtp = try rtp.encode(allocator, .{
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 2,
        .ssrc = 3,
        .payload = &oversized_payload,
    });
    defer allocator.free(oversized_rtp);
    try std.testing.expectError(
        error.PacketTooLarge,
        encode(allocator, oversized_rtp, 1, 4, 97),
    );
}
