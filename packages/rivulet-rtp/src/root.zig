//! Sans-I/O RFC 3550 RTP packet codec. The module parses borrowed datagrams
//! and encodes owned wire buffers without owning sockets, timers or SRTP state.

const std = @import("std");

pub const header_extensions = @import("header_extensions.zig");
pub const extension_map = @import("extension_map.zig");
pub const rtx = @import("rtx.zig");
pub const rtcp = @import("rtcp.zig");
pub const bandwidth = @import("rtcp_bandwidth.zig");
pub const rtcp_schedule = @import("rtcp_schedule.zig");
pub const keyframe = @import("keyframe.zig");
pub const rtx_suppression = @import("rtx_suppression.zig");

comptime {
    _ = header_extensions;
    _ = extension_map;
    _ = rtx;
    _ = rtcp;
    _ = bandwidth;
    _ = rtcp_schedule;
    _ = keyframe;
    _ = rtx_suppression;
}

pub const RtpError = error{
    ProtocolViolation,
    UnsupportedVersion,
    HeaderTooLarge,
    Truncated,
    OutOfMemory,
};

pub const Error = RtpError;

pub const Extension = struct {
    profile: u16,
    bytes: []const u8,
};

pub const Packet = struct {
    marker: bool,
    payload_type: u7,
    sequence: u16,
    timestamp: u32,
    ssrc: u32,
    csrc: [15]u32,
    csrc_count: u4,
    payload: []const u8,
    padding_bytes: u8,
    extension: ?Extension,

    pub fn csrcCount(self: *const Packet) usize {
        return self.csrc_count;
    }

    pub fn csrcValues(self: *const Packet) []const u32 {
        return self.csrc[0..self.csrc_count];
    }
};

pub const Outbound = struct {
    marker: bool = false,
    payload_type: u7,
    sequence: u16,
    timestamp: u32,
    ssrc: u32,
    csrc: []const u32 = &.{},
    payload: []const u8,
    padding_bytes: u8 = 0,
    extension_profile: u16 = 0,
    extension_bytes: []const u8 = &.{},

    pub fn validate(self: *const Outbound) RtpError!void {
        if (self.csrc.len > 15) return error.HeaderTooLarge;
        if (self.extension_bytes.len % 4 != 0) return error.ProtocolViolation;
        if (self.extension_bytes.len / 4 > std.math.maxInt(u16)) {
            return error.HeaderTooLarge;
        }
    }
};

pub fn parse(input: []const u8) RtpError!Packet {
    if (input.len < 12) return error.Truncated;
    const first = input[0];
    if ((first >> 6) != 2) return error.UnsupportedVersion;
    const padding = (first & 0x20) != 0;
    const extension = (first & 0x10) != 0;
    const csrc_count: usize = first & 0x0f;
    const marker = (input[1] & 0x80) != 0;
    const payload_type: u7 = @truncate(input[1] & 0x7f);
    const sequence = std.mem.readInt(u16, input[2..4], .big);
    const timestamp = std.mem.readInt(u32, input[4..8], .big);
    const ssrc = std.mem.readInt(u32, input[8..12], .big);
    const csrc_end = 12 + csrc_count * 4;
    if (input.len < csrc_end) return error.Truncated;

    var cursor = csrc_end;
    var parsed_extension: ?Extension = null;
    if (extension) {
        if (input.len < cursor + 4) return error.Truncated;
        const profile = std.mem.readInt(u16, input[cursor..][0..2], .big);
        const words = std.mem.readInt(u16, input[cursor + 2 ..][0..2], .big);
        const extension_len = @as(usize, words) * 4;
        cursor += 4;
        if (input.len < cursor + extension_len) return error.Truncated;
        parsed_extension = .{
            .profile = profile,
            .bytes = input[cursor..][0..extension_len],
        };
        cursor += extension_len;
    }

    var payload_end = input.len;
    var padding_bytes: u8 = 0;
    if (padding) {
        if (payload_end <= cursor) return error.ProtocolViolation;
        padding_bytes = input[payload_end - 1];
        if (padding_bytes == 0 or
            @as(usize, padding_bytes) > payload_end - cursor)
        {
            return error.ProtocolViolation;
        }
        payload_end -= padding_bytes;
    }
    if (payload_end < cursor) return error.ProtocolViolation;

    var parsed_csrc: [15]u32 = @splat(0);
    for (0..csrc_count) |index| {
        parsed_csrc[index] = std.mem.readInt(
            u32,
            input[12 + index * 4 ..][0..4],
            .big,
        );
    }
    return .{
        .marker = marker,
        .payload_type = payload_type,
        .sequence = sequence,
        .timestamp = timestamp,
        .ssrc = ssrc,
        .csrc = parsed_csrc,
        .csrc_count = @intCast(csrc_count),
        .payload = input[cursor..payload_end],
        .padding_bytes = padding_bytes,
        .extension = parsed_extension,
    };
}

pub fn encode(
    allocator: std.mem.Allocator,
    outbound: Outbound,
) (RtpError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    try outbound.validate();
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    const first: u8 = 0x80 |
        (if (outbound.padding_bytes != 0) @as(u8, 0x20) else 0) |
        (if (outbound.extension_bytes.len != 0) @as(u8, 0x10) else 0) |
        @as(u8, @intCast(outbound.csrc.len));
    try writer.writeByte(first);
    try writer.writeByte(
        (if (outbound.marker) @as(u8, 0x80) else 0) |
            @as(u8, outbound.payload_type),
    );
    var sequence: [2]u8 = undefined;
    std.mem.writeInt(u16, &sequence, outbound.sequence, .big);
    try writer.writeAll(&sequence);
    var timestamp: [4]u8 = undefined;
    std.mem.writeInt(u32, &timestamp, outbound.timestamp, .big);
    try writer.writeAll(&timestamp);
    var ssrc: [4]u8 = undefined;
    std.mem.writeInt(u32, &ssrc, outbound.ssrc, .big);
    try writer.writeAll(&ssrc);
    for (outbound.csrc) |source| {
        var bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &bytes, source, .big);
        try writer.writeAll(&bytes);
    }
    if (outbound.extension_bytes.len != 0) {
        var extension_header: [4]u8 = undefined;
        std.mem.writeInt(
            u16,
            extension_header[0..2],
            outbound.extension_profile,
            .big,
        );
        std.mem.writeInt(
            u16,
            extension_header[2..4],
            @intCast(outbound.extension_bytes.len / 4),
            .big,
        );
        try writer.writeAll(&extension_header);
        try writer.writeAll(outbound.extension_bytes);
    }
    try writer.writeAll(outbound.payload);
    if (outbound.padding_bytes != 0) {
        var padding: [255]u8 = @splat(0);
        padding[outbound.padding_bytes - 1] = outbound.padding_bytes;
        try writer.writeAll(padding[0..outbound.padding_bytes]);
    }
    return output.toOwnedSlice();
}

test "RTP fixed header matches RFC 3550 network byte layout" {
    const wire = [_]u8{
        0x80, 0xe0, 0x12, 0x34, 0x12, 0x34, 0x56, 0x78,
        0xde, 0xad, 0xbe, 0xef, 0xa1, 0xb2,
    };
    const parsed = try parse(&wire);
    try std.testing.expect(parsed.marker);
    try std.testing.expectEqual(@as(u7, 96), parsed.payload_type);
    try std.testing.expectEqual(@as(u16, 0x1234), parsed.sequence);
    try std.testing.expectEqual(@as(u32, 0x12345678), parsed.timestamp);
    try std.testing.expectEqual(@as(u32, 0xdeadbeef), parsed.ssrc);
    try std.testing.expectEqual(@as(u4, 0), parsed.csrc_count);
    try std.testing.expectEqualSlices(u8, &.{ 0xa1, 0xb2 }, parsed.payload);

    const encoded = try encode(std.testing.allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 0x1234,
        .timestamp = 0x12345678,
        .ssrc = 0xdeadbeef,
        .payload = &.{ 0xa1, 0xb2 },
    });
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqualSlices(u8, &wire, encoded);
}

test "RTP encodes CSRC, extension and padding in wire order" {
    const expected = [_]u8{
        0xb2, 0xe0, 0x12, 0x34, 0x01, 0x02, 0x03, 0x04,
        0xde, 0xad, 0xbe, 0xef, 0x11, 0x11, 0x11, 0x11,
        0x22, 0x22, 0x22, 0x22, 0xbe, 0xde, 0x00, 0x01,
        0xaa, 0xbb, 0xcc, 0xdd, 0x65, 0x66, 0x00, 0x02,
    };
    const encoded = try encode(std.testing.allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 0x1234,
        .timestamp = 0x01020304,
        .ssrc = 0xdeadbeef,
        .csrc = &.{ 0x11111111, 0x22222222 },
        .payload = &.{ 0x65, 0x66 },
        .extension_profile = 0xbede,
        .extension_bytes = &.{ 0xaa, 0xbb, 0xcc, 0xdd },
        .padding_bytes = 2,
    });
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqualSlices(u8, &expected, encoded);

    const parsed = try parse(encoded);
    try std.testing.expectEqual(@as(usize, 2), parsed.csrcCount());
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x65, 0x66 },
        parsed.payload,
    );
    try std.testing.expectEqual(@as(u8, 2), parsed.padding_bytes);
}

test "RTP round trips CSRC, extension, marker and payload" {
    const csrc = [_]u32{ 0x11111111, 0x22222222 };
    const extension = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    const payload = [_]u8{ 0x67, 0x42, 0xc0 };
    const wire = try encode(std.testing.allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 1234,
        .timestamp = 90_000,
        .ssrc = 0x12345678,
        .csrc = &csrc,
        .payload = &payload,
        .extension_profile = 0xbede,
        .extension_bytes = &extension,
    });
    defer std.testing.allocator.free(wire);
    const parsed = try parse(wire);
    try std.testing.expect(parsed.marker);
    try std.testing.expectEqual(@as(u7, 96), parsed.payload_type);
    try std.testing.expectEqual(@as(u16, 1234), parsed.sequence);
    try std.testing.expectEqual(@as(u32, 90_000), parsed.timestamp);
    try std.testing.expectEqual(@as(u32, 0x12345678), parsed.ssrc);
    try std.testing.expectEqual(@as(usize, 2), parsed.csrcCount());
    try std.testing.expectEqualSlices(u32, &csrc, parsed.csrcValues());
    try std.testing.expectEqual(@as(u16, 0xbede), parsed.extension.?.profile);
    try std.testing.expectEqualSlices(
        u8,
        &extension,
        parsed.extension.?.bytes,
    );
    try std.testing.expectEqualSlices(u8, &payload, parsed.payload);
}

test "RTP strips valid padding and rejects invalid padding" {
    const wire = try encode(std.testing.allocator, .{
        .payload_type = 0,
        .sequence = 1,
        .timestamp = 2,
        .ssrc = 3,
        .payload = "AB",
        .padding_bytes = 3,
    });
    defer std.testing.allocator.free(wire);
    const parsed = try parse(wire);
    try std.testing.expectEqualStrings("AB", parsed.payload);
    try std.testing.expectEqual(@as(u8, 3), parsed.padding_bytes);

    var malformed = try std.testing.allocator.dupe(u8, wire);
    defer std.testing.allocator.free(malformed);
    malformed[malformed.len - 1] = 0;
    try std.testing.expectError(error.ProtocolViolation, parse(malformed));

    var too_much_padding = try std.testing.allocator.dupe(u8, wire);
    defer std.testing.allocator.free(too_much_padding);
    too_much_padding[too_much_padding.len - 1] = 6;
    try std.testing.expectError(
        error.ProtocolViolation,
        parse(too_much_padding),
    );
}

test "RTP rejects truncated, malformed and oversized headers" {
    const fixed_header = [_]u8{
        0x80, 0x60, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64,
        0x11, 0x22, 0x33, 0x44,
    };
    for (0..fixed_header.len) |length| {
        try std.testing.expectError(
            error.Truncated,
            parse(fixed_header[0..length]),
        );
    }

    var unsupported: [12]u8 = @splat(0);
    unsupported[0] = 0xc0;
    try std.testing.expectError(error.UnsupportedVersion, parse(&unsupported));

    const csrc_count_two = [_]u8{
        0x82, 0x60, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64,
        0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd,
        0x01, 0x02, 0x03, 0x04,
    };
    try std.testing.expectError(
        error.Truncated,
        parse(csrc_count_two[0..19]),
    );

    const extension_without_data = [_]u8{
        0x90, 0x60, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64,
        0x11, 0x22, 0x33, 0x44, 0xbe, 0xde, 0x00, 0x01,
    };
    try std.testing.expectError(
        error.Truncated,
        parse(&extension_without_data),
    );

    const csrc_sixteen: [16]u32 = @splat(0);
    try std.testing.expectError(error.HeaderTooLarge, encode(
        std.testing.allocator,
        .{
            .payload_type = 0,
            .sequence = 0,
            .timestamp = 0,
            .ssrc = 0,
            .csrc = &csrc_sixteen,
            .payload = &.{},
        },
    ));

    const invalid_extension = [_]u8{ 1, 2, 3 };
    try std.testing.expectError(error.ProtocolViolation, encode(
        std.testing.allocator,
        .{
            .payload_type = 0,
            .sequence = 0,
            .timestamp = 0,
            .ssrc = 0,
            .payload = &.{},
            .extension_bytes = &invalid_extension,
        },
    ));

    const oversized_extension = try std.testing.allocator.alloc(
        u8,
        4 * 65_536,
    );
    defer std.testing.allocator.free(oversized_extension);
    @memset(oversized_extension, 0);
    try std.testing.expectError(error.HeaderTooLarge, encode(
        std.testing.allocator,
        .{
            .payload_type = 0,
            .sequence = 0,
            .timestamp = 0,
            .ssrc = 0,
            .payload = &.{},
            .extension_bytes = oversized_extension,
        },
    ));
}

test "RTP parser survives deterministic byte mutations" {
    const wire = try encode(std.testing.allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 1234,
        .timestamp = 90_000,
        .ssrc = 0x12345678,
        .csrc = &.{ 0x11111111, 0x22222222 },
        .payload = &.{ 1, 2, 3, 4 },
        .extension_profile = 0xbede,
        .extension_bytes = &.{ 0xde, 0xad, 0xbe, 0xef },
        .padding_bytes = 2,
    });
    defer std.testing.allocator.free(wire);
    var prng = std.Random.DefaultPrng.init(0x525450);
    const random = prng.random();
    var iteration: usize = 0;
    while (iteration < 512) : (iteration += 1) {
        var mutated: [96]u8 = @splat(0);
        @memcpy(mutated[0..wire.len], wire);
        const index = random.uintLessThan(usize, wire.len);
        mutated[index] ^= @truncate(random.int(u8) | 1);
        _ = parse(mutated[0..wire.len]) catch {};
    }
}
