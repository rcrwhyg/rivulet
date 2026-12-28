//! RTCP feedback codecs: RFC 4585 Generic NACK/PLI, RFC 5104 FIR, and the
//! expired `draft-alvestrand-rmcat-remb` deployment format. This module does
//! not treat REMB as an RFC or RFC 8888 CCFB as REMB.

const std = @import("std");
const span_mod = @import("span.zig");

pub const Span = span_mod.Span;

pub const Error = error{
    ProtocolViolation,
    UnsupportedFeedback,
    Truncated,
    PacketTooLarge,
    OutOfMemory,
};

pub const rtpfb = 205;
pub const psfb = 206;
pub const generic_nack_fmt = 1;
pub const pli_fmt = 1;
pub const fir_fmt = 4;
pub const remb_fmt = 15;
pub const max_nack_fcis = 255;
pub const max_expanded_nack_packets = 4_096;

pub const Header = struct {
    fmt: u5 = 0,
    packet_type: u8 = 0,
    /// Wire length field in 32-bit words minus one.
    length: u16 = 0,
    raw: []const u8 = &.{},
    /// Common packet header: RTCP header plus sender and media SSRCs.
    header_span: Span = .{ .start = 0, .end = 0 },
    /// Feedback Control Information payload starting at byte 12.
    fci_span: Span = .{ .start = 0, .end = 0 },
};

pub const NackFci = struct {
    packet_id: u16,
    bitmask: u16,

    pub fn packetCount(self: NackFci) u17 {
        return 1 + @as(u17, @popCount(self.bitmask));
    }
};

pub const Summary = union(enum) {
    nack: struct {
        header: Header = .{},
        sender_ssrc: u32,
        media_ssrc: u32,
        fci_count: usize,
        packet_count: usize,
    },
    pli: struct {
        header: Header = .{},
        sender_ssrc: u32,
        media_ssrc: u32,
    },
    /// `draft-alvestrand-rmcat-remb` PSFB FMT=15 deployment format.
    remb: struct {
        header: Header = .{},
        sender_ssrc: u32,
        bitrate: u32,
        ssrc_count: usize,
    },
    fir: struct {
        header: Header = .{},
        sender_ssrc: u32,
        fci_count: usize,
    },
    unknown: struct {
        header: Header = .{},
        sender_ssrc: u32,
        media_ssrc: u32,
        payload: []const u8,
    },
};

pub const NackDetails = struct {
    sender_ssrc: u32,
    media_ssrc: u32,
    packet_ids: []u16,

    pub fn deinit(self: *NackDetails, allocator: std.mem.Allocator) void {
        allocator.free(self.packet_ids);
        self.* = undefined;
    }
};

pub fn encodeNack(
    allocator: std.mem.Allocator,
    sender_ssrc: u32,
    media_ssrc: u32,
    fcis: []const NackFci,
) Error![]u8 {
    if (fcis.len == 0 or fcis.len > max_nack_fcis) return error.ProtocolViolation;
    const length = 12 + fcis.len * 4;
    if (length / 4 - 1 > std.math.maxInt(u16)) return error.PacketTooLarge;
    const output = allocator.alloc(u8, length) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    output[0] = 0x80 | generic_nack_fmt;
    output[1] = rtpfb;
    std.mem.writeInt(u16, output[2..4], @intCast(length / 4 - 1), .big);
    std.mem.writeInt(u32, output[4..8], sender_ssrc, .big);
    std.mem.writeInt(u32, output[8..12], media_ssrc, .big);
    for (fcis, 0..) |fci, index| {
        const offset = 12 + index * 4;
        std.mem.writeInt(u16, output[offset..][0..2], fci.packet_id, .big);
        std.mem.writeInt(u16, output[offset + 2 ..][0..2], fci.bitmask, .big);
    }
    return output;
}

pub fn encodePli(
    allocator: std.mem.Allocator,
    sender_ssrc: u32,
    media_ssrc: u32,
) Error![]u8 {
    const output = allocator.alloc(u8, 12) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    output[0] = 0x80 | pli_fmt;
    output[1] = psfb;
    std.mem.writeInt(u16, output[2..4], 2, .big);
    std.mem.writeInt(u32, output[4..8], sender_ssrc, .big);
    std.mem.writeInt(u32, output[8..12], media_ssrc, .big);
    return output;
}

pub fn encodeRemb(
    allocator: std.mem.Allocator,
    sender_ssrc: u32,
    bitrate: u32,
    ssrcs: []const u32,
) Error![]u8 {
    if (ssrcs.len == 0 or ssrcs.len > 255) return error.ProtocolViolation;
    const length = 20 + ssrcs.len * 4;
    const output = allocator.alloc(u8, length) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    output[0] = 0x80 | remb_fmt;
    output[1] = psfb;
    std.mem.writeInt(u16, output[2..4], @intCast(length / 4 - 1), .big);
    std.mem.writeInt(u32, output[4..8], sender_ssrc, .big);
    std.mem.writeInt(u32, output[8..12], 0, .big);
    @memcpy(output[12..16], "REMB");
    output[16] = @intCast(ssrcs.len);
    var exponent: u8 = 0;
    var mantissa = bitrate;
    while (mantissa >= (1 << 18)) : (exponent += 1) {
        if (exponent == 63) return error.PacketTooLarge;
        mantissa = (mantissa + 1) >> 1;
    }
    const value = (@as(u32, exponent) << 18) | mantissa;
    output[17] = @truncate(value >> 16);
    output[18] = @truncate(value >> 8);
    output[19] = @truncate(value);
    for (ssrcs, 0..) |ssrc, index| {
        std.mem.writeInt(u32, output[20 + index * 4 ..][0..4], ssrc, .big);
    }
    return output;
}

pub fn encodeFir(
    allocator: std.mem.Allocator,
    sender_ssrc: u32,
    target_ssrc: u32,
    sequence_number: u8,
) Error![]u8 {
    if (target_ssrc == 0) return error.ProtocolViolation;
    const output = allocator.alloc(u8, 20) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    output[0] = 0x80 | fir_fmt;
    output[1] = psfb;
    std.mem.writeInt(u16, output[2..4], 4, .big);
    std.mem.writeInt(u32, output[4..8], sender_ssrc, .big);
    std.mem.writeInt(u32, output[8..12], 0, .big);
    std.mem.writeInt(u32, output[12..16], target_ssrc, .big);
    output[16] = sequence_number;
    output[17] = 0;
    output[18] = 0;
    output[19] = 0;
    return output;
}

pub fn parse(input: []const u8) Error!Summary {
    if (input.len < 12) return error.Truncated;
    if ((input[0] >> 6) != 2) return error.ProtocolViolation;
    const fmt: u5 = @truncate(input[0] & 0x1f);
    const packet_type = input[1];
    if (packet_type != rtpfb and packet_type != psfb) {
        return error.UnsupportedFeedback;
    }
    const length = std.mem.readInt(u16, input[2..4], .big);
    const total_len = (@as(usize, length) + 1) * 4;
    if (total_len > input.len) return error.Truncated;
    if (total_len < input.len) return error.ProtocolViolation;
    const header: Header = .{
        .fmt = fmt,
        .packet_type = packet_type,
        .length = length,
        .raw = input,
        .header_span = .{ .start = 0, .end = 12 },
        .fci_span = .{ .start = 12, .end = input.len },
    };
    const sender_ssrc = std.mem.readInt(u32, input[4..8], .big);
    const media_ssrc = std.mem.readInt(u32, input[8..12], .big);
    if (packet_type == rtpfb) {
        if (fmt != generic_nack_fmt) {
            return .{ .unknown = .{
                .header = header,
                .sender_ssrc = sender_ssrc,
                .media_ssrc = media_ssrc,
                .payload = input[12..],
            } };
        }
        if (input.len < 16 or (input.len - 12) % 4 != 0) {
            return error.ProtocolViolation;
        }
        const fci_count = (input.len - 12) / 4;
        if (fci_count > max_nack_fcis) return error.PacketTooLarge;
        var packet_count: usize = 0;
        for (0..fci_count) |index| {
            const offset = 12 + index * 4;
            const bitmask = std.mem.readInt(u16, input[offset + 2 ..][0..2], .big);
            packet_count += 1 + @as(usize, @popCount(bitmask));
        }
        return .{ .nack = .{
            .header = header,
            .sender_ssrc = sender_ssrc,
            .media_ssrc = media_ssrc,
            .fci_count = fci_count,
            .packet_count = packet_count,
        } };
    }
    if (packet_type == psfb) {
        if (fmt == remb_fmt) {
            if (input.len < 20 or !std.mem.eql(u8, input[12..16], "REMB")) {
                return error.ProtocolViolation;
            }
            const ssrc_count: usize = input[16];
            if (ssrc_count == 0 or input.len != 20 + ssrc_count * 4) {
                return error.ProtocolViolation;
            }
            const value = (@as(u32, input[17]) << 16) |
                (@as(u32, input[18]) << 8) | input[19];
            const exponent: u6 = @truncate(value >> 18);
            const mantissa = value & 0x3ffff;
            const bitrate = @min(@as(u64, mantissa) << exponent, std.math.maxInt(u32));
            return .{ .remb = .{
                .header = header,
                .sender_ssrc = sender_ssrc,
                .bitrate = @intCast(bitrate),
                .ssrc_count = ssrc_count,
            } };
        }
        if (fmt == fir_fmt) {
            if (input.len < 20 or (input.len - 12) % 8 != 0) {
                return error.ProtocolViolation;
            }
            return .{ .fir = .{
                .header = header,
                .sender_ssrc = sender_ssrc,
                .fci_count = (input.len - 12) / 8,
            } };
        }
        if (fmt == pli_fmt) {
            if (input.len != 12) return error.ProtocolViolation;
            return .{ .pli = .{
                .header = header,
                .sender_ssrc = sender_ssrc,
                .media_ssrc = media_ssrc,
            } };
        }
        return .{ .unknown = .{
            .header = header,
            .sender_ssrc = sender_ssrc,
            .media_ssrc = media_ssrc,
            .payload = input[12..],
        } };
    }
    return error.UnsupportedFeedback;
}

pub fn decodeNack(
    allocator: std.mem.Allocator,
    input: []const u8,
) Error!NackDetails {
    const summary = try parse(input);
    if (summary != .nack) return error.UnsupportedFeedback;
    if (summary.nack.packet_count == 0 or
        summary.nack.packet_count > max_expanded_nack_packets) return error.PacketTooLarge;
    const packet_ids = allocator.alloc(u16, summary.nack.packet_count) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    var cursor: usize = 0;
    for (0..summary.nack.fci_count) |index| {
        const offset = 12 + index * 4;
        const packet_id = std.mem.readInt(u16, input[offset..][0..2], .big);
        const bitmask = std.mem.readInt(u16, input[offset + 2 ..][0..2], .big);
        packet_ids[cursor] = packet_id;
        cursor += 1;
        for (0..16) |bit| {
            if ((bitmask & (@as(u16, 1) << @intCast(bit))) != 0) {
                packet_ids[cursor] = packet_id +% @as(u16, @intCast(bit + 1));
                cursor += 1;
            }
        }
    }
    return .{
        .sender_ssrc = summary.nack.sender_ssrc,
        .media_ssrc = summary.nack.media_ssrc,
        .packet_ids = packet_ids,
    };
}

test "RTCP feedback encodes and parses NACK and PLI" {
    const allocator = std.testing.allocator;
    const fcis = [_]NackFci{
        .{ .packet_id = 100, .bitmask = 0b101 },
        .{ .packet_id = 200, .bitmask = 0 },
    };
    const nack = try encodeNack(allocator, 1, 2, &fcis);
    defer allocator.free(nack);
    const parsed_nack = try parse(nack);
    try std.testing.expectEqual(@as(usize, 2), parsed_nack.nack.fci_count);
    try std.testing.expectEqual(@as(usize, 4), parsed_nack.nack.packet_count);
    try std.testing.expectEqual(@as(u32, 2), parsed_nack.nack.media_ssrc);
    try std.testing.expectEqual(@as(u5, 1), parsed_nack.nack.header.fmt);
    try std.testing.expectEqualSlices(u8, nack, parsed_nack.nack.header.raw);
    try std.testing.expectEqual(@as(usize, 0), parsed_nack.nack.header.header_span.start);
    try std.testing.expectEqual(@as(usize, 12), parsed_nack.nack.header.header_span.end);
    try std.testing.expectEqual(@as(usize, 12), parsed_nack.nack.header.fci_span.start);
    try std.testing.expectEqual(nack.len, parsed_nack.nack.header.fci_span.end);

    const pli = try encodePli(allocator, 3, 4);
    defer allocator.free(pli);
    const parsed_pli = try parse(pli);
    try std.testing.expectEqual(@as(u32, 3), parsed_pli.pli.sender_ssrc);
    try std.testing.expectEqual(@as(u32, 4), parsed_pli.pli.media_ssrc);
    try std.testing.expectEqual(@as(u8, psfb), parsed_pli.pli.header.packet_type);
    try std.testing.expect(parsed_pli.pli.header.fci_span.isEmpty());
}

test "RTCP feedback rejects malformed lengths and formats" {
    var nack: [16]u8 = @splat(0);
    nack[0] = 0x81;
    nack[1] = rtpfb;
    std.mem.writeInt(u16, nack[2..4], 2, .big);
    try std.testing.expectError(error.ProtocolViolation, parse(&nack));
    std.mem.writeInt(u16, nack[2..4], 3, .big);
    nack[0] = 0x82;
    const unknown = try parse(&nack);
    try std.testing.expectEqual(@as(u5, 2), unknown.unknown.header.fmt);
    try std.testing.expectEqual(@as(u8, rtpfb), unknown.unknown.header.packet_type);
    try std.testing.expectEqual(@as(usize, 4), unknown.unknown.payload.len);
    try std.testing.expectEqualSlices(u8, &nack, unknown.unknown.header.raw);
    nack[1] = 200;
    try std.testing.expectError(error.UnsupportedFeedback, parse(&nack));
    try std.testing.expectError(error.Truncated, parse(nack[0..8]));
}

test "RTCP feedback preserves unknown FMT payload and header" {
    var wire: [20]u8 = @splat(0);
    wire[0] = 0x80 | 9;
    wire[1] = psfb;
    std.mem.writeInt(u16, wire[2..4], 4, .big);
    std.mem.writeInt(u32, wire[4..8], 0x11111111, .big);
    std.mem.writeInt(u32, wire[8..12], 0x22222222, .big);
    @memcpy(wire[12..20], "opaque!!");
    const summary = try parse(&wire);
    try std.testing.expectEqual(@as(u5, 9), summary.unknown.header.fmt);
    try std.testing.expectEqual(@as(u16, 4), summary.unknown.header.length);
    try std.testing.expectEqual(@as(u32, 0x11111111), summary.unknown.sender_ssrc);
    try std.testing.expectEqual(@as(u32, 0x22222222), summary.unknown.media_ssrc);
    try std.testing.expectEqualSlices(u8, "opaque!!", summary.unknown.payload);
    try std.testing.expectEqual(@as(usize, 12), summary.unknown.header.header_span.end);
    try std.testing.expectEqual(@as(usize, 12), summary.unknown.header.fci_span.start);
    try std.testing.expectEqual(@as(usize, 20), summary.unknown.header.fci_span.end);
}

test "RTCP Generic NACK expands BLP packet IDs" {
    const allocator = std.testing.allocator;
    const fcis = [_]NackFci{
        .{ .packet_id = 100, .bitmask = 0b101 },
        .{ .packet_id = 200, .bitmask = 0 },
    };
    const wire = try encodeNack(allocator, 1, 2, &fcis);
    defer allocator.free(wire);
    var details = try decodeNack(allocator, wire);
    defer details.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 4), details.packet_ids.len);
    try std.testing.expectEqualSlices(u16, &.{ 100, 101, 103, 200 }, details.packet_ids);
}

test "RTCP REMB encodes bitrate and media SSRCs" {
    const allocator = std.testing.allocator;
    const ssrcs = [_]u32{ 1, 2, 3 };
    const wire = try encodeRemb(allocator, 9, 1_000_000, &ssrcs);
    defer allocator.free(wire);
    const parsed = try parse(wire);
    try std.testing.expectEqual(@as(usize, 3), parsed.remb.ssrc_count);
    try std.testing.expectEqual(@as(u32, 1_000_000), parsed.remb.bitrate);
    try std.testing.expectEqual(@as(u32, 9), parsed.remb.sender_ssrc);
}

test "RTCP FIR encodes target SSRC and request sequence" {
    const allocator = std.testing.allocator;
    const wire = try encodeFir(allocator, 10, 20, 3);
    defer allocator.free(wire);
    const parsed = try parse(wire);
    try std.testing.expectEqual(@as(usize, 1), parsed.fir.fci_count);
    try std.testing.expectEqual(@as(u32, 10), parsed.fir.sender_ssrc);
    try std.testing.expectEqual(@as(u8, 3), wire[16]);
    try std.testing.expectEqual(@as(u32, 20), std.mem.readInt(u32, wire[12..16], .big));
}
