//! Sans-I/O RFC 8888 RTP Congestion Control Feedback (CCFB) codec.

const std = @import("std");
const span_mod = @import("span.zig");
const schedule = @import("rtcp_schedule.zig");

pub const Span = span_mod.Span;
pub const Error = error{
    ProtocolViolation,
    PacketTooLarge,
    Truncated,
    OutOfMemory,
};

pub const rtpfb: u8 = 205;
pub const fmt: u5 = 11;
pub const max_reports_per_ssrc: usize = 16_384;
pub const max_blocks: usize = (65_536 * 4) / 8;
pub const max_packet_bytes: usize = 65_536 * 4;
pub const ato_units_per_second: u64 = 1_024;
pub const ato_max_exact: u13 = 0x1ffd;
pub const ato_over_range: u13 = 0x1ffe;
pub const ato_unavailable: u13 = 0x1fff;

pub const Header = struct {
    fmt: u5,
    packet_type: u8,
    length: u16,
};

pub const Metric = struct {
    received: bool,
    ecn: u2 = 0,
    ato: u13 = 0,

    pub fn receivedPacket(ecn: u2, ato: u13) Metric {
        return .{
            .received = true,
            .ecn = ecn,
            .ato = ato,
        };
    }

    pub fn notReceived() Metric {
        return .{ .received = false };
    }

    pub fn fromRaw(raw: u16) Metric {
        if ((raw & 0x8000) == 0) return .notReceived();
        return .{
            .received = true,
            .ecn = @truncate((raw >> 13) & 0x03),
            .ato = @truncate(raw & 0x1fff),
        };
    }

    pub fn toRaw(self: Metric) u16 {
        if (!self.received) return 0;
        return 0x8000 |
            (@as(u16, self.ecn) << 13) |
            @as(u16, self.ato);
    }

    pub fn isAtoOverRange(self: Metric) bool {
        return self.received and self.ato == ato_over_range;
    }

    pub fn isAtoUnavailable(self: Metric) bool {
        return self.received and self.ato == ato_unavailable;
    }
};

pub const Block = struct {
    media_ssrc: u32,
    begin_sequence: u16,
    metrics: []Metric,
    span: Span,
    metrics_span: Span,
    padding_span: Span,
};

pub const OutboundBlock = struct {
    media_ssrc: u32,
    begin_sequence: u16,
    metrics: []const Metric,
};

pub const Packet = struct {
    header: Header,
    sender_ssrc: u32,
    report_timestamp: u32,
    blocks: []Block,
    raw: []const u8,
    header_span: Span,
    sender_ssrc_span: Span,
    report_timestamp_span: Span,
    padding_span: Span,

    pub fn deinit(self: *Packet, allocator: std.mem.Allocator) void {
        for (self.blocks) |block| allocator.free(block.metrics);
        allocator.free(self.blocks);
        self.* = undefined;
    }

    pub fn packetBytes(self: *const Packet) []const u8 {
        return self.raw;
    }
};

pub fn encode(
    allocator: std.mem.Allocator,
    sender_ssrc: u32,
    report_timestamp: u32,
    blocks: []const OutboundBlock,
) Error![]u8 {
    if (blocks.len > max_blocks) return error.PacketTooLarge;
    var total_len: usize = 12;
    for (blocks) |block| {
        if (block.metrics.len > max_reports_per_ssrc) {
            return error.PacketTooLarge;
        }
        const metric_bytes = ((block.metrics.len + 1) / 2) * 4;
        const block_bytes = 8 + metric_bytes;
        if (block_bytes > max_packet_bytes - total_len) {
            return error.PacketTooLarge;
        }
        total_len += block_bytes;
    }

    const output = try allocator.alloc(u8, total_len);
    errdefer allocator.free(output);
    @memset(output, 0);
    output[0] = 0x80 | @as(u8, fmt);
    output[1] = rtpfb;
    std.mem.writeInt(
        u16,
        output[2..4],
        @intCast(total_len / 4 - 1),
        .big,
    );
    std.mem.writeInt(u32, output[4..8], sender_ssrc, .big);

    var cursor: usize = 8;
    for (blocks) |block| {
        std.mem.writeInt(u32, output[cursor..][0..4], block.media_ssrc, .big);
        std.mem.writeInt(
            u16,
            output[cursor + 4 ..][0..2],
            block.begin_sequence,
            .big,
        );
        std.mem.writeInt(
            u16,
            output[cursor + 6 ..][0..2],
            @intCast(block.metrics.len),
            .big,
        );
        cursor += 8;
        for (block.metrics, 0..) |metric, index| {
            if (!metric.received) continue;
            std.mem.writeInt(
                u16,
                output[cursor + index * 2 ..][0..2],
                metric.toRaw(),
                .big,
            );
        }
        cursor += ((block.metrics.len + 1) / 2) * 4;
    }
    std.mem.writeInt(u32, output[cursor..][0..4], report_timestamp, .big);
    cursor += 4;
    if (cursor != total_len) return error.ProtocolViolation;
    return output;
}

pub fn parse(allocator: std.mem.Allocator, input: []const u8) Error!Packet {
    if (input.len < 12) return error.Truncated;
    if (input.len % 4 != 0) return error.ProtocolViolation;
    if (input.len > max_packet_bytes) return error.PacketTooLarge;
    if ((input[0] >> 6) != 2) return error.ProtocolViolation;
    const fmt_bits: u5 = @truncate(input[0] & 0x1f);
    const packet_type = input[1];
    if (fmt_bits != fmt or packet_type != rtpfb) {
        return error.ProtocolViolation;
    }
    const length = std.mem.readInt(u16, input[2..4], .big);
    const declared_len = (@as(usize, length) + 1) * 4;
    if (declared_len > input.len) return error.Truncated;
    if (declared_len < input.len) return error.ProtocolViolation;

    var content_end = input.len;
    var padding_span = Span.emptyAt(input.len);
    if ((input[0] & 0x20) != 0) {
        const padding_count: usize = input[input.len - 1];
        if (padding_count == 0 or padding_count > input.len - 12) {
            return error.ProtocolViolation;
        }
        const padding_start = input.len - padding_count;
        for (input[padding_start .. input.len - 1]) |byte| {
            if (byte != 0) return error.ProtocolViolation;
        }
        content_end = padding_start;
        if (content_end < 12 or content_end % 4 != 0) {
            return error.ProtocolViolation;
        }
        padding_span = .{
            .start = padding_start,
            .end = input.len,
        };
    }

    const timestamp_offset = content_end - 4;
    var blocks: std.ArrayListUnmanaged(Block) = .empty;
    errdefer {
        for (blocks.items) |block| allocator.free(block.metrics);
        blocks.deinit(allocator);
    }

    var cursor: usize = 8;
    while (cursor < timestamp_offset) {
        if (blocks.items.len >= max_blocks) return error.PacketTooLarge;
        if (timestamp_offset - cursor < 8) return error.ProtocolViolation;
        const block_start = cursor;
        const media_ssrc = std.mem.readInt(u32, input[cursor..][0..4], .big);
        const begin_sequence = std.mem.readInt(
            u16,
            input[cursor + 4 ..][0..2],
            .big,
        );
        const num_reports: usize = std.mem.readInt(
            u16,
            input[cursor + 6 ..][0..2],
            .big,
        );
        if (num_reports > max_reports_per_ssrc) return error.PacketTooLarge;
        const metrics_offset = cursor + 8;
        const metric_bytes = ((num_reports + 1) / 2) * 4;
        if (metric_bytes > timestamp_offset - metrics_offset) {
            return error.ProtocolViolation;
        }
        const metrics_end = metrics_offset + metric_bytes;
        const actual_metric_bytes = num_reports * 2;
        if ((num_reports & 1) != 0) {
            const padding_offset = metrics_offset + actual_metric_bytes;
            if (input[padding_offset] != 0 or input[padding_offset + 1] != 0) {
                return error.ProtocolViolation;
            }
        }

        const metrics = try allocator.alloc(Metric, num_reports);
        errdefer allocator.free(metrics);
        for (0..num_reports) |index| {
            const raw = std.mem.readInt(
                u16,
                input[metrics_offset + index * 2 ..][0..2],
                .big,
            );
            metrics[index] = Metric.fromRaw(raw);
        }
        try blocks.append(allocator, .{
            .media_ssrc = media_ssrc,
            .begin_sequence = begin_sequence,
            .metrics = metrics,
            .span = .{ .start = block_start, .end = metrics_end },
            .metrics_span = .{
                .start = metrics_offset,
                .end = metrics_offset + actual_metric_bytes,
            },
            .padding_span = .{
                .start = metrics_offset + actual_metric_bytes,
                .end = metrics_end,
            },
        });
        cursor = metrics_end;
    }

    const owned_blocks = try blocks.toOwnedSlice(allocator);
    return .{
        .header = .{
            .fmt = fmt_bits,
            .packet_type = packet_type,
            .length = length,
        },
        .sender_ssrc = std.mem.readInt(u32, input[4..8], .big),
        .report_timestamp = std.mem.readInt(
            u32,
            input[timestamp_offset..][0..4],
            .big,
        ),
        .blocks = owned_blocks,
        .raw = input,
        .header_span = .{ .start = 0, .end = 8 },
        .sender_ssrc_span = .{ .start = 4, .end = 8 },
        .report_timestamp_span = .{
            .start = timestamp_offset,
            .end = content_end,
        },
        .padding_span = padding_span,
    };
}

pub fn arrivalTimeOffsetFromNanoseconds(offset_ns: ?u64) u13 {
    const nanoseconds = offset_ns orelse return ato_unavailable;
    const scaled = @as(u128, nanoseconds) * ato_units_per_second;
    const limit = @as(u128, ato_max_exact) * std.time.ns_per_s;
    if (scaled > limit) return ato_over_range;
    return @intCast(scaled / std.time.ns_per_s);
}

pub fn arrivalTimeOffsetFromNtp32(
    report_timestamp: u32,
    arrival_timestamp: u32,
) u13 {
    const delta_unsigned = report_timestamp -% arrival_timestamp;
    const delta_signed: i32 = @bitCast(delta_unsigned);
    if (delta_signed < 0) return ato_unavailable;
    const delta: u32 = @intCast(delta_signed);
    const exact_limit: u64 = @as(u64, ato_max_exact) * 64;
    if (delta > exact_limit) return ato_over_range;
    return @intCast(delta >> 6);
}

pub fn reportTimestampFromNtp(ntp: schedule.NtpTimestamp) u32 {
    return (@as(u32, ntp.seconds & 0xffff) << 16) | (ntp.fraction >> 16);
}

pub fn reportTimestampFromUnixNanoseconds(unix_ns: u64) u32 {
    return reportTimestampFromNtp(
        schedule.NtpTimestamp.fromUnixNanoseconds(unix_ns).timestamp,
    );
}

test "RFC 8888 CCFB matches the wire layout" {
    const allocator = std.testing.allocator;
    const first_metrics = [_]Metric{
        Metric.receivedPacket(2, 512),
        Metric.notReceived(),
    };
    const second_metrics = [_]Metric{
        Metric.receivedPacket(0, ato_over_range),
    };
    const blocks = [_]OutboundBlock{
        .{
            .media_ssrc = 0x55667788,
            .begin_sequence = 0xfffe,
            .metrics = &first_metrics,
        },
        .{
            .media_ssrc = 0xaabbccdd,
            .begin_sequence = 1_000,
            .metrics = &second_metrics,
        },
    };
    const wire = try encode(allocator, 0x01020304, 0x11223344, &blocks);
    defer allocator.free(wire);
    const expected = [_]u8{
        0x8b, 0xcd, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04,
        0x55, 0x66, 0x77, 0x88, 0xff, 0xfe, 0x00, 0x02,
        0xc2, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd,
        0x03, 0xe8, 0x00, 0x01, 0x9f, 0xfe, 0x00, 0x00,
        0x11, 0x22, 0x33, 0x44,
    };
    try std.testing.expectEqualSlices(u8, &expected, wire);

    var parsed = try parse(allocator, wire);
    defer parsed.deinit(allocator);
    try std.testing.expectEqual(@as(u5, 11), parsed.header.fmt);
    try std.testing.expectEqual(@as(u8, rtpfb), parsed.header.packet_type);
    try std.testing.expectEqual(@as(u16, 8), parsed.header.length);
    try std.testing.expectEqual(@as(u32, 0x01020304), parsed.sender_ssrc);
    try std.testing.expectEqual(@as(u32, 0x11223344), parsed.report_timestamp);
    try std.testing.expectEqual(@as(usize, 2), parsed.blocks.len);
    try std.testing.expectEqual(@as(u32, 0x55667788), parsed.blocks[0].media_ssrc);
    try std.testing.expectEqual(@as(u16, 0xfffe), parsed.blocks[0].begin_sequence);
    try std.testing.expectEqual(@as(usize, 2), parsed.blocks[0].metrics.len);
    try std.testing.expect(parsed.blocks[0].metrics[0].received);
    try std.testing.expectEqual(@as(u2, 2), parsed.blocks[0].metrics[0].ecn);
    try std.testing.expectEqual(@as(u13, 512), parsed.blocks[0].metrics[0].ato);
    try std.testing.expect(!parsed.blocks[0].metrics[1].received);
    try std.testing.expectEqual(@as(usize, 0), parsed.blocks[0].padding_span.len());
    try std.testing.expectEqual(@as(usize, 2), parsed.blocks[1].padding_span.len());
    try std.testing.expectEqualSlices(u8, &expected, parsed.packetBytes());
    try std.testing.expectEqual(@as(usize, 8), parsed.header_span.len());
    try std.testing.expectEqual(@as(usize, 4), parsed.report_timestamp_span.len());
}

test "RFC 8888 CCFB handles empty blocks and zero-report blocks" {
    const allocator = std.testing.allocator;
    const empty_wire = try encode(allocator, 1, 2, &.{});
    defer allocator.free(empty_wire);
    var empty = try parse(allocator, empty_wire);
    defer empty.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), empty.blocks.len);

    const zero_block = [_]OutboundBlock{.{
        .media_ssrc = 3,
        .begin_sequence = 65_535,
        .metrics = &.{},
    }};
    const block_wire = try encode(allocator, 1, 2, &zero_block);
    defer allocator.free(block_wire);
    var parsed = try parse(allocator, block_wire);
    defer parsed.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), parsed.blocks.len);
    try std.testing.expectEqual(@as(usize, 0), parsed.blocks[0].metrics.len);
    try std.testing.expectEqual(@as(u32, 3), parsed.blocks[0].media_ssrc);
    try std.testing.expectEqual(@as(u16, 65_535), parsed.blocks[0].begin_sequence);
}

test "RFC 8888 CCFB metric and ATO helpers enforce boundary values" {
    try std.testing.expectEqual(@as(u16, 0), Metric.notReceived().toRaw());
    try std.testing.expectEqual(@as(u16, 0), Metric.fromRaw(0x7fff).toRaw());
    try std.testing.expectEqual(@as(u16, 0xfffd), Metric.receivedPacket(
        3,
        ato_max_exact,
    ).toRaw());
    try std.testing.expect(Metric.receivedPacket(0, ato_over_range).isAtoOverRange());
    try std.testing.expect(Metric.receivedPacket(0, ato_unavailable).isAtoUnavailable());

    try std.testing.expectEqual(ato_unavailable, arrivalTimeOffsetFromNanoseconds(null));
    try std.testing.expectEqual(@as(u13, 0), arrivalTimeOffsetFromNanoseconds(0));
    try std.testing.expectEqual(
        @as(u13, 524),
        arrivalTimeOffsetFromNanoseconds(512 * std.time.ns_per_ms),
    );
    const last_exact_ns: u64 = @as(u64, ato_max_exact) *
        std.time.ns_per_s / 1_024;
    try std.testing.expectEqual(
        @as(u13, ato_max_exact - 1),
        arrivalTimeOffsetFromNanoseconds(last_exact_ns),
    );
    try std.testing.expectEqual(
        ato_over_range,
        arrivalTimeOffsetFromNanoseconds(last_exact_ns + 1),
    );

    try std.testing.expectEqual(
        @as(u13, 1_024),
        arrivalTimeOffsetFromNtp32(0x00010000, 0),
    );
    try std.testing.expectEqual(
        @as(u13, 0),
        arrivalTimeOffsetFromNtp32(0x00000020, 0),
    );
    try std.testing.expectEqual(
        ato_unavailable,
        arrivalTimeOffsetFromNtp32(0, 1),
    );
    try std.testing.expectEqual(
        ato_over_range,
        arrivalTimeOffsetFromNtp32(@as(u32, ato_max_exact) * 64 + 1, 0),
    );
    try std.testing.expectEqual(
        @as(u13, 0),
        arrivalTimeOffsetFromNtp32(0x00000010, 0xfffffff0),
    );

    const ntp = schedule.NtpTimestamp{
        .seconds = 0x12345678,
        .fraction = 0x9abcdef0,
    };
    try std.testing.expectEqual(@as(u32, 0x56789abc), reportTimestampFromNtp(ntp));
    try std.testing.expectEqual(
        @as(u32, 0x6f800000),
        reportTimestampFromUnixNanoseconds(1_700_000_000 * std.time.ns_per_s),
    );
}

test "RFC 8888 CCFB parses RTCP padding and rejects malformed packets" {
    const allocator = std.testing.allocator;
    const metrics = [_]Metric{Metric.receivedPacket(1, 10)};
    const blocks = [_]OutboundBlock{.{
        .media_ssrc = 2,
        .begin_sequence = 3,
        .metrics = &metrics,
    }};
    const base = try encode(allocator, 1, 0x11223344, &blocks);
    defer allocator.free(base);

    const padded = try allocator.alloc(u8, base.len + 4);
    defer allocator.free(padded);
    @memcpy(padded[0..base.len], base);
    padded[0] |= 0x20;
    std.mem.writeInt(u16, padded[2..4], @intCast(padded.len / 4 - 1), .big);
    @memset(padded[base.len..], 0);
    padded[padded.len - 1] = 4;
    var parsed_padded = try parse(allocator, padded);
    defer parsed_padded.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 4), parsed_padded.padding_span.len());
    try std.testing.expectEqual(@as(u32, 0x11223344), parsed_padded.report_timestamp);

    var bad_rtcp_padding = try allocator.dupe(u8, padded);
    defer allocator.free(bad_rtcp_padding);
    bad_rtcp_padding[base.len] = 1;
    try std.testing.expectError(
        error.ProtocolViolation,
        parse(allocator, bad_rtcp_padding),
    );
    var zero_padding_count = try allocator.dupe(u8, padded);
    defer allocator.free(zero_padding_count);
    zero_padding_count[zero_padding_count.len - 1] = 0;
    try std.testing.expectError(
        error.ProtocolViolation,
        parse(allocator, zero_padding_count),
    );

    var bad_halfword_padding = try allocator.dupe(u8, base);
    defer allocator.free(bad_halfword_padding);
    const last_metric_offset = bad_halfword_padding.len - 8;
    bad_halfword_padding[last_metric_offset + 2] = 1;
    try std.testing.expectError(
        error.ProtocolViolation,
        parse(allocator, bad_halfword_padding),
    );

    try std.testing.expectError(error.Truncated, parse(allocator, base[0..8]));
    var bad_header = try allocator.dupe(u8, base);
    defer allocator.free(bad_header);
    bad_header[0] = 0x8a;
    try std.testing.expectError(error.ProtocolViolation, parse(allocator, bad_header));
    bad_header[0] = 0x8b;
    bad_header[1] = 206;
    try std.testing.expectError(error.ProtocolViolation, parse(allocator, bad_header));

    var truncated = try allocator.dupe(u8, base);
    defer allocator.free(truncated);
    std.mem.writeInt(
        u16,
        truncated[2..4],
        @intCast(truncated.len / 4 - 2),
        .big,
    );
    try std.testing.expectError(error.ProtocolViolation, parse(allocator, truncated));

    var over_limit = try allocator.dupe(u8, base);
    defer allocator.free(over_limit);
    std.mem.writeInt(u16, over_limit[14..16], @intCast(max_reports_per_ssrc + 1), .big);
    try std.testing.expectError(error.PacketTooLarge, parse(allocator, over_limit));
}

test "RFC 8888 CCFB rejects oversized metric arrays" {
    const allocator = std.testing.allocator;
    const metrics = try allocator.alloc(Metric, max_reports_per_ssrc + 1);
    defer allocator.free(metrics);
    @memset(metrics, Metric.notReceived());
    const blocks = [_]OutboundBlock{.{
        .media_ssrc = 1,
        .begin_sequence = 2,
        .metrics = metrics,
    }};
    try std.testing.expectError(error.PacketTooLarge, encode(allocator, 3, 4, &blocks));
}

test "RFC 8888 CCFB survives deterministic mutations" {
    const allocator = std.testing.allocator;
    const metrics = [_]Metric{
        Metric.receivedPacket(2, 512),
        Metric.notReceived(),
        Metric.receivedPacket(1, ato_unavailable),
    };
    const blocks = [_]OutboundBlock{.{
        .media_ssrc = 0x12345678,
        .begin_sequence = 100,
        .metrics = &metrics,
    }};
    const wire = try encode(allocator, 1, 2, &blocks);
    defer allocator.free(wire);
    var mutated: [64]u8 = @splat(0);
    var index: usize = 0;
    while (index < wire.len) : (index += 1) {
        @memcpy(mutated[0..wire.len], wire);
        mutated[index] ^= 0x01;
        if (parse(allocator, mutated[0..wire.len])) |value| {
            var parsed = value;
            parsed.deinit(allocator);
        } else |_| {}
    }
}
