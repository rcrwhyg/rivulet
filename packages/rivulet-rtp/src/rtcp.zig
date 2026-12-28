//! Sans-I/O RFC 3550 RTCP compound packet codec. The module parses borrowed
//! datagrams into owned packet lists and encodes owned wire buffers without
//! owning sockets, timers or SRTP/SRTCP protection.

const std = @import("std");
const span_mod = @import("span.zig");

pub const feedback = @import("rtcp_feedback.zig");
pub const twcc = @import("rtcp_twcc.zig");
pub const ccfb = @import("rtcp_ccfb.zig");
pub const Span = span_mod.Span;

comptime {
    _ = feedback;
    _ = twcc;
    _ = ccfb;
}

pub const RtcpError = error{
    ProtocolViolation,
    UnsupportedVersion,
    UnsupportedPacketType,
    Truncated,
    OutOfMemory,
};

pub const Error = RtcpError;

pub const max_packet_words: usize = 65_536;
pub const max_application_payload: usize = max_packet_words * 4 - 12;

pub const PacketType = enum(u8) {
    sender_report = 200,
    receiver_report = 201,
    source_description = 202,
    bye = 203,
    application = 204,

    pub fn fromRaw(raw: u8) ?PacketType {
        return std.enums.fromInt(PacketType, raw);
    }
};

pub const Report = struct {
    source_ssrc: u32,
    fraction_lost: u8,
    total_lost: u32,
    highest_sequence: u32,
    jitter: u32,
    last_sender_report: u32,
    delay_since_sender_report: u32,
};

pub const SenderReport = struct {
    sender_ssrc: u32,
    ntp_msb: u32,
    ntp_lsb: u32,
    rtp_timestamp: u32,
    packet_count: u32,
    octet_count: u32,
    reports: []const Report,
};

pub const ReceiverReport = struct {
    sender_ssrc: u32,
    reports: []const Report,
};

pub const SourceDescription = struct {
    source_ssrc: u32,
    chunks: []const Chunk,

    pub const Chunk = struct {
        source_ssrc: u32,
        items: []const Item,

        pub const Item = struct {
            type: u8,
            text: []const u8,
        };
    };
};

pub const Bye = struct {
    sources: []const u32,
    reason: []const u8,
};

pub const Application = struct {
    source_ssrc: u32,
    name: [4]u8,
    payload: []const u8,
};

pub const UnknownPacket = struct {
    packet_type: u8,
    raw: []const u8,
};

pub const Packet = union(enum) {
    sender_report: SenderReport,
    receiver_report: ReceiverReport,
    source_description: SourceDescription,
    bye: Bye,
    application: Application,
    unknown: UnknownPacket,
};

pub const Framing = enum {
    /// Parse one or more structurally valid RTCP packets without extra framing
    /// assumptions.
    any,
    /// Require an initial SR or RR and an SDES packet containing CNAME.
    rfc3550_compound,
    /// Accept reduced-size RTCP. The caller must ensure AVPF/SAVPF Early or
    /// Immediate Feedback mode and a prior compound RTCP transmission.
    rfc5506_reduced_size,
};

pub const ParseOptions = struct {
    framing: Framing = .any,
};

pub const Compound = struct {
    packets: []Packet,
    spans: []Span,
    raw: []const u8,

    pub fn deinit(self: *Compound, allocator: std.mem.Allocator) void {
        for (self.packets) |packet| freePacket(allocator, packet);
        allocator.free(self.packets);
        allocator.free(self.spans);
        self.* = undefined;
    }

    pub fn packetBytes(self: *const Compound, index: usize) ?[]const u8 {
        if (index >= self.spans.len) return null;
        const span = self.spans[index];
        return self.raw[span.start..span.end];
    }
};

pub const Outbound = union(enum) {
    sender_report: SenderReport,
    receiver_report: ReceiverReport,
    source_description: SourceDescription,
    bye: Bye,
    application: Application,
    raw: []const u8,
};

fn freePacket(allocator: std.mem.Allocator, packet: Packet) void {
    switch (packet) {
        .sender_report => |report| allocator.free(report.reports),
        .receiver_report => |report| allocator.free(report.reports),
        .source_description => |description| {
            for (description.chunks) |chunk| allocator.free(chunk.items);
            allocator.free(description.chunks);
        },
        .bye => |bye| allocator.free(bye.sources),
        .application => {},
        .unknown => {},
    }
}

pub fn parseCompound(
    allocator: std.mem.Allocator,
    input: []const u8,
) (RtcpError || std.mem.Allocator.Error)!Compound {
    return parseCompoundWithOptions(allocator, input, .{});
}

pub fn parseCompoundWithOptions(
    allocator: std.mem.Allocator,
    input: []const u8,
    options: ParseOptions,
) (RtcpError || std.mem.Allocator.Error)!Compound {
    var packets: std.ArrayListUnmanaged(Packet) = .empty;
    var spans: std.ArrayListUnmanaged(Span) = .empty;
    errdefer {
        for (packets.items) |packet| freePacket(allocator, packet);
        packets.deinit(allocator);
        spans.deinit(allocator);
    }
    var cursor: usize = 0;
    while (cursor < input.len) {
        if (input.len - cursor < 4) return error.Truncated;
        const first = input[cursor];
        if ((first >> 6) != 2) return error.UnsupportedVersion;
        const count: usize = first & 0x1f;
        const raw_type = input[cursor + 1];
        const words: usize = (@as(usize, input[cursor + 2]) << 8) |
            input[cursor + 3];
        const total_len = (words + 1) * 4;
        if (input.len - cursor < total_len) return error.Truncated;
        const body_start = cursor + 4;
        const body = input[body_start..][0 .. total_len - 4];
        const packet_bytes = input[cursor..][0..total_len];

        const packet: Packet = if (PacketType.fromRaw(raw_type)) |kind| switch (kind) {
            .sender_report => .{ .sender_report = try parseSenderReport(
                allocator,
                body,
                count,
            ) },
            .receiver_report => .{ .receiver_report = try parseReceiverReport(
                allocator,
                body,
                count,
            ) },
            .source_description => .{ .source_description = try parseSourceDescription(
                allocator,
                packet_bytes,
            ) },
            .bye => .{ .bye = try parseBye(allocator, body, count) },
            .application => .{ .application = try parseApplication(body) },
        } else .{ .unknown = .{
            .packet_type = raw_type,
            .raw = packet_bytes,
        } };
        errdefer freePacket(allocator, packet);
        try spans.append(allocator, .{
            .start = cursor,
            .end = cursor + total_len,
        });
        try packets.append(allocator, packet);
        cursor += total_len;
    }
    if (packets.items.len == 0) return error.ProtocolViolation;
    try validateFraming(options.framing, packets.items);
    const owned_spans = try spans.toOwnedSlice(allocator);
    errdefer allocator.free(owned_spans);
    const owned_packets = try packets.toOwnedSlice(allocator);
    return .{
        .packets = owned_packets,
        .spans = owned_spans,
        .raw = input,
    };
}

fn validateFraming(
    framing: Framing,
    packets: []const Packet,
) RtcpError!void {
    switch (framing) {
        .any, .rfc5506_reduced_size => {},
        .rfc3550_compound => {
            if (packets.len < 2) return error.ProtocolViolation;
            switch (packets[0]) {
                .sender_report, .receiver_report => {},
                else => return error.ProtocolViolation,
            }
            var has_cname = false;
            for (packets) |packet| {
                switch (packet) {
                    .source_description => |description| {
                        if (sourceDescriptionHasCname(description)) {
                            has_cname = true;
                        }
                    },
                    else => {},
                }
                if (has_cname) break;
            }
            if (!has_cname) return error.ProtocolViolation;
        },
    }
}

fn sourceDescriptionHasCname(
    description: SourceDescription,
) bool {
    for (description.chunks) |chunk| {
        for (chunk.items) |item| {
            if (item.type == 1) return true;
        }
    }
    return false;
}

fn parseReports(
    allocator: std.mem.Allocator,
    body: []const u8,
    count: usize,
    offset: usize,
) (RtcpError || std.mem.Allocator.Error)![]const Report {
    const required = count * 24;
    if (body.len - offset < required) return error.Truncated;
    const reports = try allocator.alloc(Report, count);
    errdefer allocator.free(reports);
    for (reports, 0..) |*report, index| {
        const bytes = body[offset + index * 24 ..][0..24];
        report.* = .{
            .source_ssrc = std.mem.readInt(u32, bytes[0..4], .big),
            .fraction_lost = bytes[4],
            .total_lost = (@as(u32, bytes[5]) << 16) |
                (@as(u32, bytes[6]) << 8) | bytes[7],
            .highest_sequence = std.mem.readInt(u32, bytes[8..12], .big),
            .jitter = std.mem.readInt(u32, bytes[12..16], .big),
            .last_sender_report = std.mem.readInt(u32, bytes[16..20], .big),
            .delay_since_sender_report = std.mem.readInt(
                u32,
                bytes[20..24],
                .big,
            ),
        };
    }
    return reports;
}

fn parseSenderReport(
    allocator: std.mem.Allocator,
    body: []const u8,
    count: usize,
) (RtcpError || std.mem.Allocator.Error)!SenderReport {
    if (body.len < 24) return error.Truncated;
    return .{
        .sender_ssrc = std.mem.readInt(u32, body[0..4], .big),
        .ntp_msb = std.mem.readInt(u32, body[4..8], .big),
        .ntp_lsb = std.mem.readInt(u32, body[8..12], .big),
        .rtp_timestamp = std.mem.readInt(u32, body[12..16], .big),
        .packet_count = std.mem.readInt(u32, body[16..20], .big),
        .octet_count = std.mem.readInt(u32, body[20..24], .big),
        .reports = try parseReports(allocator, body, count, 24),
    };
}

fn parseReceiverReport(
    allocator: std.mem.Allocator,
    body: []const u8,
    count: usize,
) (RtcpError || std.mem.Allocator.Error)!ReceiverReport {
    if (body.len < 4) return error.Truncated;
    return .{
        .sender_ssrc = std.mem.readInt(u32, body[0..4], .big),
        .reports = try parseReports(allocator, body, count, 4),
    };
}

fn parseSourceDescription(
    allocator: std.mem.Allocator,
    body: []const u8,
) (RtcpError || std.mem.Allocator.Error)!SourceDescription {
    if (body.len < 8) return error.Truncated;
    const count: usize = body[0] & 0x1f;
    if (count == 0) return error.ProtocolViolation;
    var chunks: std.ArrayListUnmanaged(SourceDescription.Chunk) = .empty;
    errdefer {
        for (chunks.items) |chunk| allocator.free(chunk.items);
        chunks.deinit(allocator);
    }
    var cursor: usize = 4;
    for (0..count) |_| {
        if (body.len < cursor + 4) return error.Truncated;
        const source_ssrc = std.mem.readInt(u32, body[cursor..][0..4], .big);
        cursor += 4;
        var items: std.ArrayListUnmanaged(SourceDescription.Chunk.Item) = .empty;
        errdefer items.deinit(allocator);
        while (true) {
            if (body.len <= cursor) return error.Truncated;
            const item_type = body[cursor];
            cursor += 1;
            if (item_type == 0) break;
            if (body.len <= cursor) return error.Truncated;
            const length: usize = body[cursor];
            cursor += 1;
            if (length == 0) return error.ProtocolViolation;
            if (body.len < cursor + length) return error.Truncated;
            try items.append(allocator, .{
                .type = item_type,
                .text = body[cursor..][0..length],
            });
            cursor += length;
        }
        cursor = std.mem.alignForward(usize, cursor, 4);
        if (cursor > body.len) return error.Truncated;
        const owned_items = try items.toOwnedSlice(allocator);
        errdefer allocator.free(owned_items);
        try chunks.append(allocator, .{
            .source_ssrc = source_ssrc,
            .items = owned_items,
        });
    }
    if (cursor != body.len) return error.ProtocolViolation;
    const owned_chunks = try chunks.toOwnedSlice(allocator);
    return .{
        .source_ssrc = if (owned_chunks.len == 0) 0 else owned_chunks[0].source_ssrc,
        .chunks = owned_chunks,
    };
}

fn parseBye(
    allocator: std.mem.Allocator,
    body: []const u8,
    count: usize,
) (RtcpError || std.mem.Allocator.Error)!Bye {
    if (count == 0) return error.ProtocolViolation;
    if (body.len < count * 4) return error.Truncated;
    var sources: std.ArrayListUnmanaged(u32) = .empty;
    errdefer sources.deinit(allocator);
    for (0..count) |index| {
        try sources.append(
            allocator,
            std.mem.readInt(u32, body[index * 4 ..][0..4], .big),
        );
    }
    var cursor = count * 4;
    var reason: []const u8 = &.{};
    if (cursor < body.len) {
        const length: usize = body[cursor];
        cursor += 1;
        if (body.len < cursor + length) return error.Truncated;
        reason = body[cursor..][0..length];
    }
    return .{
        .sources = try sources.toOwnedSlice(allocator),
        .reason = reason,
    };
}

fn parseApplication(body: []const u8) RtcpError!Application {
    if (body.len < 8) return error.Truncated;
    var packet: Application = .{
        .source_ssrc = std.mem.readInt(u32, body[0..4], .big),
        .name = undefined,
        .payload = body[8..],
    };
    @memcpy(&packet.name, body[4..8]);
    return packet;
}

pub fn encodeCompound(
    allocator: std.mem.Allocator,
    packets: []const Outbound,
) (RtcpError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    for (packets) |outbound| {
        switch (outbound) {
            .sender_report => |report| {
                if (report.reports.len > 31) return error.ProtocolViolation;
                const words = 7 + report.reports.len * 6;
                try writeHeader(
                    writer,
                    report.reports.len,
                    .sender_report,
                    words - 1,
                );
                try writeReportHeader(
                    writer,
                    report.sender_ssrc,
                    report.ntp_msb,
                    report.ntp_lsb,
                    report.rtp_timestamp,
                    report.packet_count,
                    report.octet_count,
                );
                for (report.reports) |entry| try writeReport(writer, entry);
            },
            .receiver_report => |report| {
                if (report.reports.len > 31) return error.ProtocolViolation;
                const words = 2 + report.reports.len * 6;
                try writeHeader(
                    writer,
                    report.reports.len,
                    .receiver_report,
                    words - 1,
                );
                try writeU32(writer, report.sender_ssrc);
                for (report.reports) |entry| try writeReport(writer, entry);
            },
            .source_description => |description| {
                if (description.chunks.len == 0 or
                    description.chunks.len > 31)
                {
                    return error.ProtocolViolation;
                }
                var body: std.ArrayListUnmanaged(u8) = .empty;
                defer body.deinit(allocator);
                for (description.chunks) |chunk| {
                    try appendU32(allocator, &body, chunk.source_ssrc);
                    for (chunk.items) |item| {
                        if (item.type == 0 or item.text.len == 0 or
                            item.text.len > 255)
                        {
                            return error.ProtocolViolation;
                        }
                        try body.append(allocator, item.type);
                        try body.append(allocator, @intCast(item.text.len));
                        try body.appendSlice(allocator, item.text);
                    }
                    try body.append(allocator, 0);
                    while (body.items.len % 4 != 0) {
                        try body.append(allocator, 0);
                    }
                }
                if (body.items.len / 4 > std.math.maxInt(u16)) {
                    return error.ProtocolViolation;
                }
                try writeHeader(
                    writer,
                    description.chunks.len,
                    .source_description,
                    body.items.len / 4,
                );
                try writer.writeAll(body.items);
            },
            .bye => |bye| {
                if (bye.sources.len == 0 or bye.sources.len > 31 or
                    bye.reason.len > 255)
                {
                    return error.ProtocolViolation;
                }
                var body: std.ArrayListUnmanaged(u8) = .empty;
                defer body.deinit(allocator);
                for (bye.sources) |source| {
                    try appendU32(allocator, &body, source);
                }
                try body.append(allocator, @intCast(bye.reason.len));
                try body.appendSlice(allocator, bye.reason);
                while (body.items.len % 4 != 0) {
                    try body.append(allocator, 0);
                }
                if (body.items.len / 4 > std.math.maxInt(u16)) {
                    return error.ProtocolViolation;
                }
                try writeHeader(
                    writer,
                    bye.sources.len,
                    .bye,
                    body.items.len / 4,
                );
                try writer.writeAll(body.items);
            },
            .application => |application| {
                if (application.payload.len % 4 != 0 or
                    application.payload.len > max_application_payload)
                {
                    return error.ProtocolViolation;
                }
                try writeHeader(
                    writer,
                    0,
                    .application,
                    (8 + application.payload.len) / 4,
                );
                try writeU32(writer, application.source_ssrc);
                try writer.writeAll(&application.name);
                try writer.writeAll(application.payload);
            },
            .raw => |raw| {
                try validateRawPacket(raw);
                try writer.writeAll(raw);
            },
        }
    }
    return output.toOwnedSlice();
}

fn validateRawPacket(raw: []const u8) RtcpError!void {
    if (raw.len < 4) return error.Truncated;
    if (raw.len % 4 != 0) return error.ProtocolViolation;
    if ((raw[0] >> 6) != 2) return error.UnsupportedVersion;
    const words = std.mem.readInt(u16, raw[2..4], .big);
    const declared_len = (@as(usize, words) + 1) * 4;
    if (declared_len > raw.len) return error.Truncated;
    if (declared_len < raw.len) return error.ProtocolViolation;
}

fn writeHeader(
    writer: *std.Io.Writer,
    count: usize,
    packet_type: PacketType,
    words_minus_one: usize,
) (RtcpError || std.mem.Allocator.Error || error{WriteFailed})!void {
    if (count > 31 or words_minus_one > std.math.maxInt(u16)) {
        return error.ProtocolViolation;
    }
    try writer.writeAll(&.{
        0x80 | @as(u8, @intCast(count)),
        @backingInt(packet_type),
        @truncate(words_minus_one >> 8),
        @truncate(words_minus_one),
    });
}

fn writeU32(
    writer: *std.Io.Writer,
    value: u32,
) (std.mem.Allocator.Error || error{WriteFailed})!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    try writer.writeAll(&bytes);
}

fn appendU32(
    allocator: std.mem.Allocator,
    output: *std.ArrayListUnmanaged(u8),
    value: u32,
) std.mem.Allocator.Error!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    try output.appendSlice(allocator, &bytes);
}

fn writeReport(
    writer: *std.Io.Writer,
    report: Report,
) (std.mem.Allocator.Error || error{WriteFailed})!void {
    try writeU32(writer, report.source_ssrc);
    const lost: u32 = report.total_lost & 0x00ffffff;
    try writer.writeAll(&.{
        report.fraction_lost,
        @truncate(lost >> 16),
        @truncate(lost >> 8),
        @truncate(lost),
    });
    try writeU32(writer, report.highest_sequence);
    try writeU32(writer, report.jitter);
    try writeU32(writer, report.last_sender_report);
    try writeU32(writer, report.delay_since_sender_report);
}

fn writeReportHeader(
    writer: *std.Io.Writer,
    ssrc: u32,
    ntp_msb: u32,
    ntp_lsb: u32,
    rtp_timestamp: u32,
    packet_count: u32,
    octet_count: u32,
) (std.mem.Allocator.Error || error{WriteFailed})!void {
    try writeU32(writer, ssrc);
    try writeU32(writer, ntp_msb);
    try writeU32(writer, ntp_lsb);
    try writeU32(writer, rtp_timestamp);
    try writeU32(writer, packet_count);
    try writeU32(writer, octet_count);
}

test "RTCP RR matches RFC 3550 layout" {
    const reports = [_]Report{.{
        .source_ssrc = 0x22222222,
        .fraction_lost = 1,
        .total_lost = 2,
        .highest_sequence = 65535,
        .jitter = 10,
        .last_sender_report = 20,
        .delay_since_sender_report = 30,
    }};
    const expected = [_]u8{
        0x81, 0xc9, 0x00, 0x07,
        0x11, 0x11, 0x11, 0x11,
        0x22, 0x22, 0x22, 0x22,
        0x01, 0x00, 0x00, 0x02,
        0x00, 0x00, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x0a,
        0x00, 0x00, 0x00, 0x14,
        0x00, 0x00, 0x00, 0x1e,
    };
    const wire = try encodeCompound(std.testing.allocator, &.{
        .{ .receiver_report = .{
            .sender_ssrc = 0x11111111,
            .reports = &reports,
        } },
    });
    defer std.testing.allocator.free(wire);
    try std.testing.expectEqualSlices(u8, &expected, wire);

    var compound = try parseCompound(std.testing.allocator, wire);
    defer compound.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), compound.packets.len);
    const rr = compound.packets[0].receiver_report;
    try std.testing.expectEqual(@as(u32, 0x11111111), rr.sender_ssrc);
    try std.testing.expectEqual(@as(u32, 0x22222222), rr.reports[0].source_ssrc);
    try std.testing.expectEqual(@as(u32, 65535), rr.reports[0].highest_sequence);
    try std.testing.expectEqual(@as(u32, 30), rr.reports[0].delay_since_sender_report);
    try std.testing.expectEqualSlices(u8, &expected, compound.raw);
    try std.testing.expectEqualSlices(
        u8,
        &expected,
        compound.packetBytes(0).?,
    );
    try std.testing.expect(compound.packetBytes(1) == null);
}

test "RTCP SR, SDES, BYE and application round trip" {
    const reports = [_]Report{.{
        .source_ssrc = 0x22222222,
        .fraction_lost = 1,
        .total_lost = 2,
        .highest_sequence = 65535,
        .jitter = 10,
        .last_sender_report = 20,
        .delay_since_sender_report = 30,
    }};
    const wire = try encodeCompound(std.testing.allocator, &.{
        .{ .sender_report = .{
            .sender_ssrc = 0x11111111,
            .ntp_msb = 1,
            .ntp_lsb = 2,
            .rtp_timestamp = 90_000,
            .packet_count = 10,
            .octet_count = 1_000,
            .reports = &reports,
        } },
        .{ .source_description = .{
            .source_ssrc = 0x12345678,
            .chunks = &.{
                .{
                    .source_ssrc = 0x12345678,
                    .items = &.{.{ .type = 1, .text = "rivulet" }},
                },
                .{
                    .source_ssrc = 0x87654321,
                    .items = &.{.{ .type = 1, .text = "secondary" }},
                },
            },
        } },
        .{ .bye = .{
            .sources = &.{0x12345678},
            .reason = "done",
        } },
        .{ .application = .{
            .source_ssrc = 0xaabbccdd,
            .name = "TEST".*,
            .payload = "data",
        } },
    });
    defer std.testing.allocator.free(wire);

    var compound = try parseCompound(std.testing.allocator, wire);
    defer compound.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 4), compound.packets.len);
    const sr = compound.packets[0].sender_report;
    try std.testing.expectEqual(@as(u32, 0x11111111), sr.sender_ssrc);
    try std.testing.expectEqual(@as(u32, 2), sr.reports[0].total_lost);
    const sdes = compound.packets[1].source_description;
    try std.testing.expectEqual(@as(usize, 2), sdes.chunks.len);
    try std.testing.expectEqualStrings("rivulet", sdes.chunks[0].items[0].text);
    try std.testing.expectEqualStrings("secondary", sdes.chunks[1].items[0].text);
    const bye = compound.packets[2].bye;
    try std.testing.expectEqual(@as(u32, 0x12345678), bye.sources[0]);
    try std.testing.expectEqualStrings("done", bye.reason);
    const app = compound.packets[3].application;
    try std.testing.expectEqual(@as(u32, 0xaabbccdd), app.source_ssrc);
    try std.testing.expectEqualStrings("TEST", &app.name);
    try std.testing.expectEqualStrings("data", app.payload);
}

test "RTCP parser rejects malformed packets and cleans partial results" {
    try std.testing.expectError(
        error.ProtocolViolation,
        parseCompound(std.testing.allocator, &.{}),
    );

    const valid = try encodeCompound(std.testing.allocator, &.{
        .{ .bye = .{ .sources = &.{0x12345678}, .reason = "done" } },
    });
    defer std.testing.allocator.free(valid);
    for (0..valid.len) |length| {
        const result = parseCompound(std.testing.allocator, valid[0..length]);
        if (result) |compound_value| {
            var compound = compound_value;
            compound.deinit(std.testing.allocator);
            return error.TestExpectedTruncation;
        } else |_| {}
    }

    const bad_version = [_]u8{ 0xc9, 0xc9, 0x00, 0x00 };
    try std.testing.expectError(
        error.UnsupportedVersion,
        parseCompound(std.testing.allocator, &bad_version),
    );
    const unknown_type = [_]u8{ 0x80, 0xc7, 0x00, 0x00 };
    var unknown = try parseCompound(std.testing.allocator, &unknown_type);
    defer unknown.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u8, 0xc7), unknown.packets[0].unknown.packet_type);
    try std.testing.expectEqualSlices(
        u8,
        &unknown_type,
        unknown.packets[0].unknown.raw,
    );
    const reencoded = try encodeCompound(std.testing.allocator, &.{
        .{ .raw = unknown.packets[0].unknown.raw },
    });
    defer std.testing.allocator.free(reencoded);
    try std.testing.expectEqualSlices(u8, &unknown_type, reencoded);

    const valid_compound = try encodeCompound(std.testing.allocator, &.{
        .{ .bye = .{ .sources = &.{1}, .reason = "" } },
        .{ .application = .{
            .source_ssrc = 2,
            .name = "TEST".*,
            .payload = "data",
        } },
    });
    defer std.testing.allocator.free(valid_compound);
    try std.testing.expectError(
        error.Truncated,
        parseCompound(std.testing.allocator, valid_compound[0 .. valid_compound.len - 1]),
    );
}

test "RTCP compound framing requires SR or RR and an SDES CNAME" {
    const report = try encodeCompound(std.testing.allocator, &.{
        .{ .receiver_report = .{
            .sender_ssrc = 1,
            .reports = &.{},
        } },
    });
    defer std.testing.allocator.free(report);
    try std.testing.expectError(
        error.ProtocolViolation,
        parseCompoundWithOptions(std.testing.allocator, report, .{
            .framing = .rfc3550_compound,
        }),
    );

    const without_cname = try encodeCompound(std.testing.allocator, &.{
        .{ .receiver_report = .{
            .sender_ssrc = 1,
            .reports = &.{},
        } },
        .{ .source_description = .{
            .source_ssrc = 1,
            .chunks = &.{.{
                .source_ssrc = 1,
                .items = &.{.{ .type = 2, .text = "name" }},
            }},
        } },
    });
    defer std.testing.allocator.free(without_cname);
    try std.testing.expectError(
        error.ProtocolViolation,
        parseCompoundWithOptions(std.testing.allocator, without_cname, .{
            .framing = .rfc3550_compound,
        }),
    );

    const compound_wire = try encodeCompound(std.testing.allocator, &.{
        .{ .receiver_report = .{
            .sender_ssrc = 1,
            .reports = &.{},
        } },
        .{ .source_description = .{
            .source_ssrc = 1,
            .chunks = &.{.{
                .source_ssrc = 1,
                .items = &.{.{ .type = 1, .text = "cname" }},
            }},
        } },
    });
    defer std.testing.allocator.free(compound_wire);
    var compound = try parseCompoundWithOptions(
        std.testing.allocator,
        compound_wire,
        .{ .framing = .rfc3550_compound },
    );
    defer compound.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 2), compound.packets.len);
    try std.testing.expectEqual(@as(usize, 2), compound.spans.len);
    try std.testing.expectEqualSlices(
        u8,
        compound_wire[0..8],
        compound.packetBytes(0).?,
    );
}

test "RFC 5506 framing accepts a reduced-size feedback packet" {
    const reduced = try feedback.encodePli(std.testing.allocator, 1, 2);
    defer std.testing.allocator.free(reduced);
    var parsed = try parseCompoundWithOptions(
        std.testing.allocator,
        reduced,
        .{ .framing = .rfc5506_reduced_size },
    );
    defer parsed.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), parsed.packets.len);
    try std.testing.expectEqual(@as(u8, 206), parsed.packets[0].unknown.packet_type);
    try std.testing.expectError(
        error.ProtocolViolation,
        parseCompoundWithOptions(std.testing.allocator, reduced, .{
            .framing = .rfc3550_compound,
        }),
    );
}

test "RTCP outbound validation rejects invalid fields" {
    const report_many: [32]Report = @splat(.{
        .source_ssrc = 0,
        .fraction_lost = 0,
        .total_lost = 0,
        .highest_sequence = 0,
        .jitter = 0,
        .last_sender_report = 0,
        .delay_since_sender_report = 0,
    });
    try std.testing.expectError(error.ProtocolViolation, encodeCompound(
        std.testing.allocator,
        &.{.{ .receiver_report = .{
            .sender_ssrc = 1,
            .reports = &report_many,
        } }},
    ));

    const invalid_items = [_]SourceDescription.Chunk.Item{.{
        .type = 0,
        .text = "x",
    }};
    const invalid_sdes = [_]SourceDescription.Chunk{.{
        .source_ssrc = 1,
        .items = &invalid_items,
    }};
    try std.testing.expectError(error.ProtocolViolation, encodeCompound(
        std.testing.allocator,
        &.{.{ .source_description = .{
            .source_ssrc = 1,
            .chunks = &invalid_sdes,
        } }},
    ));

    try std.testing.expectError(error.ProtocolViolation, encodeCompound(
        std.testing.allocator,
        &.{.{ .bye = .{ .sources = &.{}, .reason = "" } }},
    ));
    const too_long_reason: [256]u8 = @splat('x');
    try std.testing.expectError(error.ProtocolViolation, encodeCompound(
        std.testing.allocator,
        &.{.{ .bye = .{
            .sources = &.{1},
            .reason = &too_long_reason,
        } }},
    ));
    try std.testing.expectError(error.ProtocolViolation, encodeCompound(
        std.testing.allocator,
        &.{.{ .application = .{
            .source_ssrc = 1,
            .name = "TEST".*,
            .payload = "x",
        } }},
    ));
}

test "RTCP parser survives deterministic byte mutations" {
    const wire = try encodeCompound(std.testing.allocator, &.{
        .{ .receiver_report = .{
            .sender_ssrc = 0x11111111,
            .reports = &.{},
        } },
        .{ .application = .{
            .source_ssrc = 0x22222222,
            .name = "TEST".*,
            .payload = "data",
        } },
    });
    defer std.testing.allocator.free(wire);
    var prng = std.Random.DefaultPrng.init(0x52544350);
    const random = prng.random();
    var iteration: usize = 0;
    while (iteration < 512) : (iteration += 1) {
        var mutated: [64]u8 = @splat(0);
        @memcpy(mutated[0..wire.len], wire);
        const index = random.uintLessThan(usize, wire.len);
        mutated[index] ^= @truncate(random.int(u8) | 1);
        if (parseCompound(std.testing.allocator, mutated[0..wire.len])) |value| {
            var compound = value;
            compound.deinit(std.testing.allocator);
        } else |_| {}
    }
}
