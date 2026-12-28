const std = @import("std");
const rtp = @import("rivulet_rtp");

test "rivulet_rtp encodes and decodes a package wire vector" {
    const wire = try rtp.encode(std.testing.allocator, .{
        .marker = true,
        .payload_type = 111,
        .sequence = 0xffff,
        .timestamp = 0x01020304,
        .ssrc = 0x55667788,
        .csrc = &.{ 0x0a0b0c0d, 0x10203040 },
        .payload = "rtp-payload",
        .extension_profile = 0xbede,
        .extension_bytes = &.{ 0x10, 0x00, 0x00, 0x01 },
        .padding_bytes = 4,
    });
    defer std.testing.allocator.free(wire);

    const parsed = try rtp.parse(wire);
    try std.testing.expect(parsed.marker);
    try std.testing.expectEqual(@as(u7, 111), parsed.payload_type);
    try std.testing.expectEqual(@as(u16, 0xffff), parsed.sequence);
    try std.testing.expectEqual(@as(u32, 0x01020304), parsed.timestamp);
    try std.testing.expectEqual(@as(u32, 0x55667788), parsed.ssrc);
    try std.testing.expectEqual(@as(usize, 2), parsed.csrcCount());
    try std.testing.expectEqual(@as(u32, 0x0a0b0c0d), parsed.csrc[0]);
    try std.testing.expectEqual(@as(u32, 0x10203040), parsed.csrc[1]);
    try std.testing.expectEqualStrings("rtp-payload", parsed.payload);
    try std.testing.expectEqual(@as(u8, 4), parsed.padding_bytes);
    try std.testing.expectEqual(@as(u16, 0xbede), parsed.extension.?.profile);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x10, 0x00, 0x00, 0x01 },
        parsed.extension.?.bytes,
    );
}

fn parseAndReturn(wire: []const u8) !rtp.Packet {
    return rtp.parse(wire);
}

test "parsed CSRC values outlive the parser frame" {
    const wire = [_]u8{
        0x82, 0x60, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64,
        0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd,
        0x01, 0x02, 0x03, 0x04,
    };
    const parsed = try parseAndReturn(&wire);
    try std.testing.expectEqual(@as(usize, 2), parsed.csrcCount());
    try std.testing.expectEqual(@as(u32, 0xaabbccdd), parsed.csrc[0]);
    try std.testing.expectEqual(@as(u32, 0x01020304), parsed.csrc[1]);
}

test "rivulet_rtp header extensions share the package boundary" {
    const elements = [_]rtp.header_extensions.Element{
        .{ .id = 1, .data = "mid" },
    };
    const wire = try rtp.header_extensions.encodeOneByte(
        std.testing.allocator,
        &elements,
    );
    defer std.testing.allocator.free(wire);
    try std.testing.expectEqualStrings(
        "mid",
        (try rtp.header_extensions.findOneByte(wire, 1)).?,
    );
}

test "rivulet_rtp RTX round trips an RTP packet" {
    const allocator = std.testing.allocator;
    const original = try rtp.encode(allocator, .{
        .payload_type = 96,
        .sequence = 41,
        .timestamp = 90_000,
        .ssrc = 7,
        .payload = "rtp",
    });
    defer allocator.free(original);

    const rtx = try rtp.rtx.encode(allocator, original, 5, 8, 97);
    defer allocator.free(rtx);
    const decoded = try rtp.rtx.decode(rtx);
    try std.testing.expectEqual(@as(u16, 41), decoded.original_sequence);
    try std.testing.expectEqualSlices(u8, "rtp", decoded.payload);
    const reconstructed = try rtp.rtx.reconstruct(allocator, decoded, 96, 7);
    defer allocator.free(reconstructed);
    try std.testing.expectEqualSlices(u8, original, reconstructed);
}

test "rivulet_rtp exposes RFC 5761 multiplex classification" {
    const rtcp_wire = [_]u8{ 0x80, 200 };
    const rtp_wire = [_]u8{ 0x80, 96 };
    try std.testing.expectEqual(
        rtp.MultiplexedPacketKind.rtcp,
        try rtp.classifyMultiplexedPacket(&rtcp_wire),
    );
    try std.testing.expectEqual(
        rtp.MultiplexedPacketKind.rtp,
        try rtp.classifyMultiplexedPacket(&rtp_wire),
    );
}

test "rivulet_rtp exposes session analysis and retransmission cache" {
    const allocator = std.testing.allocator;
    const wire = try rtp.encode(allocator, .{
        .payload_type = 96,
        .sequence = 7,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = "analysis",
    });
    defer allocator.free(wire);
    const packet = try rtp.parse(wire);

    var analyzer = rtp.analysis.SessionAnalyzer.init();
    const probation = try analyzer.observeRtp(&packet, .{
        .monotonic_us = 1_000_000,
        .clock_rate = 90_000,
    });
    try std.testing.expectEqual(rtp.analysis.RtpEventKind.probation, probation.kind);
    try std.testing.expect(!probation.admitted);

    const second_wire = try rtp.encode(allocator, .{
        .payload_type = 96,
        .sequence = 8,
        .timestamp = 90_900,
        .ssrc = 0x1234_5678,
        .payload = "analysis",
    });
    defer allocator.free(second_wire);
    const second_packet = try rtp.parse(second_wire);
    const admitted = try analyzer.observeRtp(&second_packet, .{
        .monotonic_us = 1_010_000,
        .clock_rate = 90_000,
    });
    try std.testing.expectEqual(rtp.analysis.RtpEventKind.new_stream, admitted.kind);
    try std.testing.expect(admitted.admitted);
    try std.testing.expectEqual(
        @as(usize, 1),
        analyzer.sessionSnapshot().stream_count,
    );
    try std.testing.expectEqual(@as(u64, 1), analyzer.sessionSnapshot().admitted_rtp_packets);
    try std.testing.expectEqual(@as(u64, 1), analyzer.sessionSnapshot().rejected_rtp_packets);

    var cache = try rtp.rtx_cache.Cache.init(allocator, .{});
    defer cache.deinit();
    try cache.put(packet.ssrc, packet.sequence, wire, 100);
    try std.testing.expectEqualSlices(
        u8,
        wire,
        cache.get(packet.ssrc, packet.sequence, 200).?,
    );
}
