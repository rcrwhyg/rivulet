const std = @import("std");
const rtp = @import("rivulet_rtp");
const rtcp = rtp.rtcp;

test "rivulet_rtp.rtcp encodes and decodes a package compound" {
    const wire = try rtcp.encodeCompound(std.testing.allocator, &.{
        .{ .receiver_report = .{
            .sender_ssrc = 0x11111111,
            .reports = &.{},
        } },
        .{ .source_description = .{
            .source_ssrc = 0x22222222,
            .chunks = &.{.{
                .source_ssrc = 0x22222222,
                .items = &.{.{ .type = 1, .text = "rivulet-rtp.rtcp" }},
            }},
        } },
        .{ .application = .{
            .source_ssrc = 0x33333333,
            .name = "TEST".*,
            .payload = "data",
        } },
    });
    defer std.testing.allocator.free(wire);

    var compound = try rtcp.parseCompound(std.testing.allocator, wire);
    defer compound.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 3), compound.packets.len);
    try std.testing.expectEqual(
        @as(u32, 0x11111111),
        compound.packets[0].receiver_report.sender_ssrc,
    );
    try std.testing.expectEqualStrings(
        "rivulet-rtp.rtcp",
        compound.packets[1].source_description.chunks[0].items[0].text,
    );
    try std.testing.expectEqualStrings(
        "data",
        compound.packets[2].application.payload,
    );
}

test "rivulet_rtp.rtcp exposes the exact RR wire vector" {
    const wire = try rtcp.encodeCompound(std.testing.allocator, &.{
        .{ .receiver_report = .{
            .sender_ssrc = 0x11111111,
            .reports = &.{.{
                .source_ssrc = 0x22222222,
                .fraction_lost = 1,
                .total_lost = 2,
                .highest_sequence = 65535,
                .jitter = 10,
                .last_sender_report = 20,
                .delay_since_sender_report = 30,
            }},
        } },
    });
    defer std.testing.allocator.free(wire);
    try std.testing.expectEqual(@as(usize, 32), wire.len);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0x81, 0xc9, 0x00, 0x07, 0x11, 0x11, 0x11, 0x11,
            0x22, 0x22, 0x22, 0x22, 0x01, 0x00, 0x00, 0x02,
            0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x0a,
            0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x1e,
        },
        wire,
    );
}

test "rivulet_rtp.rtcp feedback and TWCC share the package boundary" {
    const allocator = std.testing.allocator;
    const pli = try rtcp.feedback.encodePli(allocator, 1, 2);
    defer allocator.free(pli);
    const decoded = try rtcp.feedback.parse(pli);
    try std.testing.expectEqual(@as(u32, 2), decoded.pli.media_ssrc);

    const statuses = [_]u2{ 1, 0, 1 };
    const twcc_wire = try rtcp.twcc.encode(allocator, .{
        .sender_ssrc = 1,
        .base_sequence = 10,
        .reference_time = 0,
        .feedback_packet_count = 3,
    }, &statuses);
    defer allocator.free(twcc_wire);
    const summary = try rtcp.twcc.parse(twcc_wire);
    try std.testing.expectEqual(@as(u16, 3), summary.status_count);
}

test "rivulet_rtp.rtcp exposes RFC 8888 CCFB across the package boundary" {
    const allocator = std.testing.allocator;
    const metrics = [_]rtcp.ccfb.Metric{
        rtcp.ccfb.Metric.receivedPacket(1, 100),
        rtcp.ccfb.Metric.notReceived(),
    };
    const blocks = [_]rtcp.ccfb.OutboundBlock{.{
        .media_ssrc = 0x01020304,
        .begin_sequence = 10,
        .metrics = &metrics,
    }};
    const wire = try rtcp.ccfb.encode(allocator, 5, 0x12345678, &blocks);
    defer allocator.free(wire);
    var parsed = try rtcp.ccfb.parse(allocator, wire);
    defer parsed.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 0x01020304), parsed.blocks[0].media_ssrc);
    try std.testing.expectEqual(@as(usize, 2), parsed.blocks[0].metrics.len);
    try std.testing.expect(parsed.blocks[0].metrics[0].received);
    try std.testing.expect(!parsed.blocks[0].metrics[1].received);
}
