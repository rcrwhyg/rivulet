const std = @import("std");
const rtcp = @import("rivulet_rtcp");

test "rivulet_rtcp encodes and decodes a package compound" {
    const wire = try rtcp.encodeCompound(std.testing.allocator, &.{
        .{ .receiver_report = .{
            .sender_ssrc = 0x11111111,
            .reports = &.{},
        } },
        .{ .source_description = .{
            .source_ssrc = 0x22222222,
            .chunks = &.{.{
                .source_ssrc = 0x22222222,
                .items = &.{.{ .type = 1, .text = "rivulet-rtcp" }},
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
        "rivulet-rtcp",
        compound.packets[1].source_description.chunks[0].items[0].text,
    );
    try std.testing.expectEqualStrings(
        "data",
        compound.packets[2].application.payload,
    );
}

test "rivulet_rtcp exposes the exact RR wire vector" {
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
