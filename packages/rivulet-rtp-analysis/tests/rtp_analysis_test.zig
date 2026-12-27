const std = @import("std");
const analysis = @import("rivulet_rtp_analysis");

test "rivulet_rtp_analysis codecs share the package boundary" {
    const allocator = std.testing.allocator;
    const pli = try analysis.rtcp_feedback.encodePli(allocator, 1, 2);
    defer allocator.free(pli);
    const decoded = try analysis.rtcp_feedback.parse(pli);
    try std.testing.expectEqual(@as(u32, 2), decoded.pli.media_ssrc);

    const elements = [_]analysis.rtp_extensions.Element{
        .{ .id = 1, .data = "mid" },
    };
    const extension_wire = try analysis.rtp_extensions.encodeOneByte(
        allocator,
        &elements,
    );
    defer allocator.free(extension_wire);
    try std.testing.expectEqualStrings(
        "mid",
        (try analysis.rtp_extensions.findOneByte(extension_wire, 1)).?,
    );

    const statuses = [_]u2{ 1, 0, 1 };
    const twcc_wire = try analysis.twcc.encode(allocator, .{
        .sender_ssrc = 1,
        .base_sequence = 10,
        .reference_time = 0,
        .feedback_packet_count = 3,
    }, &statuses);
    defer allocator.free(twcc_wire);
    const summary = try analysis.twcc.parse(twcc_wire);
    try std.testing.expectEqual(@as(u16, 3), summary.status_count);
}

test "rivulet_rtp_analysis RTX round trips an RTP packet" {
    const allocator = std.testing.allocator;
    const original = try @import("rivulet_rtp").encode(allocator, .{
        .payload_type = 96,
        .sequence = 41,
        .timestamp = 90_000,
        .ssrc = 7,
        .payload = "rtp-analysis",
    });
    defer allocator.free(original);

    const rtx = try analysis.rtx.encode(allocator, original, 5, 8, 97);
    defer allocator.free(rtx);
    const decoded = try analysis.rtx.decode(rtx);
    try std.testing.expectEqual(@as(u16, 41), decoded.original_sequence);
    try std.testing.expectEqualSlices(
        u8,
        original,
        decoded.original_rtp,
    );
}
