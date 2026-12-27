const std = @import("std");
const h264 = @import("rivulet_rtp_h264");

test "rivulet_rtp_h264 packetizes and reassembles an access unit" {
    const allocator = std.testing.allocator;
    const annex_b = "\x00\x00\x00\x01\x65\x88\x00\x00\x01\x41\x9a";
    var encoded = try h264.packetizeAccessUnit(allocator, annex_b, .{
        .payload_type = 96,
        .ssrc = 0x1234_5678,
        .timestamp = 90_000,
        .initial_sequence = 10,
        .maximum_payload = 4,
        .maximum_packets = 16,
    });
    defer encoded.deinit(allocator);
    try std.testing.expect(encoded.keyframe);
    try std.testing.expect(encoded.packets.len > 1);

    var reassembler = h264.Reassembler.init(allocator);
    defer reassembler.deinit();
    var completed: std.ArrayListUnmanaged(h264.AccessUnit) = .empty;
    defer {
        h264.deinitAccessUnits(allocator, completed.items);
        completed.deinit(allocator);
    }
    for (encoded.packets) |wire| {
        _ = try reassembler.feed(wire, &completed);
    }
    try std.testing.expectEqual(@as(usize, 1), completed.items.len);
    try std.testing.expect(completed.items[0].keyframe);
    try std.testing.expectEqual(@as(u32, 90_000), completed.items[0].timestamp);
    try std.testing.expectEqualSlices(
        u8,
        "\x00\x00\x00\x01\x65\x88\x00\x00\x00\x01\x41\x9a",
        completed.items[0].bytes,
    );
}

test "rivulet_rtp_h264 rejects malformed RTP datagrams" {
    const allocator = std.testing.allocator;
    var reassembler = h264.Reassembler.init(allocator);
    defer reassembler.deinit();
    var completed: std.ArrayListUnmanaged(h264.AccessUnit) = .empty;
    defer completed.deinit(allocator);
    try std.testing.expectError(
        error.Truncated,
        reassembler.feed(&.{ 0x80, 0x60 }, &completed),
    );
}
