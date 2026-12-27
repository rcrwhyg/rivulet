const std = @import("std");
const rtmp = @import("rivulet_rtmp");

test "rivulet_rtmp AMF0 command envelope round trips" {
    const allocator = std.testing.allocator;
    const arguments = [_]rtmp.amf0.Value{
        .{ .string = "live" },
        .{ .number = 1.0 },
    };
    const command: rtmp.command.Command = .{
        .name = "connect",
        .transaction_id = 1.0,
        .arguments = &arguments,
    };
    const wire = try rtmp.command.encode(allocator, command);
    defer allocator.free(wire);

    var parsed = try rtmp.command.decode(allocator, wire);
    defer parsed.deinit();
    try std.testing.expectEqual(rtmp.command.KnownCommand.connect, parsed.command.known().?);
    try std.testing.expectEqual(@as(f64, 1.0), parsed.command.transaction_id);
}

test "rivulet_rtmp chunk decoder bounds malformed input" {
    var decoder = try rtmp.chunk.ChunkDecoder.init(
        std.testing.allocator,
        128,
        1024,
        4,
    );
    defer decoder.deinit();
    var messages: std.ArrayListUnmanaged(rtmp.chunk.OwnedMessage) = .empty;
    defer {
        for (messages.items) |*message| message.deinit(std.testing.allocator);
        messages.deinit(std.testing.allocator);
    }
    const consumed = try decoder.feed(&.{ 0x03, 0x00 }, &messages);
    try std.testing.expectEqual(@as(usize, 0), consumed);
    try std.testing.expectEqual(@as(usize, 0), messages.items.len);
}
