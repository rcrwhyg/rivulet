const std = @import("std");
const srt = @import("rivulet_srt");

test "rivulet_srt framing and flow codecs share the package boundary" {
    const allocator = std.testing.allocator;
    const wire = try srt.framing.encodeData(allocator, .{
        .sequence = 7,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 90_000,
        .destination_socket_id = 2,
        .payload = "srt",
    });
    defer allocator.free(wire);
    const parsed = try srt.framing.parseExact(wire);
    try std.testing.expectEqual(@as(u32, 7), parsed.data.sequence);
    try std.testing.expectEqualStrings("srt", parsed.data.payload);

    const ack = try srt.flow.encodeAck(allocator, .{
        .kind = .light,
        .ack_number = 1,
        .timestamp_microseconds = 100,
        .destination_socket_id = 2,
        .cif = .{ .last_acknowledged_sequence = 7 },
    });
    defer allocator.free(ack);
    const decoded_ack = try srt.flow.parseAck(ack);
    try std.testing.expectEqual(@as(u32, 7), decoded_ack.cif.last_acknowledged_sequence);
}

test "rivulet_srt accepts official libsrt 1.5.7 induction bytes" {
    const wire_hex =
        "80000000000000000000010700000000" ++
        "000000040000000235653e59000005dc" ++
        "0000200000000001161432c400000000" ++
        "0100007f000000000000000000000000";
    var wire: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&wire, wire_hex);
    var listener = try srt.handshake.ListenerHandshake.init(.{
        .local_socket_id = 0x5352_5400,
        .local_address = .{ 0x7f00_0001, 0, 0, 0 },
        .local_port = 9710,
        .advertised_cipher = .aes_128,
        .maximum_transmission_unit = 1500,
        .maximum_flow_window = 1024,
        .cookie_secret = "phase5-cookie-secret",
    });
    defer listener.deinit();
    var accepted = try listener.handle(
        std.testing.allocator,
        &wire,
        .{ 0x7f00_0001, 0, 0, 0 },
        100,
    );
    defer accepted.deinit(std.testing.allocator);
    try std.testing.expectEqual(srt.handshake.ListenerState.await_conclusion, listener.state);
    try std.testing.expectEqual(@as(u32, 0x161432c4), accepted.caller_socket_id);
}
