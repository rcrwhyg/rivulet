const std = @import("std");
const media = @import("rivulet-media");
const srt_pkg = @import("rivulet_srt");
const srt = srt_pkg.framing;
const handshake = srt_pkg.handshake;
const flow = srt_pkg.flow;
const session = @import("srt_session.zig");

fn mutateAndExercise(
    allocator: std.mem.Allocator,
    wire: []const u8,
    context: anytype,
    comptime exercise: fn (@TypeOf(context), std.mem.Allocator, []const u8) anyerror!void,
) !void {
    const copy = try allocator.dupe(u8, wire);
    defer allocator.free(copy);
    var index: usize = 0;
    while (index < copy.len) : (index += 1) {
        copy[index] ^= 0x01;
        try exercise(context, allocator, copy);
        copy[index] ^= 0x01;
    }
    index = 0;
    while (index <= copy.len) : (index += 1) {
        try exercise(context, allocator, copy[0..index]);
    }
}

fn exerciseHandshake(_: void, allocator: std.mem.Allocator, wire: []const u8) !void {
    var parsed = handshake.parseHandshakePacket(wire, allocator, 0) catch return;
    parsed.deinit();
}

test "SRT handshake survives deterministic mutation and truncation" {
    const allocator = std.testing.allocator;
    const induction: handshake.Handshake = .{
        .version = handshake.protocol_version_4,
        .encryption = .none,
        .extension_field = 2,
        .initial_sequence = 100,
        .maximum_transmission_unit = srt.max_mtu,
        .maximum_flow_window = 1_024,
        .type = .induction,
        .socket_id = 0x1111_1111,
        .syn_cookie = 0,
        .peer_address = @splat(0),
    };
    const wire = try handshake.encodeHandshakePacket(allocator, induction, 1, 0);
    defer allocator.free(wire);
    try mutateAndExercise(allocator, wire, {}, exerciseHandshake);
}

const SessionContext = struct {
    session: *session.SrtMediaSession,
};

fn exerciseSession(context: SessionContext, allocator: std.mem.Allocator, wire: []const u8) !void {
    const outcome = context.session.handleDatagram(allocator, wire, 100) catch return;
    switch (outcome) {
        .data => |data| if (data.ack_wire) |ack| allocator.free(ack),
        else => {},
    }
}

test "SRT data and control packets survive deterministic mutation" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 1);
    defer producer.deinit();
    var media_session = try session.SrtMediaSession.init(allocator, &producer, .{
        .local_socket_id = 0x5352_5401,
        .peer_socket_id = 0x5352_5402,
        .track = media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
        .sender_initial_sequence = 100,
        .receiver_initial_sequence = 100,
        .delivery_delay_us = 100,
    });
    defer media_session.deinit();
    const context = SessionContext{ .session = &media_session };

    const data = try srt.encodeData(allocator, .{
        .sequence = 100,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 1,
        .destination_socket_id = media_session.config.local_socket_id,
        .payload = "mutation",
    });
    defer allocator.free(data);
    try mutateAndExercise(allocator, data, context, exerciseSession);

    const ack = try flow.encodeAck(allocator, .{
        .kind = .small,
        .ack_number = 0,
        .timestamp_microseconds = 2,
        .destination_socket_id = media_session.config.local_socket_id,
        .cif = .{
            .last_acknowledged_sequence = 99,
            .rtt_microseconds = 10_000,
            .rtt_variance_microseconds = 1_000,
            .available_buffer_packets = 64,
        },
    });
    defer allocator.free(ack);
    try mutateAndExercise(allocator, ack, context, exerciseSession);

    const nak = try flow.encodeNakPacket(allocator, 3, media_session.config.local_socket_id, &.{
        .{ .first = 100, .last = 101 },
    });
    defer allocator.free(nak);
    try mutateAndExercise(allocator, nak, context, exerciseSession);

    const keepalive = try srt.encodeControl(allocator, .{
        .control_type = .keepalive,
        .subtype = 0,
        .type_specific_info = 0,
        .timestamp_microseconds = 4,
        .destination_socket_id = media_session.config.local_socket_id,
        .payload = &.{},
    });
    defer allocator.free(keepalive);
    try mutateAndExercise(allocator, keepalive, context, exerciseSession);

    const shutdown = try srt.encodeControl(allocator, .{
        .control_type = .shutdown,
        .subtype = 0,
        .type_specific_info = 0,
        .timestamp_microseconds = 5,
        .destination_socket_id = media_session.config.local_socket_id,
        .payload = &.{},
    });
    defer allocator.free(shutdown);
    try mutateAndExercise(allocator, shutdown, context, exerciseSession);
}
