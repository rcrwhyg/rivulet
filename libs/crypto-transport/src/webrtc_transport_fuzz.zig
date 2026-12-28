const std = @import("std");
const rtp_pkg = @import("rivulet_rtp");
const feedback = rtp_pkg.rtcp.feedback;
const twcc = rtp_pkg.rtcp.twcc;
const rtx = rtp_pkg.rtx;
const extensions = rtp_pkg.header_extensions;
const protocols = @import("rivulet-protocols");

fn exerciseFeedback(allocator: std.mem.Allocator, wire: []const u8) !void {
    _ = feedback.parse(wire) catch {};
    if (feedback.decodeNack(allocator, wire)) |details| {
        var owned = details;
        owned.deinit(allocator);
    } else |_| {}
}

fn mutateAndExercise(
    allocator: std.mem.Allocator,
    wire: []const u8,
    comptime exercise: fn (std.mem.Allocator, []const u8) anyerror!void,
) !void {
    const copy = try allocator.dupe(u8, wire);
    defer allocator.free(copy);
    var index: usize = 0;
    while (index < copy.len) : (index += 1) {
        copy[index] ^= 0x01;
        try exercise(allocator, copy);
        copy[index] ^= 0x01;
    }
    index = 0;
    while (index <= copy.len) : (index += 1) {
        try exercise(allocator, copy[0..index]);
    }
}

test "WebRTC RTCP feedback survives deterministic mutation and truncation" {
    const allocator = std.testing.allocator;
    const nack = try feedback.encodeNack(allocator, 1, 2, &.{
        .{ .packet_id = 10, .bitmask = 0b1010_0101 },
        .{ .packet_id = 100, .bitmask = 0 },
    });
    defer allocator.free(nack);
    const pli = try feedback.encodePli(allocator, 1, 2);
    defer allocator.free(pli);
    const remb = try feedback.encodeRemb(allocator, 1, 1_000_000, &.{ 2, 3 });
    defer allocator.free(remb);
    const fir = try feedback.encodeFir(allocator, 1, 2, 3);
    defer allocator.free(fir);
    try mutateAndExercise(allocator, nack, exerciseFeedback);
    try mutateAndExercise(allocator, pli, exerciseFeedback);
    try mutateAndExercise(allocator, remb, exerciseFeedback);
    try mutateAndExercise(allocator, fir, exerciseFeedback);
}

fn exerciseTwcc(allocator: std.mem.Allocator, wire: []const u8) !void {
    _ = allocator;
    _ = twcc.parse(wire) catch {};
}

test "WebRTC TWCC survives deterministic mutation and truncation" {
    const allocator = std.testing.allocator;
    const statuses = [_]u2{ 1, 0, 1, 1, 2, 2, 0, 1, 1 };
    const wire = try twcc.encode(allocator, .{
        .sender_ssrc = 1,
        .base_sequence = 100,
        .reference_time = -12,
        .feedback_packet_count = 7,
    }, &statuses);
    defer allocator.free(wire);
    try mutateAndExercise(allocator, wire, exerciseTwcc);
}

fn exerciseRtx(allocator: std.mem.Allocator, wire: []const u8) !void {
    if (rtx.decode(wire)) |decoded| {
        if (rtx.reconstruct(allocator, decoded, 96, 789)) |original| {
            allocator.free(original);
        } else |_| {}
    } else |_| {}
}

test "WebRTC RTX survives deterministic mutation and truncation" {
    const allocator = std.testing.allocator;
    const original = try protocols.rtsp.rtp.encode(allocator, .{
        .payload_type = 96,
        .sequence = 123,
        .timestamp = 456,
        .ssrc = 789,
        .payload = "mutation",
    });
    defer allocator.free(original);
    const wire = try rtx.encode(allocator, original, 1, 2, 97);
    defer allocator.free(wire);
    try mutateAndExercise(allocator, wire, exerciseRtx);
}

fn exerciseExtensions(allocator: std.mem.Allocator, wire: []const u8) !void {
    _ = allocator;
    _ = extensions.findOneByte(wire, 1) catch {};
    _ = extensions.findTwoByte(wire, 1) catch {};
}

test "WebRTC RTP header extensions survive deterministic mutation" {
    const allocator = std.testing.allocator;
    const elements = [_]extensions.Element{
        .{ .id = 1, .data = "mid" },
        .{ .id = 2, .data = &.{ 1, 2, 3 } },
    };
    const one = try extensions.encodeOneByte(allocator, &elements);
    defer allocator.free(one);
    const two = try extensions.encodeTwoByte(allocator, &elements);
    defer allocator.free(two);
    try mutateAndExercise(allocator, one, exerciseExtensions);
    try mutateAndExercise(allocator, two, exerciseExtensions);
}
