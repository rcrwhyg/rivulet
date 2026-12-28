const std = @import("std");
const srt = @import("rivulet_srt").framing;
const srt_stream_id = @import("srt_stream_id.zig");
const flow = @import("rivulet_srt").flow;

const seed = 0x53525420;

fn mutations(allocator: std.mem.Allocator, input: []const u8, maximum: usize) std.mem.Allocator.Error![]const []const u8 {
    var outputs: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer {
        for (outputs.items) |item| allocator.free(item);
        outputs.deinit(allocator);
    }
    try outputs.append(allocator, try allocator.dupe(u8, &.{}));
    try outputs.append(allocator, try allocator.dupe(u8, input[0..@min(input.len, 4)]));
    try outputs.append(allocator, try allocator.dupe(u8, input[0..@min(input.len, 8)]));
    try outputs.append(allocator, try allocator.dupe(u8, input));
    var rng = std.Random.DefaultPrng.init(seed);
    const random = rng.random();
    var index: usize = 0;
    while (index < maximum) : (index += 1) {
        const copy = try allocator.dupe(u8, input);
        const position = random.uintLessThan(usize, copy.len);
        switch (random.uintLessThan(u4, 8)) {
            0 => copy[position] ^= 0xff,
            1 => copy[position] = 0,
            2 => copy[position] = 0xff,
            3 => copy[position] ^= 1,
            4 => copy[position] = random.int(u8),
            5 => std.mem.swap(u8, &copy[position], &copy[random.uintLessThan(usize, copy.len)]),
            6 => copy[position] = @truncate(position * 131),
            else => copy[position] = @truncate(random.int(u8) +% 1),
        }
        try outputs.append(allocator, copy);
    }
    return outputs.toOwnedSlice(allocator);
}

fn freeMutations(allocator: std.mem.Allocator, items: []const []const u8) void {
    for (items) |item| allocator.free(item);
    allocator.free(items);
}

test "SRT packet parser survives deterministic malformed datagrams" {
    const allocator = std.testing.allocator;
    const data_wire = try srt.encodeData(allocator, .{
        .sequence = 0x1234_5678,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 77,
        .timestamp_microseconds = 123_456,
        .destination_socket_id = 0xfeed_face,
        .payload = "media payload",
    });
    defer allocator.free(data_wire);
    const control_wire = try srt.encodeControl(allocator, .{
        .control_type = .ack,
        .subtype = 0,
        .type_specific_info = 99,
        .timestamp_microseconds = 654_321,
        .destination_socket_id = 0x5352_5431,
        .payload = &.{ 1, 2, 3, 4 },
    });
    defer allocator.free(control_wire);
    const wires = [_][]const u8{ data_wire, control_wire };
    for (wires, 0..) |wire, wire_index| {
        const corpus = try mutations(allocator, wire, 96);
        defer freeMutations(allocator, corpus);
        for (corpus) |payload| {
            _ = srt.parseExact(payload) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => {},
            };
        }
        _ = wire_index;
    }
}

test "SRT stream id parser rejects deterministic malformed ids" {
    const base = "rivulet/acme/live/news-1?role=publisher";
    const allocator = std.testing.allocator;
    const corpus = try mutations(allocator, base, 96);
    defer freeMutations(allocator, corpus);
    for (corpus) |stream_id| {
        _ = srt_stream_id.parseStreamId(stream_id) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => {},
        };
    }
}

test "SRT flow ACK and NAK parsers survive deterministic mutations" {
    const allocator = std.testing.allocator;
    const ack_wire = try flow.encodeAck(allocator, .{
        .kind = .full,
        .ack_number = 7,
        .timestamp_microseconds = 123,
        .destination_socket_id = 0x5352_5401,
        .cif = .{
            .last_acknowledged_sequence = 1_000,
            .rtt_microseconds = 20_000,
            .rtt_variance_microseconds = 2_000,
            .available_buffer_packets = 512,
            .packets_receiving_rate = 1_000,
            .estimated_link_capacity = 2_000,
            .receiving_rate_bytes_per_second = 3_000,
        },
    });
    defer allocator.free(ack_wire);
    const loss_ranges = [_]flow.LossRange{
        .{ .first = 20, .last = 22 },
        .{ .first = 40, .last = 40 },
    };
    const nak_wire = try flow.encodeNakPacket(allocator, 456, 0x5352_5401, &loss_ranges);
    defer allocator.free(nak_wire);
    const wires = [_][]const u8{ ack_wire, nak_wire };
    for (wires, 0..) |wire, wire_index| {
        const corpus = try mutations(allocator, wire, 96);
        defer freeMutations(allocator, corpus);
        for (corpus) |payload| {
            if (wire_index == 0) {
                _ = flow.parseAck(payload) catch |err| switch (err) {
                    error.OutOfMemory => return err,
                    else => {},
                };
                continue;
            }
            const parsed = srt.parseExact(payload) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => continue,
            };
            if (parsed == .control and parsed.control.control_type == .nak) {
                const ranges = flow.parseNakRanges(allocator, parsed.control.payload) catch |err| switch (err) {
                    error.OutOfMemory => return err,
                    else => continue,
                };
                allocator.free(ranges);
            }
        }
    }
}
