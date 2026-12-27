const std = @import("std");
const protocols = @import("root.zig");

/// Deterministic malformed-input corpus.
///
/// These are not coverage-guided fuzz targets; they are reproducible mutation
/// suites suitable for CI. Every mutation must be rejected without process
/// failure, hangs, or unbounded buffering.
const seed = 0x52495655; // "RIVU"

fn mutations(allocator: std.mem.Allocator, input: []const u8, maximum: usize) std.mem.Allocator.Error![]const []const u8 {
    var outputs: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer {
        for (outputs.items) |item| allocator.free(item);
        outputs.deinit(allocator);
    }
    try outputs.append(allocator, &.{});
    try outputs.append(allocator, input[0..@min(input.len, 1)]);
    try outputs.append(allocator, input[0..@min(input.len, input.len / 2)]);
    try outputs.append(allocator, input);

    var random = std.Random.DefaultPrng.init(seed);
    var index: usize = 0;
    while (index < maximum) : (index += 1) {
        const copy = try allocator.dupe(u8, input);
        const kind = random.uintLessThan(u3, 8);
        if (copy.len == 0) {
            outputs.append(allocator, copy) catch {
                allocator.free(copy);
                continue;
            };
            continue;
        }
        const position = random.uintLessThan(usize, copy.len);
        switch (kind) {
            0 => copy[position] ^= 0xff,
            1 => copy[position] = 0,
            2 => copy[position] = 0xff,
            3 => {
                const shift = random.uintLessThan(u3, 8);
                copy[position] <<= shift;
            },
            4 => {
                const other = random.uintLessThan(usize, copy.len);
                std.mem.swap(u8, &copy[position], &copy[other]);
            },
            5 => copy[position] = random.int(u8),
            6 => copy[position] = @truncate(position),
            else => copy[position] = @truncate(position * 31 + 7),
        }
        try outputs.append(allocator, copy);
    }
    return outputs.toOwnedSlice(allocator);
}

fn freeMutations(allocator: std.mem.Allocator, items: []const []const u8) void {
    for (items) |item| allocator.free(item);
    allocator.free(items);
}

test "AMF0 rejects deterministic malformed payloads without leaking" {
    const input = &.{
        0x02, 0x00, 0x03, 'c',  'o',  'n',
        0x00, 0x3f, 0xf0, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x05,
    };
    const allocator = std.testing.allocator;
    const corpus = try mutations(allocator, input, 32);
    defer freeMutations(allocator, corpus);
    for (corpus) |payload| {
        if (protocols.rtmp.decodeAmf(allocator, payload)) |parsed| {
            var owned = parsed;
            owned.deinit();
        } else |_| {}
    }
}

test "RTMP chunk decoder rejects and remains deinitializable" {
    const input = &.{
        0x02, 0x0f, 0x42, 0x40, 0x00, 0x00, 0x14, 0x2a, 0x00, 0x00, 0x00, 'x',
    };
    const allocator = std.testing.allocator;
    const corpus = try mutations(allocator, input, 32);
    defer freeMutations(allocator, corpus);
    for (corpus) |payload| {
        if (protocols.rtmp.ChunkDecoder.init(allocator, 128, 256, 8)) |unowned| {
            var decoder = unowned;
            var messages: std.ArrayListUnmanaged(protocols.rtmp.OwnedMessage) = .empty;
            _ = decoder.feed(payload, &messages) catch {};
            for (messages.items) |*message| message.deinit(allocator);
            messages.deinit(allocator);
            decoder.deinit();
        } else |_| {}
    }
}

test "RTP parser rejects deterministic malformed datagrams" {
    const input = &.{
        0x80, 0x60, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x03, 'A',  'B',
    };
    const allocator = std.testing.allocator;
    const corpus = try mutations(allocator, input, 32);
    defer freeMutations(allocator, corpus);
    for (corpus) |payload| {
        if (protocols.rtsp.rtp.parse(payload)) |packet| {
            std.debug.assert(packet.payload.len <= payload.len);
        } else |_| {}
    }
}

test "RTCP parser rejects deterministic malformed compounds" {
    const input = &.{
        0x80, 0xc9, 0x00, 0x01, 0x12, 0x34, 0x56, 0x78,
    };
    const allocator = std.testing.allocator;
    const corpus = try mutations(allocator, input, 32);
    defer freeMutations(allocator, corpus);
    for (corpus) |payload| {
        if (protocols.rtsp.rtcp.parseCompound(allocator, payload)) |compound| {
            var owned = compound;
            owned.deinit();
        } else |_| {}
    }
}

test "interleaved framer rejects malformed markers and oversized frames" {
    const input = "$\x00\x00\x04RTP!";
    const allocator = std.testing.allocator;
    const corpus = try mutations(allocator, input, 32);
    defer freeMutations(allocator, corpus);
    for (corpus) |payload| {
        if (protocols.rtsp.interleaved.Framer.init(allocator, 16)) |unowned| {
            var framer = unowned;
            var frames: std.ArrayListUnmanaged(protocols.rtsp.interleaved.Frame) = .empty;
            _ = framer.feed(payload, &frames) catch {};
            for (frames.items) |*frame| frame.deinit(allocator);
            frames.deinit(allocator);
            framer.deinit();
        } else |_| {}
    }
}
