const std = @import("std");
const rtmp = @import("rivulet_rtmp");
const rtp = @import("rivulet_rtp");
const rtsp = @import("rivulet_rtsp");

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
    try outputs.append(allocator, try allocator.dupe(u8, &.{}));
    try outputs.append(
        allocator,
        try allocator.dupe(u8, input[0..@min(input.len, 1)]),
    );
    try outputs.append(
        allocator,
        try allocator.dupe(u8, input[0..@min(input.len, input.len / 2)]),
    );
    try outputs.append(allocator, try allocator.dupe(u8, input));

    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    var index: usize = 0;
    while (index < maximum) : (index += 1) {
        const copy = try allocator.dupe(u8, input);
        const kind = random.uintLessThan(u4, 8);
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
                const shift = random.uintLessThan(u4, 8);
                copy[position] <<= @intCast(shift);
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
        if (rtmp.amf0.decodeAll(allocator, payload)) |parsed| {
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
        if (rtmp.chunk.ChunkDecoder.init(allocator, 128, 256, 8)) |unowned| {
            var decoder = unowned;
            var messages: std.ArrayListUnmanaged(rtmp.chunk.OwnedMessage) = .empty;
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
        if (rtp.parse(payload)) |packet| {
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
        if (rtp.rtcp.parseCompound(allocator, payload)) |compound| {
            var owned = compound;
            owned.deinit(allocator);
        } else |_| {}
    }
}

test "interleaved framer rejects malformed markers and oversized frames" {
    const input = "$\x00\x00\x04RTP!";
    const allocator = std.testing.allocator;
    const corpus = try mutations(allocator, input, 32);
    defer freeMutations(allocator, corpus);
    for (corpus) |payload| {
        var framer = rtsp.interleaved.Framer.init(allocator, 16);
        defer framer.deinit();
        var frames: std.ArrayListUnmanaged(rtsp.interleaved.Frame) = .empty;
        defer {
            for (frames.items) |*frame| frame.deinit(allocator);
            frames.deinit(allocator);
        }
        _ = framer.feed(payload, &frames) catch {};
    }
}
