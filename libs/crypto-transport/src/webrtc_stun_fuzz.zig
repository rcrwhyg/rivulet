const std = @import("std");
const stun = @import("webrtc_stun.zig");

const seed = 0x5354554E;

fn mutations(allocator: std.mem.Allocator, input: []const u8, maximum: usize) std.mem.Allocator.Error![]const []const u8 {
    var outputs: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer {
        for (outputs.items) |item| allocator.free(item);
        outputs.deinit(allocator);
    }
    try outputs.append(allocator, try allocator.dupe(u8, &.{}));
    try outputs.append(allocator, try allocator.dupe(u8, input[0..@min(input.len, 4)]));
    try outputs.append(allocator, try allocator.dupe(u8, input[0..@min(input.len, 8)]));
    try outputs.append(allocator, try allocator.dupe(u8, input[0..@min(input.len, 20)]));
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

fn sampleMessage(allocator: std.mem.Allocator) (std.mem.Allocator.Error || stun.StunError)![]u8 {
    var transaction: [stun.transaction_id_length]u8 = @splat(0);
    for (&transaction, 0..) |*byte, index| byte.* = @truncate(index + 1);
    var builder = try stun.Builder.init(allocator, .request, .binding, transaction);
    defer builder.deinit();
    try builder.addText(stun.attribute_username, "local-ufrag:remote-ufrag");
    try builder.addText(stun.attribute_software, "Rivulet");
    try builder.addFingerprint();
    return builder.finish();
}

test "STUN parser survives deterministic malformed datagrams" {
    const allocator = std.testing.allocator;
    const wire = try sampleMessage(allocator);
    defer allocator.free(wire);
    const corpus = try mutations(allocator, wire, 128);
    defer freeMutations(allocator, corpus);
    for (corpus) |payload| {
        const parsed = stun.parseExact(payload) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => continue,
        };
        if (parsed.class != .request or parsed.method != .binding) continue;
        if (parsed.has(stun.attribute_fingerprint) catch false) {
            parsed.validateFingerprint() catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => {},
            };
        }
    }
}
