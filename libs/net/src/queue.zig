const std = @import("std");
const buffer = @import("buffer.zig");
const loop_mod = @import("loop.zig");
const Packet = buffer.Packet;
const BackpressurePolicy = loop_mod.BackpressurePolicy;
const NetError = @import("errors.zig").NetError;

/// Bounded packet queue with explicit, deterministic backpressure.
///
/// With `drop_oldest = false`, `push` fails at the high watermark. With it
/// enabled, the oldest packet is released and the queue remains at the
/// high-watermark boundary. `pop` is the resumption point; callers should use
/// `shouldResume` after removing work.
pub const PacketQueue = struct {
    allocator: std.mem.Allocator,
    capacity: usize,
    policy: BackpressurePolicy,
    packets: std.ArrayListUnmanaged(Packet) = .empty,
    dropped: usize = 0,

    pub fn init(allocator: std.mem.Allocator, policy: BackpressurePolicy) PacketQueue {
        std.debug.assert(policy.high_watermark != 0);
        return .{
            .allocator = allocator,
            .capacity = policy.high_watermark,
            .policy = policy,
        };
    }

    pub fn deinit(self: *PacketQueue) void {
        for (self.packets.items) |packet| packet.release();
        self.packets.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn len(self: *const PacketQueue) usize {
        return self.packets.items.len;
    }

    pub fn dropCount(self: *const PacketQueue) usize {
        return self.dropped;
    }

    pub fn push(self: *PacketQueue, packet: Packet) NetError!void {
        if (self.packets.items.len >= self.capacity) {
            if (!self.policy.shouldDrop(self.packets.items.len)) return error.QueueFull;
            const oldest = self.packets.orderedRemove(0);
            oldest.release();
            self.dropped += 1;
        }
        var retained = packet;
        retained.retain();
        self.packets.append(self.allocator, retained) catch |err| {
            retained.release();
            return err;
        };
    }

    pub fn pop(self: *PacketQueue) ?Packet {
        if (self.packets.items.len == 0) return null;
        return self.packets.orderedRemove(0);
    }

    pub fn shouldResume(self: *const PacketQueue) bool {
        return self.policy.shouldResume(self.packets.items.len);
    }
};

test "bounded queue blocks or drops oldest by policy" {
    var blocking = PacketQueue.init(std.testing.allocator, BackpressurePolicy.init(2, 0));
    defer blocking.deinit();
    const first = try Packet.allocate(std.testing.allocator, 3);
    defer first.release();
    const second = try Packet.allocate(std.testing.allocator, 3);
    defer second.release();
    try blocking.push(first);
    try blocking.push(second);
    try std.testing.expectError(error.QueueFull, blocking.push(first));
    try std.testing.expectEqual(@as(usize, 2), blocking.len());

    var dropping = PacketQueue.init(std.testing.allocator, BackpressurePolicy{ .high_watermark = 2, .low_watermark = 0, .drop_oldest = true });
    defer dropping.deinit();
    const third = try Packet.allocate(std.testing.allocator, 3);
    defer third.release();
    try dropping.push(first);
    try dropping.push(second);
    try dropping.push(third);
    try std.testing.expectEqual(@as(usize, 2), dropping.len());
    try std.testing.expectEqual(@as(usize, 1), dropping.dropCount());
    {
        const oldest_remaining = dropping.pop().?;
        defer oldest_remaining.release();
        try std.testing.expectEqual(second.buffer, oldest_remaining.buffer);
        try std.testing.expect(!dropping.shouldResume());
    }
    {
        const newest_remaining = dropping.pop().?;
        defer newest_remaining.release();
        try std.testing.expectEqual(third.buffer, newest_remaining.buffer);
        try std.testing.expect(dropping.shouldResume());
    }
}
