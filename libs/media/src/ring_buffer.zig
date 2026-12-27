const std = @import("std");
const frame_mod = @import("frame.zig");
const Frame = frame_mod.Frame;
const core = @import("rivulet-core");

/// Fixed-capacity FIFO of zero-copy frames.
///
/// The ring owns one reference per occupied slot. Pushing over a full ring
/// releases the oldest frame; popping transfers that reference to the caller.
pub const RingBuffer = struct {
    allocator: std.mem.Allocator,
    slots: []?Frame,
    head: usize = 0,
    length: usize = 0,
    total_pushed: u64 = 0,
    total_dropped: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, slot_capacity: usize) std.mem.Allocator.Error!RingBuffer {
        if (slot_capacity == 0) return error.OutOfMemory;
        const slots = try allocator.alloc(?Frame, slot_capacity);
        @memset(slots, null);
        return .{ .allocator = allocator, .slots = slots };
    }

    pub fn deinit(self: *RingBuffer) void {
        var index: usize = 0;
        while (index < self.slots.len) : (index += 1) {
            if (self.slots[index]) |frame| frame.release();
        }
        self.allocator.free(self.slots);
        self.* = undefined;
    }

    pub fn capacity(self: *const RingBuffer) usize {
        return self.slots.len;
    }

    pub fn len(self: *const RingBuffer) usize {
        return self.length;
    }

    pub fn isFull(self: *const RingBuffer) bool {
        return self.length == self.slots.len;
    }

    pub fn push(self: *RingBuffer, incoming: *const Frame) std.mem.Allocator.Error!void {
        if (self.isFull()) {
            const old = self.slots[self.head].?;
            old.release();
            self.slots[self.head] = null;
            self.head = (self.head + 1) % self.slots.len;
            self.length -= 1;
            self.total_dropped += 1;
        }
        const tail = (self.head + self.length) % self.slots.len;
        var stored = incoming.*;
        stored.retain();
        self.slots[tail] = stored;
        self.length += 1;
        self.total_pushed += 1;
    }

    pub fn pop(self: *RingBuffer) ?Frame {
        if (self.length == 0) return null;
        const frame = self.slots[self.head].?;
        self.slots[self.head] = null;
        self.head = (self.head + 1) % self.slots.len;
        self.length -= 1;
        return frame;
    }

    pub fn latest(self: *const RingBuffer) ?*const Frame {
        if (self.length == 0) return null;
        const latest_index = (self.head + self.length - 1) % self.slots.len;
        return self.slots[latest_index].?;
    }
};

test "ring buffer drops oldest while retaining ownership" {
    var ring = try RingBuffer.init(std.testing.allocator, 2);
    defer ring.deinit();
    const Track = @import("track.zig").Track;
    var payload = try @import("rivulet-net").Packet.allocate(std.testing.allocator, 1);
    defer payload.release();
    var frame: Frame = .{
        .track_id = 1,
        .sequence = 0,
        .presentation = .{ .ticks = 0, .clock_rate = 90_000 },
        .duration_ticks = 3_000,
        .wallclock_ns = 0,
        .flags = .{ .keyframe = true },
        .payload = payload,
    };

    try ring.push(&frame);
    try ring.push(&frame);
    try std.testing.expect(frame.payload.buffer.referenceCount() == 3); // source + two ring refs
    try ring.push(&frame);
    try std.testing.expectEqual(@as(usize, 2), ring.len());
    try std.testing.expectEqual(@as(u64, 1), ring.total_dropped);
    try std.testing.expect(frame.payload.buffer.referenceCount() == 3);

    const popped = ring.pop().?;
    defer popped.release();
    try std.testing.expectEqual(@as(usize, 1), ring.len());
    try std.testing.expect(frame.payload.buffer.referenceCount() == 3);
    _ = Track;
}
