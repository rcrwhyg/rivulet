const std = @import("std");
const NetError = @import("errors.zig").NetError;

/// A unique byte buffer with an explicit reference count. A `Packet` may point
/// into a region of this buffer while allowing zero-copy fan-out.
pub const RefCountBuffer = struct {
    bytes: []u8,
    allocator: std.mem.Allocator,
    references: u32 = 1,

    pub fn allocate(allocator: std.mem.Allocator, capacity: usize) std.mem.Allocator.Error!*RefCountBuffer {
        if (capacity == 0) return error.OutOfMemory;
        const self = try allocator.create(RefCountBuffer);
        errdefer allocator.destroy(self);
        self.* = .{
            .bytes = try allocator.alloc(u8, capacity),
            .allocator = allocator,
        };
        return self;
    }

    pub fn retain(self: *RefCountBuffer) void {
        std.debug.assert(self.references != 0);
        self.references += 1;
    }

    /// Releases one reference. The final owner frees both storage and self.
    pub fn release(self: *RefCountBuffer) void {
        std.debug.assert(self.references != 0);
        self.references -= 1;
        if (self.references == 0) {
            const allocator = self.allocator;
            allocator.free(self.bytes);
            allocator.destroy(self);
        }
    }

    pub fn referenceCount(self: *const RefCountBuffer) u32 {
        return self.references;
    }
};

/// A borrowed packet view backed by a `RefCountBuffer`.
pub const Packet = struct {
    buffer: *RefCountBuffer,
    offset: usize,
    length: usize,

    pub fn init(buffer: *RefCountBuffer, offset: usize, length: usize) NetError!Packet {
        if (offset > buffer.bytes.len or length > buffer.bytes.len - offset) return error.InvalidPacket;
        return .{ .buffer = buffer, .offset = offset, .length = length };
    }

    pub fn allocate(allocator: std.mem.Allocator, length: usize) std.mem.Allocator.Error!Packet {
        const buffer = try RefCountBuffer.allocate(allocator, length);
        return .{ .buffer = buffer, .offset = 0, .length = length };
    }

    pub fn bytes(self: *const Packet) []u8 {
        return self.buffer.bytes[self.offset..][0..self.length];
    }

    pub fn retain(self: *const Packet) void {
        self.buffer.retain();
    }

    pub fn release(self: *const Packet) void {
        self.buffer.release();
    }
};

/// A simple fixed-capacity pool of reusable reference-counted buffers.
///
/// The pool is not thread-safe. Event-loop backends are expected to provide a
/// serialized execution context; explicit cross-thread sharing requires a
/// synchronization wrapper.
pub const BufferPool = struct {
    allocator: std.mem.Allocator,
    capacity: usize,
    high_watermark: usize,
    available: std.ArrayListUnmanaged(*RefCountBuffer) = .empty,
    outstanding: usize = 0,

    pub fn init(allocator: std.mem.Allocator, capacity: usize, high_watermark: usize) BufferPool {
        std.debug.assert(capacity != 0);
        return .{
            .allocator = allocator,
            .capacity = capacity,
            .high_watermark = high_watermark,
        };
    }

    pub fn deinit(self: *BufferPool) void {
        for (self.available.items) |buffer| buffer.release();
        self.available.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn acquire(self: *BufferPool) std.mem.Allocator.Error!Packet {
        const buffer = if (self.available.pop()) |buffer| blk: {
            std.debug.assert(buffer.referenceCount() == 1);
            break :blk buffer;
        } else try RefCountBuffer.allocate(self.allocator, self.capacity);
        self.outstanding += 1;
        return .{ .buffer = buffer, .offset = 0, .length = buffer.bytes.len };
    }

    /// Returns an unused packet buffer to the pool. Packets still owned by a
    /// caller are rejected instead of being silently shared.
    pub fn recycle(self: *BufferPool, packet: Packet) NetError!void {
        if (packet.buffer.bytes.len != self.capacity) return error.InvalidPacket;
        if (packet.buffer.referenceCount() != 1) return error.InvalidPacket;
        if (packet.offset != 0 or packet.length != packet.buffer.bytes.len) return error.InvalidPacket;
        if (self.available.items.len >= self.high_watermark) {
            packet.buffer.release();
            std.debug.assert(self.outstanding > 0);
            self.outstanding -= 1;
            return;
        }
        self.available.append(self.allocator, packet.buffer) catch {
            packet.buffer.release();
            return error.OutOfMemory;
        };
        std.debug.assert(self.outstanding > 0);
        self.outstanding -= 1;
    }

    pub fn idleCount(self: *const BufferPool) usize {
        return self.available.items.len;
    }

    pub fn outstandingCount(self: *const BufferPool) usize {
        return self.outstanding;
    }
};

test "packet views retain independently" {
    var packet = try Packet.allocate(std.testing.allocator, 12);
    defer packet.release();
    @memcpy(packet.bytes(), "hello packet");
    var copy = packet;
    copy.retain();
    defer copy.release();
    try std.testing.expectEqual(@as(u32, 2), packet.buffer.referenceCount());
    try std.testing.expectEqualStrings("hello packet", copy.bytes());
}

test "buffer pool reuses buffers and enforces a high watermark" {
    var pool = BufferPool.init(std.testing.allocator, 8, 1);
    defer pool.deinit();

    const first = try pool.acquire();
    try std.testing.expectEqual(@as(usize, 1), pool.outstandingCount());
    try pool.recycle(first);
    try std.testing.expectEqual(@as(usize, 0), pool.outstandingCount());

    const reused = try pool.acquire();
    try std.testing.expectEqual(first.buffer, reused.buffer);
    const extra = try pool.acquire();
    try pool.recycle(reused);
    try pool.recycle(extra);
    try std.testing.expectEqual(@as(usize, 1), pool.idleCount());
}
