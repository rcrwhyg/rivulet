const std = @import("std");
const frame_mod = @import("frame.zig");
const Frame = frame_mod.Frame;
const core = @import("rivulet-core");

/// A keyframe-aligned replay cache.
///
/// A keyframe resets the cache. Non-keyframes are appended only after a keyframe.
/// Every stored frame owns one payload reference, and replay temporarily retains
/// each frame while a consumer callback is active.
///
/// Frame and payload-byte budgets are both hard limits. If a non-keyframe would
/// exceed either budget, the whole GOP is discarded so replay never starts with
/// an interframe. A keyframe that is itself larger than the byte budget is not
/// cached; subsequent interframes remain dangling until the next keyframe.
pub const GopCache = struct {
    pub const PushResult = enum {
        cached,
        rejected_dangling,
        rejected_frame_budget,
        rejected_byte_budget,
    };

    allocator: std.mem.Allocator,
    max_frames: usize,
    /// Zero means no payload-byte limit. Use `initBounded` to configure a hard
    /// byte budget.
    max_bytes: usize,
    frames: std.ArrayListUnmanaged(Frame) = .empty,
    cached_bytes: usize = 0,
    resets: u64 = 0,
    rejected_dangling_frames: u64 = 0,
    frame_budget_rejections: u64 = 0,
    byte_budget_rejections: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, max_frames: usize) GopCache {
        std.debug.assert(max_frames != 0);
        return .{
            .allocator = allocator,
            .max_frames = max_frames,
            .max_bytes = 0,
        };
    }

    pub fn initBounded(
        allocator: std.mem.Allocator,
        max_frames: usize,
        max_bytes: usize,
    ) GopCache {
        std.debug.assert(max_frames != 0);
        std.debug.assert(max_bytes != 0);
        return .{
            .allocator = allocator,
            .max_frames = max_frames,
            .max_bytes = max_bytes,
        };
    }

    pub fn deinit(self: *GopCache) void {
        self.releaseFrames();
        self.frames.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn len(self: *const GopCache) usize {
        return self.frames.items.len;
    }

    pub fn isKeyframeAligned(self: *const GopCache) bool {
        return self.frames.items.len != 0 and self.frames.items[0].flags.keyframe;
    }

    pub fn pushResult(self: *GopCache, incoming: *const Frame) std.mem.Allocator.Error!PushResult {
        const incoming_bytes = incoming.bytes().len;
        if (incoming.flags.keyframe) {
            self.releaseFrames();
            self.resets += 1;
            if (self.max_bytes != 0 and incoming_bytes > self.max_bytes) {
                self.byte_budget_rejections += 1;
                return .rejected_byte_budget;
            }
            return self.appendFrame(incoming, incoming_bytes);
        }
        if (!self.isKeyframeAligned()) {
            self.rejected_dangling_frames += 1;
            return .rejected_dangling;
        }
        if (self.frames.items.len >= self.max_frames) {
            self.releaseFrames();
            self.frame_budget_rejections += 1;
            return .rejected_frame_budget;
        }
        if (self.max_bytes != 0 and
            (incoming_bytes > self.max_bytes or
                self.cached_bytes > self.max_bytes - incoming_bytes))
        {
            self.releaseFrames();
            self.byte_budget_rejections += 1;
            return .rejected_byte_budget;
        }
        return self.appendFrame(incoming, incoming_bytes);
    }

    /// Compatibility wrapper preserving the legacy dangling-frame error.
    /// Budget rejections are counted in the cache and do not fail publication.
    pub fn push(self: *GopCache, incoming: *const Frame) (core.Error || std.mem.Allocator.Error)!void {
        if (try self.pushResult(incoming) == .rejected_dangling) {
            return error.InvalidState;
        }
    }

    fn appendFrame(self: *GopCache, incoming: *const Frame, incoming_bytes: usize) std.mem.Allocator.Error!PushResult {
        var stored = incoming.*;
        stored.retain();
        self.frames.append(self.allocator, stored) catch |err| {
            stored.release();
            return err;
        };
        self.cached_bytes += incoming_bytes;
        return .cached;
    }

    pub fn clear(self: *GopCache) void {
        self.releaseFrames();
    }

    fn releaseFrames(self: *GopCache) void {
        for (self.frames.items) |frame| frame.release();
        self.frames.clearRetainingCapacity();
        self.cached_bytes = 0;
    }

    /// Calls consumer for every cached frame in chronological order.
    pub fn replay(self: *GopCache, context: *anyopaque, callback: *const fn (?*anyopaque, *const Frame) core.Error!void) core.Error!void {
        for (self.frames.items) |*frame| {
            var delivered = frame.*;
            delivered.retain();
            defer delivered.release();
            try callback(context, &delivered);
        }
    }
};

const TestConsumer = struct {
    seen: usize = 0,
    sequences: [16]u64 = @splat(0),

    fn consume(context: ?*anyopaque, frame: *const Frame) core.Error!void {
        const self: *TestConsumer = @ptrCast(@alignCast(context.?));
        self.sequences[self.seen] = frame.sequence;
        self.seen += 1;
    }
};

fn testFrame(sequence: u64, keyframe: bool, payload: @import("rivulet-net").Packet) Frame {
    return .{
        .track_id = 1,
        .sequence = sequence,
        .presentation = .{ .ticks = sequence * 3_000, .clock_rate = 90_000 },
        .duration_ticks = 3_000,
        .wallclock_ns = sequence,
        .flags = .{ .keyframe = keyframe },
        .payload = payload,
    };
}

test "gop cache resets at keyframes and rejects dangling non-keyframes" {
    var payload = try @import("rivulet-net").Packet.allocate(std.testing.allocator, 4);
    defer payload.release();
    var cache = GopCache.init(std.testing.allocator, 3);
    defer cache.deinit();

    try std.testing.expectError(error.InvalidState, cache.push(&testFrame(1, false, payload)));
    try std.testing.expectEqual(@as(u64, 1), cache.rejected_dangling_frames);

    var sequence: u64 = 12;
    while (sequence < 15) : (sequence += 1) {
        const is_key = sequence == 12;
        try cache.push(&testFrame(sequence, is_key, payload));
    }
    try std.testing.expect(cache.isKeyframeAligned());
    try std.testing.expectEqual(@as(usize, 3), cache.len());
    try std.testing.expectEqual(@as(u64, 12), cache.frames.items[0].sequence);

    var consumer: TestConsumer = .{};
    try cache.replay(&consumer, TestConsumer.consume);
    try std.testing.expectEqual(@as(usize, 3), consumer.seen);
    try std.testing.expectEqual(@as(u64, 12), consumer.sequences[0]);
    try std.testing.expectEqual(@as(u64, 14), consumer.sequences[2]);
    try std.testing.expectEqual(@as(u32, 4), payload.buffer.referenceCount());
}

test "gop cache enforces frame budget without leaving unaligned frames" {
    var payload = try @import("rivulet-net").Packet.allocate(std.testing.allocator, 4);
    defer payload.release();
    var cache = GopCache.initBounded(std.testing.allocator, 2, 64);
    defer cache.deinit();

    try std.testing.expectEqual(
        GopCache.PushResult.cached,
        try cache.pushResult(&testFrame(1, true, payload)),
    );
    try std.testing.expectEqual(
        GopCache.PushResult.cached,
        try cache.pushResult(&testFrame(2, false, payload)),
    );
    try std.testing.expectEqual(@as(usize, 2), cache.len());
    try std.testing.expectEqual(@as(usize, 8), cache.cached_bytes);
    try std.testing.expectEqual(@as(u32, 3), payload.buffer.referenceCount());

    try std.testing.expectEqual(
        GopCache.PushResult.rejected_frame_budget,
        try cache.pushResult(&testFrame(3, false, payload)),
    );
    try std.testing.expectEqual(@as(usize, 0), cache.len());
    try std.testing.expectEqual(@as(usize, 0), cache.cached_bytes);
    try std.testing.expect(!cache.isKeyframeAligned());
    try std.testing.expectEqual(@as(u64, 1), cache.frame_budget_rejections);
    try std.testing.expectEqual(@as(u32, 1), payload.buffer.referenceCount());

    try std.testing.expectEqual(
        GopCache.PushResult.rejected_dangling,
        try cache.pushResult(&testFrame(4, false, payload)),
    );
    try std.testing.expectEqual(@as(u64, 1), cache.rejected_dangling_frames);
}

test "gop cache enforces payload byte budget and oversized keyframes" {
    const Packet = @import("rivulet-net").Packet;
    var four_bytes = try Packet.allocate(std.testing.allocator, 4);
    defer four_bytes.release();
    var five_bytes = try Packet.allocate(std.testing.allocator, 5);
    defer five_bytes.release();
    var nine_bytes = try Packet.allocate(std.testing.allocator, 9);
    defer nine_bytes.release();
    var cache = GopCache.initBounded(std.testing.allocator, 8, 8);
    defer cache.deinit();

    try std.testing.expectEqual(
        GopCache.PushResult.cached,
        try cache.pushResult(&testFrame(1, true, four_bytes)),
    );
    try std.testing.expectEqual(
        GopCache.PushResult.cached,
        try cache.pushResult(&testFrame(2, false, four_bytes)),
    );
    try std.testing.expectEqual(@as(usize, 8), cache.cached_bytes);
    try std.testing.expectEqual(@as(u32, 3), four_bytes.buffer.referenceCount());

    try std.testing.expectEqual(
        GopCache.PushResult.rejected_byte_budget,
        try cache.pushResult(&testFrame(3, false, four_bytes)),
    );
    try std.testing.expectEqual(@as(usize, 0), cache.len());
    try std.testing.expectEqual(@as(usize, 0), cache.cached_bytes);
    try std.testing.expectEqual(@as(u64, 1), cache.byte_budget_rejections);
    try std.testing.expectEqual(@as(u32, 1), four_bytes.buffer.referenceCount());

    try std.testing.expectEqual(
        GopCache.PushResult.rejected_dangling,
        try cache.pushResult(&testFrame(4, false, four_bytes)),
    );
    try std.testing.expectEqual(
        GopCache.PushResult.rejected_byte_budget,
        try cache.pushResult(&testFrame(5, true, nine_bytes)),
    );
    try std.testing.expectEqual(@as(u64, 2), cache.resets);
    try std.testing.expectEqual(@as(u64, 2), cache.byte_budget_rejections);
    try std.testing.expectEqual(@as(usize, 0), cache.len());
    try std.testing.expectEqual(@as(usize, 0), cache.cached_bytes);

    try std.testing.expectEqual(
        GopCache.PushResult.cached,
        try cache.pushResult(&testFrame(6, true, four_bytes)),
    );
    try std.testing.expectEqual(
        GopCache.PushResult.rejected_byte_budget,
        try cache.pushResult(&testFrame(7, false, five_bytes)),
    );
    try std.testing.expectEqual(@as(u64, 3), cache.byte_budget_rejections);
    try std.testing.expectEqual(@as(usize, 0), cache.len());
    try std.testing.expectEqual(@as(usize, 0), cache.cached_bytes);
    try std.testing.expectEqual(@as(u32, 1), four_bytes.buffer.referenceCount());
    try std.testing.expectEqual(@as(u32, 1), five_bytes.buffer.referenceCount());
    try std.testing.expectEqual(@as(u32, 1), nine_bytes.buffer.referenceCount());
}
