const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");

/// Bounded per-stream media pipelines for the SRT listener. Each admitted
/// peer acquires one reference; the pipeline is released when its last peer
/// leaves, so inactive streams do not consume the active routing budget.
pub const SrtStreamPipelines = struct {
    pub const default_maximum_gop_bytes: usize = 16 * 1024 * 1024;
    pub const maximum_gop_bytes_limit: usize = 256 * 1024 * 1024;

    allocator: std.mem.Allocator,
    maximum_streams: usize,
    maximum_consumers: usize,
    maximum_gop_frames: usize,
    maximum_gop_bytes: usize,
    retired_cache_resets: u64 = 0,
    retired_cache_dangling_frames: u64 = 0,
    retired_cache_source_restarts: u64 = 0,
    retired_cache_frame_budget_rejections: u64 = 0,
    retired_cache_byte_budget_rejections: u64 = 0,
    entries: std.ArrayListUnmanaged(*Entry) = .empty,

    pub const CacheStats = struct {
        maximum_gop_frames: usize,
        maximum_gop_bytes: usize,
        cached_pipelines: usize,
        cached_frames: usize,
        cached_bytes: usize,
        cache_resets: u64,
        cache_dangling_frames: u64,
        cache_source_restarts: u64,
        cache_frame_budget_rejections: u64,
        cache_byte_budget_rejections: u64,
    };

    const Entry = struct {
        stream_id: core.StableId,
        pipeline: media.Pipeline,
        references: usize,
    };

    pub fn init(
        allocator: std.mem.Allocator,
        maximum_streams: usize,
        maximum_consumers: usize,
        maximum_gop_frames: usize,
    ) error{InvalidArgument}!SrtStreamPipelines {
        return initBounded(
            allocator,
            maximum_streams,
            maximum_consumers,
            maximum_gop_frames,
            default_maximum_gop_bytes,
        );
    }

    pub fn initBounded(
        allocator: std.mem.Allocator,
        maximum_streams: usize,
        maximum_consumers: usize,
        maximum_gop_frames: usize,
        maximum_gop_bytes: usize,
    ) error{InvalidArgument}!SrtStreamPipelines {
        if (maximum_streams == 0 or maximum_streams > 1_024) {
            return error.InvalidArgument;
        }
        if (maximum_consumers == 0 or maximum_consumers > 1_024) {
            return error.InvalidArgument;
        }
        if (maximum_gop_frames > 16_384) return error.InvalidArgument;
        if (maximum_gop_bytes > maximum_gop_bytes_limit) {
            return error.InvalidArgument;
        }
        return .{
            .allocator = allocator,
            .maximum_streams = maximum_streams,
            .maximum_consumers = maximum_consumers,
            .maximum_gop_frames = maximum_gop_frames,
            .maximum_gop_bytes = maximum_gop_bytes,
        };
    }

    pub fn deinit(self: *SrtStreamPipelines) void {
        for (self.entries.items) |entry| {
            entry.pipeline.deinit();
            self.allocator.destroy(entry);
        }
        self.entries.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn count(self: *const SrtStreamPipelines) usize {
        return self.entries.items.len;
    }

    pub fn acquire(
        self: *SrtStreamPipelines,
        stream_id: core.StableId,
    ) core.Error!*media.Pipeline {
        if (stream_id.isZero()) return error.InvalidArgument;
        for (self.entries.items) |entry| {
            if (!entry.stream_id.eql(stream_id)) continue;
            if (entry.references == std.math.maxInt(usize)) {
                return error.OutOfCapacity;
            }
            entry.references += 1;
            return &entry.pipeline;
        }
        if (self.entries.items.len >= self.maximum_streams) {
            return error.OutOfCapacity;
        }
        const entry = try self.allocator.create(Entry);
        errdefer self.allocator.destroy(entry);
        const cache_enabled = self.maximum_gop_frames != 0 and
            self.maximum_gop_bytes != 0;
        entry.* = .{
            .stream_id = stream_id,
            .pipeline = if (!cache_enabled)
                media.Pipeline.init(self.allocator, self.maximum_consumers)
            else
                media.Pipeline.initCachedBounded(
                    self.allocator,
                    self.maximum_consumers,
                    self.maximum_gop_frames,
                    self.maximum_gop_bytes,
                ),
            .references = 1,
        };
        try self.entries.append(self.allocator, entry);
        return &entry.pipeline;
    }

    pub fn release(self: *SrtStreamPipelines, stream_id: core.StableId) core.Error!void {
        const index = self.findIndex(stream_id) orelse return error.StreamNotFound;
        const entry = self.entries.items[index];
        if (entry.references > 1) {
            entry.references -= 1;
            return;
        }
        _ = self.entries.swapRemove(index);
        self.retired_cache_resets += entry.pipeline.gopResetCount();
        self.retired_cache_dangling_frames +=
            entry.pipeline.gopDanglingFrameCount();
        self.retired_cache_source_restarts +=
            entry.pipeline.gopSourceRestartCount();
        self.retired_cache_frame_budget_rejections +=
            entry.pipeline.gopFrameBudgetRejectionCount();
        self.retired_cache_byte_budget_rejections +=
            entry.pipeline.gopByteBudgetRejectionCount();
        entry.pipeline.deinit();
        self.allocator.destroy(entry);
    }

    fn findIndex(self: *const SrtStreamPipelines, stream_id: core.StableId) ?usize {
        for (self.entries.items, 0..) |entry, index| {
            if (entry.stream_id.eql(stream_id)) return index;
        }
        return null;
    }

    pub fn cacheStats(self: *const SrtStreamPipelines) CacheStats {
        var stats: CacheStats = .{
            .maximum_gop_frames = self.maximum_gop_frames,
            .maximum_gop_bytes = self.maximum_gop_bytes,
            .cached_pipelines = 0,
            .cached_frames = 0,
            .cached_bytes = 0,
            .cache_resets = self.retired_cache_resets,
            .cache_dangling_frames = self.retired_cache_dangling_frames,
            .cache_source_restarts = self.retired_cache_source_restarts,
            .cache_frame_budget_rejections = self.retired_cache_frame_budget_rejections,
            .cache_byte_budget_rejections = self.retired_cache_byte_budget_rejections,
        };
        for (self.entries.items) |entry| {
            if (!entry.pipeline.gopCacheEnabled()) continue;
            stats.cached_pipelines += 1;
            stats.cached_frames += entry.pipeline.cachedFrameCount();
            stats.cached_bytes += entry.pipeline.cachedByteCount();
            stats.cache_resets += entry.pipeline.gopResetCount();
            stats.cache_dangling_frames +=
                entry.pipeline.gopDanglingFrameCount();
            stats.cache_source_restarts +=
                entry.pipeline.gopSourceRestartCount();
            stats.cache_frame_budget_rejections +=
                entry.pipeline.gopFrameBudgetRejectionCount();
            stats.cache_byte_budget_rejections +=
                entry.pipeline.gopByteBudgetRejectionCount();
        }
        return stats;
    }
};

test "SRT stream pipelines share references and release inactive entries" {
    const allocator = std.testing.allocator;
    var pipelines = try SrtStreamPipelines.init(allocator, 2, 4, 8);
    defer pipelines.deinit();
    const first_id = core.StableId{ .high = 1, .low = 1 };
    const second_id = core.StableId{ .high = 2, .low = 2 };

    const first = try pipelines.acquire(first_id);
    const same_first = try pipelines.acquire(first_id);
    try std.testing.expect(first == same_first);
    try std.testing.expectEqual(@as(usize, 1), pipelines.count());

    try pipelines.release(first_id);
    try std.testing.expectEqual(@as(usize, 1), pipelines.count());
    try pipelines.release(first_id);
    try std.testing.expectEqual(@as(usize, 0), pipelines.count());

    _ = try pipelines.acquire(first_id);
    _ = try pipelines.acquire(second_id);
    try std.testing.expectError(
        error.OutOfCapacity,
        pipelines.acquire(core.StableId{ .high = 3, .low = 3 }),
    );
    try pipelines.release(first_id);
    try pipelines.release(second_id);
    try std.testing.expectEqual(@as(usize, 0), pipelines.count());
}

test "SRT stream pipeline cache stats retain lifetime counters" {
    const allocator = std.testing.allocator;
    var pipelines = try SrtStreamPipelines.init(allocator, 1, 2, 8);
    defer pipelines.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
    };
    const producer = try pipelines.acquire(core.StableId{ .high = 1, .low = 1 });

    var payload = try @import("rivulet-net").Packet.allocate(allocator, 8);
    defer payload.release();
    var frame: media.Frame = .{
        .track_id = 1,
        .sequence = 1,
        .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
        .duration_ticks = 0,
        .wallclock_ns = 1,
        .flags = .{},
        .payload = payload,
    };
    try producer.publish(&frame, &tracks);
    frame.sequence = 2;
    frame.flags.keyframe = true;
    try producer.publish(&frame, &tracks);
    frame.sequence = 3;
    frame.flags.keyframe = false;
    try producer.publish(&frame, &tracks);
    frame.sequence = 1;
    try producer.publish(&frame, &tracks);

    const active = pipelines.cacheStats();
    try std.testing.expectEqual(@as(usize, 8), active.maximum_gop_frames);
    try std.testing.expectEqual(
        @as(usize, SrtStreamPipelines.default_maximum_gop_bytes),
        active.maximum_gop_bytes,
    );
    try std.testing.expectEqual(@as(usize, 1), active.cached_pipelines);
    try std.testing.expectEqual(@as(usize, 0), active.cached_frames);
    try std.testing.expectEqual(@as(usize, 0), active.cached_bytes);
    try std.testing.expectEqual(@as(u64, 1), active.cache_resets);
    try std.testing.expectEqual(@as(u64, 2), active.cache_dangling_frames);
    try std.testing.expectEqual(@as(u64, 1), active.cache_source_restarts);
    try std.testing.expectEqual(@as(u64, 0), active.cache_frame_budget_rejections);
    try std.testing.expectEqual(@as(u64, 0), active.cache_byte_budget_rejections);

    try pipelines.release(core.StableId{ .high = 1, .low = 1 });
    const retired = pipelines.cacheStats();
    try std.testing.expectEqual(@as(usize, 0), retired.cached_pipelines);
    try std.testing.expectEqual(@as(usize, 0), retired.cached_frames);
    try std.testing.expectEqual(@as(usize, 0), retired.cached_bytes);
    try std.testing.expectEqual(@as(u64, 1), retired.cache_resets);
    try std.testing.expectEqual(@as(u64, 2), retired.cache_dangling_frames);
    try std.testing.expectEqual(@as(u64, 1), retired.cache_source_restarts);
    try std.testing.expectEqual(@as(u64, 0), retired.cache_frame_budget_rejections);
    try std.testing.expectEqual(@as(u64, 0), retired.cache_byte_budget_rejections);
}

test "SRT stream pipeline byte budget clears GOP and retains lifetime counters" {
    const allocator = std.testing.allocator;
    var pipelines = try SrtStreamPipelines.initBounded(allocator, 1, 2, 8, 8);
    defer pipelines.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
    };
    const stream_id = core.StableId{ .high = 2, .low = 2 };
    const producer = try pipelines.acquire(stream_id);

    var payload = try @import("rivulet-net").Packet.allocate(allocator, 8);
    defer payload.release();
    var frame: media.Frame = .{
        .track_id = 1,
        .sequence = 1,
        .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
        .duration_ticks = 0,
        .wallclock_ns = 1,
        .flags = .{ .keyframe = true },
        .payload = payload,
    };
    try producer.publish(&frame, &tracks);
    try std.testing.expectEqual(@as(usize, 8), producer.cachedByteCount());

    frame.sequence = 2;
    frame.flags.keyframe = false;
    try producer.publish(&frame, &tracks);
    try std.testing.expectEqual(@as(usize, 0), producer.cachedFrameCount());
    try std.testing.expectEqual(@as(usize, 0), producer.cachedByteCount());
    try std.testing.expectEqual(@as(u64, 1), producer.gopByteBudgetRejectionCount());

    frame.sequence = 3;
    try producer.publish(&frame, &tracks);
    try std.testing.expectEqual(@as(u64, 1), producer.gopDanglingFrameCount());

    frame.sequence = 4;
    frame.flags.keyframe = true;
    try producer.publish(&frame, &tracks);
    try std.testing.expectEqual(@as(usize, 1), producer.cachedFrameCount());
    try std.testing.expectEqual(@as(usize, 8), producer.cachedByteCount());

    const active = pipelines.cacheStats();
    try std.testing.expectEqual(@as(usize, 8), active.maximum_gop_bytes);
    try std.testing.expectEqual(@as(usize, 8), active.cached_bytes);
    try std.testing.expectEqual(@as(u64, 1), active.cache_byte_budget_rejections);
    try std.testing.expectEqual(@as(u64, 1), active.cache_dangling_frames);

    try pipelines.release(stream_id);
    const retired = pipelines.cacheStats();
    try std.testing.expectEqual(@as(usize, 0), retired.cached_pipelines);
    try std.testing.expectEqual(@as(usize, 0), retired.cached_frames);
    try std.testing.expectEqual(@as(usize, 0), retired.cached_bytes);
    try std.testing.expectEqual(@as(u64, 1), retired.cache_byte_budget_rejections);
    try std.testing.expectEqual(@as(u64, 1), retired.cache_dangling_frames);

    var disabled = try SrtStreamPipelines.initBounded(allocator, 1, 2, 8, 0);
    defer disabled.deinit();
    const disabled_producer = try disabled.acquire(stream_id);
    try std.testing.expect(!disabled_producer.gopCacheEnabled());
}
