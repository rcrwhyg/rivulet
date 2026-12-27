const std = @import("std");
const core = @import("rivulet-core");
const frame_mod = @import("frame.zig");
const track_mod = @import("track.zig");
const gop_mod = @import("gop_cache.zig");
const ring_mod = @import("ring_buffer.zig");
const clock_mod = @import("clock.zig");
const net = @import("rivulet-net");

pub const Frame = frame_mod.Frame;
pub const Track = track_mod.Track;
pub const TrackKind = track_mod.TrackKind;
pub const MediaClock = clock_mod.MediaClock;
pub const RingBuffer = ring_mod.RingBuffer;
pub const GopCache = gop_mod.GopCache;

/// A borrowed consumer object. The producer does not own the object's lifetime;
/// callers must unsubscribe before destroying it.
pub const Consumer = struct {
    id: u64,
    pointer: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        acceptsTrack: *const fn (*anyopaque, *const Track) bool,
        onFrame: *const fn (*anyopaque, *const Frame) core.Error!void,
    };

    pub fn acceptsTrack(self: *const Consumer, track: *const Track) bool {
        return self.vtable.acceptsTrack(self.pointer, track);
    }

    pub fn onFrame(self: *const Consumer, frame: *const Frame) core.Error!void {
        return self.vtable.onFrame(self.pointer, frame);
    }
};

pub const StreamState = enum(u8) {
    created,
    live,
    draining,
    closed,
};

/// A borrowed stream key. Ownership strings normally live in the stream
/// registry (Phase 2); this representation is stable and allocation-free.
pub const StreamKey = struct {
    tenant: []const u8,
    namespace: []const u8,
    stream_id: []const u8,

    pub fn eql(self: *const StreamKey, other: *const StreamKey) bool {
        return std.mem.eql(u8, self.tenant, other.tenant) and
            std.mem.eql(u8, self.namespace, other.namespace) and
            std.mem.eql(u8, self.stream_id, other.stream_id);
    }
};

/// A media producer fans frames out without understanding protocol framing.
/// It takes a temporary retain for each accepted consumer and releases it after
/// the callback; the publisher still owns its original frame reference.
pub const Producer = struct {
    allocator: std.mem.Allocator,
    consumers: std.ArrayListUnmanaged(*Consumer) = .empty,
    max_consumers: usize,
    gop_cache: ?GopCache = null,
    last_cached_sequence: ?u64 = null,
    cache_source_restarts: u64 = 0,
    frames_delivered: u64 = 0,
    frames_rejected_by_backpressure: u64 = 0,
    cache_dangling_frames: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, max_consumers: usize) Producer {
        std.debug.assert(max_consumers != 0);
        return .{ .allocator = allocator, .max_consumers = max_consumers };
    }

    pub fn initCached(
        allocator: std.mem.Allocator,
        max_consumers: usize,
        gop_capacity: usize,
    ) std.mem.Allocator.Error!Producer {
        if (gop_capacity == 0) return init(allocator, max_consumers);
        return .{
            .allocator = allocator,
            .max_consumers = max_consumers,
            .gop_cache = GopCache.init(allocator, gop_capacity),
        };
    }

    pub fn initCachedBounded(
        allocator: std.mem.Allocator,
        max_consumers: usize,
        gop_capacity_frames: usize,
        gop_capacity_bytes: usize,
    ) Producer {
        std.debug.assert(gop_capacity_frames != 0);
        std.debug.assert(gop_capacity_bytes != 0);
        return .{
            .allocator = allocator,
            .max_consumers = max_consumers,
            .gop_cache = GopCache.initBounded(
                allocator,
                gop_capacity_frames,
                gop_capacity_bytes,
            ),
        };
    }

    pub fn deinit(self: *Producer) void {
        if (self.gop_cache) |*cache| cache.deinit();
        self.consumers.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn consumerCount(self: *const Producer) usize {
        return self.consumers.items.len;
    }

    pub fn cachedFrameCount(self: *const Producer) usize {
        if (self.gop_cache) |*cache| return cache.len();
        return 0;
    }

    pub fn cachedByteCount(self: *const Producer) usize {
        if (self.gop_cache) |*cache| return cache.cached_bytes;
        return 0;
    }

    pub fn gopCacheEnabled(self: *const Producer) bool {
        return self.gop_cache != null;
    }

    pub fn gopResetCount(self: *const Producer) u64 {
        if (self.gop_cache) |*cache| return cache.resets;
        return 0;
    }

    pub fn gopDanglingFrameCount(self: *const Producer) u64 {
        return self.cache_dangling_frames;
    }

    pub fn gopSourceRestartCount(self: *const Producer) u64 {
        return self.cache_source_restarts;
    }

    pub fn gopFrameBudgetRejectionCount(self: *const Producer) u64 {
        if (self.gop_cache) |*cache| return cache.frame_budget_rejections;
        return 0;
    }

    pub fn gopByteBudgetRejectionCount(self: *const Producer) u64 {
        if (self.gop_cache) |*cache| return cache.byte_budget_rejections;
        return 0;
    }

    pub fn replayToConsumer(self: *Producer, consumer: *Consumer) core.Error!void {
        const cache = if (self.gop_cache) |*cache| cache else return;
        var context: ProducerReplayContext = .{ .consumer = consumer };
        try cache.replay(&context, ProducerReplayContext.consume);
    }

    pub fn subscribe(self: *Producer, consumer: *Consumer) (core.Error || std.mem.Allocator.Error)!void {
        for (self.consumers.items) |existing| {
            if (existing == consumer) return error.InvalidState;
        }
        if (self.consumers.items.len >= self.max_consumers) return error.OutOfCapacity;
        try self.consumers.append(self.allocator, consumer);
    }

    pub fn unsubscribe(self: *Producer, consumer: *Consumer) core.Error!void {
        const index = std.mem.indexOfScalar(*Consumer, self.consumers.items, consumer) orelse
            return error.ConsumerNotFound;
        _ = self.consumers.swapRemove(index);
    }

    pub fn publish(self: *Producer, frame: *const Frame, tracks: []const Track) core.Error!void {
        const matching_track = findTrack(tracks, frame.track_id) orelse return error.TrackNotFound;
        if (self.gop_cache) |*cache| {
            if (self.last_cached_sequence) |last_sequence| {
                if (frame.sequence <= last_sequence) {
                    cache.clear();
                    self.cache_source_restarts += 1;
                }
            }
            const cache_result = try cache.pushResult(frame);
            if (cache_result == .rejected_dangling) {
                self.cache_dangling_frames += 1;
            }
            self.last_cached_sequence = frame.sequence;
        }
        var index: usize = 0;
        while (index < self.consumers.items.len) {
            const consumer = self.consumers.items[index];
            if (!consumer.acceptsTrack(matching_track)) {
                index += 1;
                continue;
            }
            var delivered = frame.*;
            delivered.retain();
            consumer.onFrame(&delivered) catch |err| {
                delivered.release();
                if (err == error.OutOfCapacity) {
                    self.frames_rejected_by_backpressure += 1;
                    // A slow consumer is an explicit policy failure here. A
                    // queue-based delivery adapter can choose drop-oldest above
                    // this synchronous fan-out primitive.
                    return err;
                }
                return err;
            };
            delivered.release();
            self.frames_delivered += 1;
            index += 1;
        }
    }
};

const ProducerReplayContext = struct {
    consumer: *Consumer,

    fn consume(pointer: ?*anyopaque, frame: *const Frame) core.Error!void {
        const self: *ProducerReplayContext = @ptrCast(@alignCast(pointer.?));
        try self.consumer.onFrame(frame);
    }
};

/// A logical stream combines a track set, explicit clock, ring and GOP policy.
pub const MediaStream = struct {
    key: StreamKey,
    id: core.StableId,
    allocator: std.mem.Allocator,
    tracks: std.ArrayListUnmanaged(Track) = .empty,
    producer: Producer,
    ring: RingBuffer,
    gop_cache: GopCache,
    clock: MediaClock,
    state: StreamState = .created,
    has_keyframe: bool = false,
    latest_sequence: u64 = 0,
    global_sequence: u64 = 0,

    const Options = struct {
        ring_capacity: usize = 256,
        gop_capacity: usize = 128,
        max_consumers: usize = 128,
        timescale: u32 = 90_000,
        wallclock_origin_ns: u64 = 0,
    };

    pub fn init(allocator: std.mem.Allocator, key: StreamKey, id: core.StableId, options: Options) std.mem.Allocator.Error!MediaStream {
        var stream: MediaStream = .{
            .key = key,
            .id = id,
            .allocator = allocator,
            .producer = Producer.init(allocator, options.max_consumers),
            .ring = try RingBuffer.init(allocator, options.ring_capacity),
            .gop_cache = GopCache.init(allocator, options.gop_capacity),
            .clock = MediaClock.init(options.timescale, options.wallclock_origin_ns),
        };
        errdefer stream.ring.deinit();
        return stream;
    }

    pub fn deinit(self: *MediaStream) void {
        for (self.tracks.items) |_| {}
        self.tracks.deinit(self.allocator);
        self.producer.deinit();
        self.ring.deinit();
        self.gop_cache.deinit();
        self.state = .closed;
    }

    pub fn trackCount(self: *const MediaStream) usize {
        return self.tracks.items.len;
    }

    pub fn track(self: *const MediaStream, id: u16) ?*const Track {
        for (self.tracks.items) |*candidate| {
            if (candidate.id == id) return candidate;
        }
        return null;
    }

    pub fn addTrack(self: *MediaStream, incoming: Track) core.Error!void {
        if (self.track(incoming.id) != null) return error.InvalidState;
        if (self.tracks.items.len >= std.math.maxInt(u16)) return error.OutOfCapacity;
        try self.tracks.append(self.allocator, incoming);
    }

    pub fn makeReady(self: *MediaStream) core.Error!void {
        if (self.tracks.items.len == 0) return error.InvalidState;
        self.state = .live;
    }

    pub fn publish(self: *MediaStream, frame: Frame) (core.Error || std.mem.Allocator.Error)!void {
        if (self.state != .live) return error.InvalidState;
        const matching_track = self.track(frame.track_id) orelse return error.TrackNotFound;
        if (frame.presentation.clock_rate != matching_track.clock_rate) return error.InvalidArgument;
        if (matching_track.expectsKeyframes() and !self.has_keyframe and !frame.flags.keyframe) {
            return error.InvalidState;
        }
        if (self.latest_sequence != 0 and frame.sequence <= self.latest_sequence) return error.Discontinuity;
        self.latest_sequence = frame.sequence;
        try self.clock.observe(frame.presentation.ticks, frame.wallclock_ns);
        var candidate = frame;
        self.global_sequence += 1;
        candidate.sequence = self.global_sequence;
        try self.ring.push(&candidate);
        _ = try self.gop_cache.pushResult(&candidate);
        if (candidate.flags.keyframe) self.has_keyframe = true;
        try self.producer.publish(&candidate, self.tracks.items);
    }

    pub fn replayToLatestConsumer(self: *MediaStream) core.Error!void {
        if (self.producer.consumerCount() == 0) return error.ConsumerNotFound;
        const consumer = self.producer.consumers.items[self.producer.consumerCount() - 1];
        var context: ReplayContext = .{ .consumer = consumer };
        try self.gop_cache.replay(&context, ReplayContext.consume);
    }

    const ReplayContext = struct {
        consumer: *Consumer,

        fn consume(pointer: ?*anyopaque, frame: *const Frame) core.Error!void {
            const self: *ReplayContext = @ptrCast(@alignCast(pointer.?));
            try self.consumer.onFrame(frame);
        }
    };
};

fn findTrack(tracks: []const Track, id: u16) ?*const Track {
    for (tracks) |*track| {
        if (track.id == id) return track;
    }
    return null;
}

const CountingConsumer = struct {
    frames: usize = 0,
    keyframes: usize = 0,
    bytes: usize = 0,
    accepted_track: u16,

    fn consumer(self: *CountingConsumer) Consumer {
        return .{
            .id = 1,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = accepts,
                .onFrame = consume,
            },
        };
    }

    fn accepts(pointer: *anyopaque, track: *const Track) bool {
        const self: *CountingConsumer = @ptrCast(@alignCast(pointer));
        return track.id == self.accepted_track;
    }

    fn consume(pointer: *anyopaque, frame: *const Frame) core.Error!void {
        const self: *CountingConsumer = @ptrCast(@alignCast(pointer));
        if (self.frames >= 16) return error.OutOfCapacity;
        self.frames += 1;
        if (frame.flags.keyframe) self.keyframes += 1;
        self.bytes += frame.bytes().len;
    }
};

fn makeFrame(allocator: std.mem.Allocator, track_id: u16, keyframe: bool) std.mem.Allocator.Error!Frame {
    const payload = try net.Packet.allocate(allocator, 8);
    @memset(payload.bytes(), @intCast(track_id));
    return .{
        .track_id = track_id,
        .sequence = 0,
        .presentation = .{ .ticks = if (keyframe) 3_000 else 0, .clock_rate = 90_000 },
        .duration_ticks = 3_000,
        .wallclock_ns = if (keyframe) 1 else 0,
        .flags = .{ .keyframe = keyframe },
        .payload = payload,
    };
}

test "producer fans out and respects track filters without leaks" {
    var producer = Producer.init(std.testing.allocator, 4);
    defer producer.deinit();
    var video: CountingConsumer = .{ .accepted_track = 1 };
    var audio: CountingConsumer = .{ .accepted_track = 2 };
    var video_consumer = video.consumer();
    var audio_consumer = audio.consumer();
    try producer.subscribe(&video_consumer);
    try producer.subscribe(&audio_consumer);
    try std.testing.expectEqual(@as(usize, 2), producer.consumerCount());

    const tracks = [_]Track{
        Track.init(1, .video, .h264, .annexb_elementary, 90_000),
        Track.init(2, .audio, .opus, .rtp_opus, 48_000),
    };
    var frame = try makeFrame(std.testing.allocator, 1, true);
    defer frame.release();
    try producer.publish(&frame, &tracks);
    var audio_frame = try makeFrame(std.testing.allocator, 2, false);
    defer audio_frame.release();
    try producer.publish(&audio_frame, &tracks);
    try std.testing.expectEqual(@as(usize, 1), video.frames);
    try std.testing.expectEqual(@as(usize, 1), audio.frames);
    try std.testing.expectEqual(@as(u32, 1), frame.payload.buffer.referenceCount());
}

test "cached producer replays keyframe-aligned GOP to late consumer" {
    var producer = try Producer.initCached(std.testing.allocator, 4, 4);
    defer producer.deinit();
    const tracks = [_]Track{
        Track.init(1, .video, .h264, .annexb_elementary, 90_000),
    };
    var before: CountingConsumer = .{ .accepted_track = 1 };
    var before_consumer = before.consumer();

    var frame = try makeFrame(std.testing.allocator, 1, false);
    defer frame.release();
    frame.sequence = 1;
    try producer.publish(&frame, &tracks);
    try std.testing.expectEqual(@as(usize, 0), producer.cachedFrameCount());
    try std.testing.expectEqual(@as(u64, 1), producer.cache_dangling_frames);

    var sequence: u64 = 2;
    while (sequence < 5) : (sequence += 1) {
        frame.sequence = sequence;
        frame.flags.keyframe = sequence == 2;
        try producer.publish(&frame, &tracks);
    }
    try std.testing.expectEqual(@as(usize, 3), producer.cachedFrameCount());

    try producer.subscribe(&before_consumer);
    try producer.replayToConsumer(&before_consumer);
    try std.testing.expectEqual(@as(usize, 3), before.frames);
    try std.testing.expectEqual(@as(usize, 1), before.keyframes);

    frame.sequence = 1;
    frame.flags.keyframe = false;
    try producer.publish(&frame, &tracks);
    try std.testing.expectEqual(@as(u64, 1), producer.gopSourceRestartCount());
    try std.testing.expectEqual(@as(usize, 0), producer.cachedFrameCount());
    try std.testing.expectEqual(@as(u64, 2), producer.cache_dangling_frames);

    frame.sequence = 2;
    frame.flags.keyframe = true;
    try producer.publish(&frame, &tracks);
    try std.testing.expectEqual(@as(usize, 1), producer.cachedFrameCount());
    try std.testing.expectEqual(@as(u64, 1), producer.gopSourceRestartCount());
}

test "media stream publishes through ring and gop and replays new consumers" {
    const key: StreamKey = .{ .tenant = "tenant", .namespace = "live", .stream_id = "camera" };
    var prng = std.Random.DefaultPrng.init(0x726976756c6574);
    var stream = try MediaStream.init(std.testing.allocator, key, core.StableId.generate(prng.random()), .{
        .ring_capacity = 4,
        .gop_capacity = 8,
    });
    defer stream.deinit();
    try stream.addTrack(Track.init(1, .video, .h264, .annexb_elementary, 90_000));
    try stream.makeReady();

    // First frame must provide a decoder entry point.
    var before_keyframe = try makeFrame(std.testing.allocator, 1, false);
    defer before_keyframe.release();
    try std.testing.expectError(error.InvalidState, stream.publish(before_keyframe));
    var source = try makeFrame(std.testing.allocator, 1, true);
    defer source.release();
    var sequence: u64 = 1;
    while (sequence <= 3) : (sequence += 1) {
        source.sequence = sequence;
        source.flags.keyframe = sequence == 1;
        source.presentation.ticks = sequence * 3_000;
        source.wallclock_ns = sequence * 33 * std.time.ns_per_ms;
        try stream.publish(source);
    }
    try std.testing.expectEqual(@as(usize, 3), stream.ring.len());
    try std.testing.expectEqual(@as(usize, 3), stream.gop_cache.len());
    try std.testing.expectEqual(@as(u64, 0), stream.producer.frames_delivered);

    var late: CountingConsumer = .{ .accepted_track = 1 };
    var late_consumer = late.consumer();
    try stream.producer.subscribe(&late_consumer);
    try stream.replayToLatestConsumer();
    try std.testing.expectEqual(@as(usize, 3), late.frames);
    try std.testing.expectEqual(@as(usize, 1), late.keyframes);
    try std.testing.expectEqual(@as(u32, 7), source.payload.buffer.referenceCount());
}

test "media stream keeps publishing after its gop cache clears on capacity" {
    const key: StreamKey = .{ .tenant = "tenant", .namespace = "live", .stream_id = "bounded" };
    var prng = std.Random.DefaultPrng.init(0x676f706361636865);
    var stream = try MediaStream.init(std.testing.allocator, key, core.StableId.generate(prng.random()), .{
        .ring_capacity = 4,
        .gop_capacity = 2,
        .max_consumers = 1,
    });
    defer stream.deinit();
    try stream.addTrack(Track.init(1, .video, .h264, .annexb_elementary, 90_000));
    try stream.makeReady();
    var counting: CountingConsumer = .{ .accepted_track = 1 };
    var consumer = counting.consumer();
    try stream.producer.subscribe(&consumer);

    var frame = try makeFrame(std.testing.allocator, 1, true);
    defer frame.release();
    var sequence: u64 = 1;
    while (sequence <= 4) : (sequence += 1) {
        frame.sequence = sequence;
        frame.flags.keyframe = sequence == 1;
        frame.presentation.ticks = sequence * 3_000;
        frame.wallclock_ns = sequence * 33 * std.time.ns_per_ms;
        try stream.publish(frame);
    }
    try std.testing.expectEqual(@as(usize, 4), counting.frames);
    try std.testing.expectEqual(@as(usize, 0), stream.gop_cache.len());
    try std.testing.expectEqual(@as(u64, 1), stream.gop_cache.frame_budget_rejections);
}
