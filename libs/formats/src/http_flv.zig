const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const flv = @import("flv.zig");

pub const HttpFlvError = flv.FlvError || core.Error || std.mem.Allocator.Error || error{
    UnsupportedCodec,
    UnknownTrack,
    WriteFailed,
};

pub const BackpressurePolicy = struct {
    high_watermark: usize,
    low_watermark: usize,

    pub fn init(high_watermark: usize, low_watermark: usize) BackpressurePolicy {
        std.debug.assert(high_watermark != 0);
        std.debug.assert(low_watermark <= high_watermark);
        return .{ .high_watermark = high_watermark, .low_watermark = low_watermark };
    }

    pub fn shouldStop(self: BackpressurePolicy, queued: usize) bool {
        return queued >= self.high_watermark;
    }

    pub fn shouldResume(self: BackpressurePolicy, queued: usize) bool {
        return queued <= self.low_watermark;
    }
};

pub const QueueError = error{ QueueFull, OutOfMemory };

/// Bounded FIFO for encoded FLV tags consumed by one slow HTTP client.
///
/// The queue intentionally blocks the producer rather than dropping tags:
/// dropping an H264/AAC stream would break decoder continuity. `shouldResume`
/// tells a runner when the producer may continue after draining.
pub const DeliveryQueue = struct {
    allocator: std.mem.Allocator,
    policy: BackpressurePolicy,
    frames: std.ArrayListUnmanaged([]u8) = .empty,
    closed: bool = false,

    pub fn init(allocator: std.mem.Allocator, policy: BackpressurePolicy) DeliveryQueue {
        return .{ .allocator = allocator, .policy = policy };
    }

    pub fn deinit(self: *DeliveryQueue) void {
        for (self.frames.items) |frame| self.allocator.free(frame);
        self.frames.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn len(self: *const DeliveryQueue) usize {
        return self.frames.items.len;
    }

    pub fn isBlocked(self: *const DeliveryQueue) bool {
        return self.policy.shouldStop(self.frames.items.len);
    }

    pub fn shouldResume(self: *const DeliveryQueue) bool {
        return self.policy.shouldResume(self.frames.items.len);
    }

    /// Takes ownership of `wire`; the queue owns it until `pop`.
    pub fn pushOwned(self: *DeliveryQueue, wire: []u8) QueueError!void {
        if (self.closed) {
            return error.QueueFull;
        }
        if (self.frames.items.len >= self.policy.high_watermark) {
            return error.QueueFull;
        }
        try self.frames.append(self.allocator, wire);
    }

    pub fn push(
        self: *DeliveryQueue,
        allocator: std.mem.Allocator,
        wire: []const u8,
    ) (QueueError || std.mem.Allocator.Error)!void {
        if (self.closed) return error.QueueFull;
        const copy = try allocator.dupe(u8, wire);
        self.pushOwned(copy) catch |err| {
            allocator.free(copy);
            return err;
        };
    }

    pub fn pop(self: *DeliveryQueue) ?[]u8 {
        if (self.frames.items.len == 0) return null;
        return self.frames.orderedRemove(0);
    }

    pub fn close(self: *DeliveryQueue) void {
        self.closed = true;
    }
};

pub const TrackConfig = struct {
    track_id: u16,
    kind: media.TrackKind,
    codec: media.Codec,
};

/// Sans-I/O HTTP-FLV delivery state.
///
/// It emits HTTP response headers followed by a live FLV byte stream. It does
/// not own a socket, select a client, or perform codec decoding. Video payloads
/// are reconstructed as AVC/AVCC FLV bodies and AAC payloads as AAC/FLV bodies.
pub const HttpFlvDelivery = struct {
    allocator: std.mem.Allocator,
    tracks: []const TrackConfig,
    video_sequence: ?[]u8 = null,
    audio_sequence: ?[]u8 = null,
    tags_emitted: u64 = 0,
    bytes_emitted: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, tracks: []const TrackConfig) HttpFlvDelivery {
        return .{ .allocator = allocator, .tracks = tracks };
    }

    pub fn deinit(self: *HttpFlvDelivery) void {
        if (self.video_sequence) |video| self.allocator.free(video);
        if (self.audio_sequence) |audio| self.allocator.free(audio);
        self.* = undefined;
    }

    pub fn admitSequence(self: *HttpFlvDelivery, kind: media.TrackKind, payload: []const u8) HttpFlvError!void {
        if (payload.len == 0) return error.ProtocolViolation;
        const owned = try self.allocator.dupe(u8, payload);
        errdefer self.allocator.free(owned);
        switch (kind) {
            .video => {
                if (self.video_sequence) |old| self.allocator.free(old);
                self.video_sequence = owned;
            },
            .audio => {
                if (self.audio_sequence) |old| self.allocator.free(old);
                self.audio_sequence = owned;
            },
            else => return error.UnsupportedCodec,
        }
    }

    pub fn sequence(self: *const HttpFlvDelivery, kind: media.TrackKind) ?[]const u8 {
        return switch (kind) {
            .video => self.video_sequence,
            .audio => self.audio_sequence,
            else => null,
        };
    }

    pub fn httpHeaders(self: *const HttpFlvDelivery, allocator: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        _ = self;
        return std.fmt.allocPrint(
            allocator,
            "HTTP/1.1 200 OK\r\n" ++
                "Content-Type: video/x-flv\r\n" ++
                "Cache-Control: no-cache, no-store\r\n" ++
                "Connection: close\r\n" ++
                "Access-Control-Allow-Origin: *\r\n\r\n",
            .{},
        );
    }

    /// Renders HTTP response headers followed by the FLV file header, initial
    /// previous-tag-size and all admitted codec sequence tags.
    pub fn start(self: *const HttpFlvDelivery, allocator: std.mem.Allocator) (HttpFlvError || error{WriteFailed})![]u8 {
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;
        const headers = try self.httpHeaders(allocator);
        defer allocator.free(headers);
        try writer.writeAll(headers);
        const file_header = try flv.encodeHeader(allocator, .{
            .version = 1,
            .audio = self.audio_sequence != null,
            .video = self.video_sequence != null,
            .data_offset = flv.header_length,
        });
        defer allocator.free(file_header);
        try writer.writeAll(file_header);
        try writeU32(writer, 0);
        if (self.video_sequence) |video_sequence_tag| {
            const tag: flv.Tag = .{ .type = .video, .timestamp_ms = 0, .stream_id = 0, .payload = video_sequence_tag };
            try flv.encodeTagInto(writer, tag);
        }
        if (self.audio_sequence) |audio_sequence_tag| {
            const tag: flv.Tag = .{ .type = .audio, .timestamp_ms = 0, .stream_id = 0, .payload = audio_sequence_tag };
            try flv.encodeTagInto(writer, tag);
        }
        return output.toOwnedSlice();
    }

    pub fn appendFrame(self: *HttpFlvDelivery, allocator: std.mem.Allocator, frame: *const media.Frame) HttpFlvError![]u8 {
        const config = self.configForTrack(frame.track_id) orelse return error.UnknownTrack;
        const payload = frame.bytes();
        var body: std.ArrayListUnmanaged(u8) = .empty;
        defer body.deinit(allocator);
        switch (config.kind) {
            .video => switch (config.codec) {
                .h264 => {
                    const first_byte: u8 = if (frame.flags.keyframe) 0x17 else 0x27;
                    try body.append(allocator, first_byte);
                    try body.append(allocator, 0x01);
                    try body.appendSlice(allocator, &.{ 0, 0, 0 });
                    try body.appendSlice(allocator, payload);
                },
                else => return error.UnsupportedCodec,
            },
            .audio => switch (config.codec) {
                .aac => {
                    try body.append(allocator, 0xaf);
                    try body.append(allocator, 0x01);
                    try body.appendSlice(allocator, payload);
                },
                .pcm_s16le => {
                    try body.append(allocator, 0x20);
                    try body.appendSlice(allocator, payload);
                },
                else => return error.UnsupportedCodec,
            },
            else => return error.UnsupportedCodec,
        }

        const tag: flv.Tag = .{
            .type = if (config.kind == .video) .video else .audio,
            .timestamp_ms = timestampMilliseconds(frame),
            .stream_id = 0,
            .payload = body.items,
        };
        const wire = try flv.encodeTag(allocator, tag);
        self.tags_emitted += 1;
        self.bytes_emitted += wire.len;
        return wire;
    }

    /// Replays a keyframe-aligned GOP cache before attaching a live consumer.
    pub fn replayGop(
        self: *HttpFlvDelivery,
        allocator: std.mem.Allocator,
        cache: *media.GopCache,
    ) HttpFlvError!usize {
        const Context = struct {
            delivery: *HttpFlvDelivery,
            allocator: std.mem.Allocator,
            count: usize,

            fn consume(pointer: ?*anyopaque, frame: *const media.Frame) core.Error!void {
                const context: *@This() = @ptrCast(@alignCast(pointer.?));
                const wire = context.delivery.appendFrame(context.allocator, frame) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidState,
                };
                context.allocator.free(wire);
                context.count += 1;
            }
        };
        var context: Context = .{ .delivery = self, .allocator = allocator, .count = 0 };
        try cache.replay(&context, Context.consume);
        return context.count;
    }

    fn configForTrack(self: *const HttpFlvDelivery, track_id: u16) ?*const TrackConfig {
        for (self.tracks) |*config| {
            if (config.track_id == track_id) return config;
        }
        return null;
    }
};

fn timestampMilliseconds(frame: *const media.Frame) u32 {
    const clock_rate = if (frame.presentation.clock_rate == 0) 1 else frame.presentation.clock_rate;
    const milliseconds = (frame.presentation.ticks * 1000) / clock_rate;
    return @intCast(@min(milliseconds, std.math.maxInt(u32)));
}

fn writeU32(writer: *std.Io.Writer, value: u32) (std.mem.Allocator.Error || error{WriteFailed})!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    try writer.writeAll(&bytes);
}

fn makePayload(allocator: std.mem.Allocator, bytes: []const u8) std.mem.Allocator.Error!media.Frame {
    const packet = try net.Packet.allocate(allocator, bytes.len);
    @memcpy(packet.bytes(), bytes);
    return .{
        .track_id = 1,
        .sequence = 1,
        .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
        .duration_ticks = 3_000,
        .wallclock_ns = 0,
        .flags = .{ .keyframe = true },
        .payload = packet,
    };
}

test "HTTP-FLV start emits HTTP and FLV headers plus codec sequence tags" {
    var delivery = HttpFlvDelivery.init(std.testing.allocator, &.{
        .{ .track_id = 1, .kind = .video, .codec = .h264 },
    });
    defer delivery.deinit();
    const video_sequence = [_]u8{ 0x17, 0x00, 0, 0, 0, 0x01, 0x64, 0x00, 0x28 };
    try delivery.admitSequence(.video, &video_sequence);
    const wire = try delivery.start(std.testing.allocator);
    defer std.testing.allocator.free(wire);
    try std.testing.expect(std.mem.startsWith(u8, wire, "HTTP/1.1 200 OK\r\nContent-Type: video/x-flv\r\n"));
    const body_offset = std.mem.indexOf(u8, wire, "\r\n\r\n").? + 4;
    const header = try flv.parseHeader(wire[body_offset..]);
    try std.testing.expect(header.video);
    const cursor = body_offset + flv.header_length + flv.previous_tag_size_length;
    const tag = try flv.parseTag(wire[cursor..]);
    try std.testing.expectEqual(flv.TagType.video, tag.type);
    try std.testing.expectEqualSlices(u8, &video_sequence, tag.payload);
}

test "HTTP-FLV reconstructs and parses H264 and AAC coded tags" {
    var delivery = HttpFlvDelivery.init(std.testing.allocator, &.{
        .{ .track_id = 1, .kind = .video, .codec = .h264 },
        .{ .track_id = 2, .kind = .audio, .codec = .aac },
    });
    defer delivery.deinit();
    var video_frame = try makePayload(std.testing.allocator, "AVC");
    defer video_frame.release();
    var audio: media.Frame = video_frame;
    audio.track_id = 2;
    audio.presentation = .{ .ticks = 48_000, .clock_rate = 48_000 };
    audio.flags.keyframe = false;
    const video_wire = try delivery.appendFrame(std.testing.allocator, &video_frame);
    defer std.testing.allocator.free(video_wire);
    const audio_wire = try delivery.appendFrame(std.testing.allocator, &audio);
    defer std.testing.allocator.free(audio_wire);

    const video_tag = try flv.parseTag(video_wire);
    try std.testing.expectEqual(flv.TagType.video, video_tag.type);
    try std.testing.expectEqual(@as(u32, 1000), video_tag.timestamp_ms);
    try std.testing.expectEqual(@as(u8, 0x17), video_tag.payload[0]);
    try std.testing.expectEqualStrings("AVC", video_tag.payload[5..]);
    const audio_tag = try flv.parseTag(audio_wire);
    try std.testing.expectEqual(flv.TagType.audio, audio_tag.type);
    try std.testing.expectEqual(@as(u32, 1000), audio_tag.timestamp_ms);
    try std.testing.expectEqual(@as(u8, 0xaf), audio_tag.payload[0]);
    try std.testing.expectEqualStrings("AVC", audio_tag.payload[2..]);
}

test "HTTP-FLV replays keyframe-aligned GOP before live frames" {
    var delivery = HttpFlvDelivery.init(std.testing.allocator, &.{
        .{ .track_id = 1, .kind = .video, .codec = .h264 },
    });
    defer delivery.deinit();
    var cache = media.GopCache.init(std.testing.allocator, 3);
    defer cache.deinit();
    var keyframe = try makePayload(std.testing.allocator, "KEY");
    defer keyframe.release();
    var interframe = keyframe;
    interframe.sequence = 2;
    interframe.flags.keyframe = false;
    interframe.presentation.ticks = 93_000;
    try std.testing.expectEqual(
        media.GopCache.PushResult.cached,
        try cache.pushResult(&keyframe),
    );
    try std.testing.expectEqual(
        media.GopCache.PushResult.cached,
        try cache.pushResult(&interframe),
    );
    const emitted = try delivery.replayGop(std.testing.allocator, &cache);
    try std.testing.expectEqual(@as(usize, 2), emitted);
    try std.testing.expectEqual(@as(u64, 2), delivery.tags_emitted);
}

test "bounded HTTP-FLV delivery queue applies backpressure and resumes" {
    var delivery = HttpFlvDelivery.init(std.testing.allocator, &.{
        .{ .track_id = 1, .kind = .video, .codec = .h264 },
    });
    defer delivery.deinit();
    var queue = DeliveryQueue.init(std.testing.allocator, BackpressurePolicy.init(8, 4));
    defer queue.deinit();

    var processed: usize = 0;
    var blocked: usize = 0;
    var resumed: usize = 0;
    var index: usize = 0;
    while (index < 10_000) : (index += 1) {
        var frame = try makePayload(std.testing.allocator, "frame");
        defer frame.release();
        frame.sequence = index;
        frame.flags.keyframe = index == 0;
        frame.presentation.ticks = @min(index * 3_000, std.math.maxInt(u64));

        const wire = try delivery.appendFrame(std.testing.allocator, &frame);
        defer std.testing.allocator.free(wire);
        if (queue.push(std.testing.allocator, wire)) |_| {
            processed += 1;
        } else |err| switch (err) {
            error.QueueFull => {
                blocked += 1;
                // A slow HTTP consumer drains only one frame per scheduling turn.
                while (!queue.shouldResume()) {
                    const consumed = queue.pop().?;
                    std.testing.allocator.free(consumed);
                }
                resumed += 1;
                try queue.push(std.testing.allocator, wire);
                processed += 1;
            },
            else => return err,
        }
    }

    try std.testing.expectEqual(@as(usize, 10_000), processed);
    try std.testing.expect(blocked > 0);
    try std.testing.expect(resumed > 0);
    while (queue.pop()) |frame| std.testing.allocator.free(frame);
    try std.testing.expectEqual(@as(usize, 0), queue.len());
    try std.testing.expect(!queue.isBlocked());
    try std.testing.expect(queue.shouldResume());
    try std.testing.expectEqual(@as(u64, 10_000), delivery.tags_emitted);
}
