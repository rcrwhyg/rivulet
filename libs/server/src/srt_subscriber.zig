const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const registry_mod = @import("registry.zig");
const session_mod = @import("srt_media_session.zig");
const crypto = @import("rivulet-crypto-transport");
const rivulet_srt = @import("rivulet_srt");

pub const Error = core.Error || error{
    NotSubscriber,
    AlreadySubscribed,
};

/// Bridges Rivulet media frames into an established SRT subscriber session.
/// The media callback only packetizes and stages bounded outbound datagrams;
/// the transport adapter calls `popOutbound` and owns the returned wires.
pub const SrtSubscriberBridge = struct {
    allocator: std.mem.Allocator,
    session: *session_mod.SrtMediaServerSession,
    pipeline: *media.Pipeline,
    maximum_queued_frames: usize,
    maximum_queued_payload_bytes: usize,
    consumer: media.Consumer = undefined,
    outgoing: std.ArrayListUnmanaged(crypto.srt_session.OutboundFrame) = .empty,
    queued_payload_bytes: usize = 0,
    frames_enqueued: u64 = 0,
    frames_rejected: u64 = 0,
    frames_before_keyframe: u64 = 0,
    source_restarts: u64 = 0,
    restart_frames_discarded: u64 = 0,
    awaiting_keyframe: bool = true,
    last_frame_sequence: ?u64 = null,
    subscribed: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        session: *session_mod.SrtMediaServerSession,
        pipeline: *media.Pipeline,
        maximum_queued_frames: usize,
        maximum_queued_payload_bytes: usize,
    ) Error!SrtSubscriberBridge {
        if (maximum_queued_frames == 0 or maximum_queued_frames > 16_384) {
            return error.InvalidArgument;
        }
        if (maximum_queued_payload_bytes == 0 or
            maximum_queued_payload_bytes > 256 * 1024 * 1024) return error.InvalidArgument;
        return .{
            .allocator = allocator,
            .session = session,
            .pipeline = pipeline,
            .maximum_queued_frames = maximum_queued_frames,
            .maximum_queued_payload_bytes = maximum_queued_payload_bytes,
        };
    }

    pub fn deinit(self: *SrtSubscriberBridge) void {
        if (self.subscribed) {
            self.pipeline.unsubscribe(&self.consumer) catch |err| switch (err) {
                else => std.debug.assert(false),
            };
            self.subscribed = false;
        }
        for (self.outgoing.items) |*frame| frame.deinit(self.allocator);
        self.outgoing.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn subscribe(self: *SrtSubscriberBridge) Error!void {
        if (self.subscribed) return error.AlreadySubscribed;
        const role = self.session.role orelse return error.NotSubscriber;
        if (role != .subscriber) return error.NotSubscriber;
        if (self.session.state != .established and self.session.state != .live) {
            return error.InvalidState;
        }
        self.consumer = .{
            .id = 1,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = acceptsTrack,
                .onFrame = onFrame,
            },
        };
        try self.pipeline.subscribe(&self.consumer);
        self.subscribed = true;
        self.awaiting_keyframe = self.session.options.track.kind == .video;
    }

    pub fn replayCached(self: *SrtSubscriberBridge) Error!void {
        if (!self.subscribed) return error.NotSubscriber;
        try self.pipeline.replayToConsumer(&self.consumer);
    }

    pub fn queuedFrames(self: *const SrtSubscriberBridge) usize {
        return self.outgoing.items.len;
    }

    pub fn queuedPayloadBytes(self: *const SrtSubscriberBridge) usize {
        return self.queued_payload_bytes;
    }

    /// Transfers one packetized message to the caller. The caller must release
    /// every returned wire through `OutboundFrame.deinit` after UDP send.
    pub fn popOutbound(self: *SrtSubscriberBridge) ?crypto.srt_session.OutboundFrame {
        if (self.outgoing.items.len == 0) return null;
        const frame = self.outgoing.orderedRemove(0);
        self.queued_payload_bytes -= payloadBytes(frame);
        return frame;
    }

    fn acceptsTrack(pointer: *anyopaque, track: *const media.Track) bool {
        const self: *SrtSubscriberBridge = @ptrCast(@alignCast(pointer));
        return track.id == self.session.options.track.id;
    }

    fn onFrame(pointer: *anyopaque, frame: *const media.Frame) core.Error!void {
        const self: *SrtSubscriberBridge = @ptrCast(@alignCast(pointer));
        if (self.last_frame_sequence) |last_sequence| {
            if (frame.sequence <= last_sequence) {
                self.source_restarts += 1;
                const discarded = self.outgoing.items.len;
                for (self.outgoing.items) |*queued_frame| queued_frame.deinit(self.allocator);
                self.outgoing.clearRetainingCapacity();
                self.queued_payload_bytes = 0;
                self.restart_frames_discarded += discarded;
                self.awaiting_keyframe = self.session.options.track.kind == .video;
            }
        }
        self.last_frame_sequence = frame.sequence;
        if (self.awaiting_keyframe) {
            if (!frame.flags.keyframe) {
                self.frames_before_keyframe += 1;
                return;
            }
            self.awaiting_keyframe = false;
        }
        // Drop the newest frame for this slow subscriber without failing the
        // shared fan-out, publisher session or faster subscribers.
        if (self.outgoing.items.len >= self.maximum_queued_frames or
            frame.bytes().len > self.maximum_queued_payload_bytes -| self.queued_payload_bytes)
        {
            self.frames_rejected += 1;
            return;
        }
        self.outgoing.ensureUnusedCapacity(self.allocator, 1) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
        };
        const timestamp_microseconds = frameTimestampMicroseconds(frame);
        const outbound = self.session.enqueueFrame(self.allocator, .{
            .payload = frame.bytes(),
            .message_number = @truncate(frame.sequence & rivulet_srt.framing.message_mask),
            .timestamp_microseconds = timestamp_microseconds,
            .enqueued_at_microseconds = frame.wallclock_ns / std.time.ns_per_us,
        }, frame.wallclock_ns) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.frames_rejected += 1;
                return;
            },
        };
        self.outgoing.appendAssumeCapacity(outbound);
        self.queued_payload_bytes += frame.bytes().len;
        self.frames_enqueued += 1;
    }
};

fn frameTimestampMicroseconds(frame: *const media.Frame) u32 {
    const microseconds = (@as(u128, frame.presentation.ticks) * std.time.us_per_s) /
        frame.presentation.clock_rate;
    return @truncate(microseconds);
}

fn payloadBytes(frame: crypto.srt_session.OutboundFrame) usize {
    if (frame.packets.len == 0) return 0;
    var total: usize = 0;
    for (frame.packets) |wire| total += wire.len - rivulet_srt.framing.header_length;
    return total;
}

const CountingPublisher = struct {
    frames: usize = 0,

    fn publish(
        self: *CountingPublisher,
        pipeline: *media.Pipeline,
        tracks: []const media.Track,
        keyframe: bool,
        sequence: u64,
    ) !void {
        var payload = try @import("rivulet-net").Packet.allocate(std.testing.allocator, 3_000);
        defer payload.release();
        @memset(payload.bytes(), 0x42);
        var frame: media.Frame = .{
            .track_id = 1,
            .sequence = sequence,
            .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
            .duration_ticks = 0,
            .wallclock_ns = 5_000,
            .flags = .{ .keyframe = keyframe },
            .payload = payload,
        };
        try pipeline.publish(&frame, tracks);
        self.frames += 1;
    }
};

test "SRT subscriber bridge packetizes media frames into bounded outbound queue" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(5001);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(5002);
    var registry = registry_mod.Registry.init(
        allocator,
        4,
        4,
        4,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "srt-playback",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = try crypto.srt_stream_id.formatStreamId(allocator, stream_key, .subscriber);
    defer allocator.free(stream_id);
    var caller = try rivulet_srt.handshake.CallerHandshake.init(.{
        .caller_socket_id = 0x1111_1111,
        .initial_sequence = 100,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = stream_id,
        .advertised_cipher = .none,
    });
    defer caller.deinit();
    var pipeline = media.Pipeline.init(allocator, 4);
    defer pipeline.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
    };
    var session = try session_mod.SrtMediaServerSession.init(
        allocator,
        &registry,
        &pipeline,
        .{
            .local_socket_id = 0x5352_5400,
            .local_address = .{ 0x7f00_0001, 0, 0, 0 },
            .local_port = 9710,
            .advertised_cipher = .aes_128,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .cookie_secret = "srt-cookie-secret",
        },
        .{
            .track = tracks[0],
            .local_initial_sequence = 500,
        },
    );
    defer session.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };
    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    var induction_outcome = try session.handleHandshake(allocator, induction.wire, peer_address, 1, 2);
    defer induction_outcome.deinit(allocator);
    var conclusion = (try caller.handleResponse(
        allocator,
        induction_outcome.wire,
        peer_address,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);
    var established = try session.handleHandshake(allocator, conclusion.wire, peer_address, 1, 3);
    defer established.deinit(allocator);
    const confirmation = try caller.handleResponse(
        allocator,
        established.wire,
        peer_address,
        300,
        300,
    );
    try std.testing.expect(confirmation == null);
    try std.testing.expectEqual(crypto.srt_stream_id.StreamRole.subscriber, session.role.?);

    var bridge = try SrtSubscriberBridge.init(allocator, &session, &pipeline, 1, 8_000);
    defer bridge.deinit();
    try bridge.subscribe();
    var publisher: CountingPublisher = .{};
    try publisher.publish(&pipeline, &tracks, false, 77);
    try std.testing.expectEqual(@as(usize, 1), publisher.frames);
    try std.testing.expectEqual(@as(usize, 0), bridge.queuedFrames());
    try std.testing.expectEqual(@as(u64, 1), bridge.frames_before_keyframe);

    try publisher.publish(&pipeline, &tracks, true, 78);
    try std.testing.expectEqual(@as(usize, 2), publisher.frames);
    try std.testing.expectEqual(session_mod.State.live, session.state);
    try std.testing.expectEqual(@as(usize, 1), bridge.queuedFrames());
    try std.testing.expectEqual(@as(u64, 1), bridge.frames_enqueued);
    try std.testing.expectEqual(@as(u64, 0), bridge.frames_rejected);

    try publisher.publish(&pipeline, &tracks, true, 79);
    try std.testing.expectEqual(@as(usize, 3), publisher.frames);
    try std.testing.expectEqual(@as(usize, 1), bridge.queuedFrames());
    try std.testing.expectEqual(@as(u64, 1), bridge.frames_enqueued);
    try std.testing.expectEqual(@as(u64, 1), bridge.frames_rejected);
    try std.testing.expectEqual(session_mod.State.live, session.state);

    var outbound = bridge.popOutbound().?;
    defer outbound.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 3), outbound.packets.len);
    const first = try rivulet_srt.framing.parseExact(outbound.packets[0]);
    try std.testing.expectEqual(rivulet_srt.framing.PacketPosition.first, first.data.position);
    try std.testing.expectEqual(@as(u32, 78), first.data.message_number);
    try std.testing.expectEqual(@as(u32, 1_000_000), first.data.timestamp_microseconds);
    try std.testing.expectEqual(@as(usize, 0), bridge.queuedFrames());
    try std.testing.expectEqual(@as(usize, 0), bridge.queuedPayloadBytes());
}

test "SRT subscriber bridge replays cached GOP for late subscribers" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(5005);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        16,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(5006);
    var registry = registry_mod.Registry.init(
        allocator,
        2,
        4,
        2,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "srt-late-join",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        stream_key,
        .subscriber,
    );
    defer allocator.free(stream_id);
    var caller = try rivulet_srt.handshake.CallerHandshake.init(.{
        .caller_socket_id = 0x1111_1111,
        .initial_sequence = 100,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = stream_id,
        .advertised_cipher = .none,
    });
    defer caller.deinit();
    var pipeline = try media.Pipeline.initCached(allocator, 4, 4);
    defer pipeline.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
    };
    var session = try session_mod.SrtMediaServerSession.init(
        allocator,
        &registry,
        &pipeline,
        .{
            .local_socket_id = 0x5352_5400,
            .local_address = .{ 0x7f00_0001, 0, 0, 0 },
            .local_port = 9710,
            .advertised_cipher = .none,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .cookie_secret = "late-join-cookie-secret",
        },
        .{
            .track = tracks[0],
            .local_initial_sequence = 500,
        },
    );
    defer session.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };
    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    var induction_outcome = try session.handleHandshake(
        allocator,
        induction.wire,
        peer_address,
        1,
        2,
    );
    defer induction_outcome.deinit(allocator);
    var conclusion = (try caller.handleResponse(
        allocator,
        induction_outcome.wire,
        peer_address,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);
    var established = try session.handleHandshake(
        allocator,
        conclusion.wire,
        peer_address,
        1,
        3,
    );
    defer established.deinit(allocator);
    const confirmation = try caller.handleResponse(
        allocator,
        established.wire,
        peer_address,
        300,
        300,
    );
    try std.testing.expect(confirmation == null);

    const key_payload = try @import("rivulet-net").Packet.allocate(
        allocator,
        1_000,
    );
    defer key_payload.release();
    @memset(key_payload.bytes(), 0x4b);
    const key_frame: media.Frame = .{
        .track_id = 1,
        .sequence = 1,
        .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
        .duration_ticks = 0,
        .wallclock_ns = 1_000,
        .flags = .{ .keyframe = true },
        .payload = key_payload,
    };
    try pipeline.publish(&key_frame, &tracks);

    const inter_payload = try @import("rivulet-net").Packet.allocate(
        allocator,
        100,
    );
    defer inter_payload.release();
    @memset(inter_payload.bytes(), 0x49);
    const inter_frame: media.Frame = .{
        .track_id = 1,
        .sequence = 2,
        .presentation = .{ .ticks = 93_000, .clock_rate = 90_000 },
        .duration_ticks = 0,
        .wallclock_ns = 34_000,
        .flags = .{},
        .payload = inter_payload,
    };
    try pipeline.publish(&inter_frame, &tracks);
    try std.testing.expectEqual(@as(usize, 2), pipeline.cachedFrameCount());

    var bridge = try SrtSubscriberBridge.init(
        allocator,
        &session,
        &pipeline,
        8,
        1024 * 1024,
    );
    defer bridge.deinit();
    try bridge.subscribe();
    try bridge.replayCached();
    try std.testing.expectEqual(@as(usize, 2), bridge.queuedFrames());
    try std.testing.expectEqual(@as(u64, 2), bridge.frames_enqueued);
    try std.testing.expect(!bridge.awaiting_keyframe);

    var first = bridge.popOutbound().?;
    defer first.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), first.packets.len);
    const parsed_first = try rivulet_srt.framing.parseExact(first.packets[0]);
    try std.testing.expectEqualStrings("KKK", parsed_first.data.payload[0..3]);
    try std.testing.expectEqual(@as(u32, 1), parsed_first.data.message_number);

    var second = bridge.popOutbound().?;
    defer second.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), second.packets.len);
    const parsed_second = try rivulet_srt.framing.parseExact(second.packets[0]);
    try std.testing.expectEqualStrings("III", parsed_second.data.payload[0..3]);
}

test "SRT subscriber bridge re-admits after logical source restart" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(5003);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        16,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(5004);
    var registry = registry_mod.Registry.init(
        allocator,
        2,
        4,
        2,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "srt-restart",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        stream_key,
        .subscriber,
    );
    defer allocator.free(stream_id);
    var caller = try rivulet_srt.handshake.CallerHandshake.init(.{
        .caller_socket_id = 0x1111_1111,
        .initial_sequence = 100,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = stream_id,
        .advertised_cipher = .none,
    });
    defer caller.deinit();
    var pipeline = media.Pipeline.init(allocator, 4);
    defer pipeline.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
    };
    var session = try session_mod.SrtMediaServerSession.init(
        allocator,
        &registry,
        &pipeline,
        .{
            .local_socket_id = 0x5352_5400,
            .local_address = .{ 0x7f00_0001, 0, 0, 0 },
            .local_port = 9710,
            .advertised_cipher = .none,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .cookie_secret = "source-restart-cookie",
        },
        .{
            .track = tracks[0],
            .local_initial_sequence = 500,
        },
    );
    defer session.deinit();
    const peer_address = [4]u32{ 0xc000_0202, 0, 0, 0 };
    var induction = try caller.start(allocator, 0, 100);
    defer induction.deinit(allocator);
    var induction_outcome = try session.handleHandshake(
        allocator,
        induction.wire,
        peer_address,
        1,
        2,
    );
    defer induction_outcome.deinit(allocator);
    var conclusion = (try caller.handleResponse(
        allocator,
        induction_outcome.wire,
        peer_address,
        200,
        200,
    )).?;
    defer conclusion.deinit(allocator);
    var established = try session.handleHandshake(
        allocator,
        conclusion.wire,
        peer_address,
        1,
        3,
    );
    defer established.deinit(allocator);
    const confirmation = try caller.handleResponse(
        allocator,
        established.wire,
        peer_address,
        300,
        300,
    );
    try std.testing.expect(confirmation == null);

    var bridge = try SrtSubscriberBridge.init(
        allocator,
        &session,
        &pipeline,
        8,
        1024 * 1024,
    );
    defer bridge.deinit();
    try bridge.subscribe();
    var publisher: CountingPublisher = .{};

    try publisher.publish(&pipeline, &tracks, true, 10);
    try std.testing.expectEqual(@as(u64, 1), bridge.frames_enqueued);
    try std.testing.expectEqual(@as(u64, 0), bridge.source_restarts);
    try std.testing.expect(!bridge.awaiting_keyframe);

    try publisher.publish(&pipeline, &tracks, false, 11);
    try std.testing.expectEqual(@as(u64, 2), bridge.frames_enqueued);

    try publisher.publish(&pipeline, &tracks, false, 1);
    try std.testing.expectEqual(@as(u64, 1), bridge.source_restarts);
    try std.testing.expectEqual(@as(u64, 2), bridge.restart_frames_discarded);
    try std.testing.expectEqual(@as(usize, 0), bridge.queuedFrames());
    try std.testing.expectEqual(@as(usize, 0), bridge.queuedPayloadBytes());
    try std.testing.expect(bridge.awaiting_keyframe);
    try std.testing.expectEqual(@as(u64, 1), bridge.frames_before_keyframe);

    try publisher.publish(&pipeline, &tracks, true, 2);
    try std.testing.expectEqual(@as(u64, 3), bridge.frames_enqueued);
    try std.testing.expectEqual(@as(u64, 1), bridge.source_restarts);
    try std.testing.expectEqual(@as(u64, 1), bridge.frames_before_keyframe);
    try std.testing.expect(!bridge.awaiting_keyframe);
}
