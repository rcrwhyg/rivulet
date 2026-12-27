const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const rtmp_media = @import("rtmp/media.zig");
const interleaved = @import("rivulet_rtsp").interleaved;

pub const BridgeError = core.Error || std.mem.Allocator.Error || error{WriteFailed} ||
    rtmp_media.MediaError || interleaved.InterleavedError;

pub const PublishOutcome = enum(u8) {
    published,
    metadata,
    ignored,
    rtcp,

    pub fn label(self: PublishOutcome) []const u8 {
        return @tagName(self);
    }
};

/// Binds demuxed RTMP audio/video messages to a shared media producer.
///
/// Sequence headers and control metadata are classified for adapter caching and
/// never forwarded as playable frames. Coded AAC/AVC data is copied into an
/// explicit reference-counted Rivulet payload before fan-out.
pub const RtmpProducerBridge = struct {
    allocator: std.mem.Allocator,
    producer: *media.Pipeline,
    tracks: []const media.Track,
    demuxer: rtmp_media.Demuxer = .{},
    next_sequence: u64 = 1,
    published: u64 = 0,
    metadata_messages: u64 = 0,
    ignored_messages: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, producer: *media.Pipeline, tracks: []const media.Track) RtmpProducerBridge {
        return .{ .allocator = allocator, .producer = producer, .tracks = tracks };
    }

    pub fn publishMessage(self: *RtmpProducerBridge, message: protocols.rtmp.OwnedMessage) BridgeError!PublishOutcome {
        if (message.type_id != protocols.rtmp.MessageTypeId.audio and
            message.type_id != protocols.rtmp.MessageTypeId.video)
        {
            self.ignored_messages += 1;
            return .ignored;
        }
        var demuxed = try self.demuxer.demux(self.allocator, message);
        defer demuxed.release();
        if (demuxed.sequence_header or demuxed.end_of_sequence) {
            self.metadata_messages += 1;
            return .metadata;
        }

        var frame = demuxed.frame();
        defer frame.release();
        frame.sequence = self.next_sequence;
        self.next_sequence += 1;
        try self.producer.publish(&frame, self.tracks);
        self.published += 1;
        return .published;
    }
};

/// Binds routed RTP packets to the same producer. RTCP packets are classified
/// and left for session-level statistics; no RTCP bytes enter media fan-out.
pub const RtpProducerBridge = struct {
    allocator: std.mem.Allocator,
    producer: *media.Pipeline,
    tracks: []const media.Track,
    router: *interleaved.Router,
    next_sequence: u64 = 1,
    published: u64 = 0,
    rtcp_packets: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        producer: *media.Pipeline,
        tracks: []const media.Track,
        router: *interleaved.Router,
    ) RtpProducerBridge {
        return .{
            .allocator = allocator,
            .producer = producer,
            .tracks = tracks,
            .router = router,
        };
    }

    pub fn publishInterleaved(
        self: *RtpProducerBridge,
        frame: interleaved.ParsedFrame,
    ) BridgeError!PublishOutcome {
        const routed = try self.router.route(frame);
        if (routed.is_rtcp) {
            self.rtcp_packets += 1;
            return .rtcp;
        }
        var payload = try net.Packet.allocate(self.allocator, routed.payload.len);
        defer payload.release();
        @memcpy(payload.bytes(), routed.payload);

        var frame_out: media.Frame = .{
            .track_id = routed.binding.track_id,
            .sequence = self.next_sequence,
            .presentation = .{
                .ticks = routed.timestamp orelse 0,
                .clock_rate = routed.binding.clock_rate,
            },
            .duration_ticks = 0,
            .wallclock_ns = 0,
            .flags = .{ .keyframe = false },
            .payload = payload,
        };
        self.next_sequence += 1;
        try self.producer.publish(&frame_out, self.tracks);
        self.published += 1;
        return .published;
    }
};

const protocols = @import("root.zig");

const CountingConsumer = struct {
    frames: usize = 0,
    bytes: usize = 0,

    fn consumer(self: *CountingConsumer) media.Consumer {
        return .{
            .id = 1,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = accepts,
                .onFrame = consume,
            },
        };
    }

    fn accepts(_: *anyopaque, _: *const media.Track) bool {
        return true;
    }

    fn consume(pointer: *anyopaque, frame: *const media.Frame) core.Error!void {
        const self: *CountingConsumer = @ptrCast(@alignCast(pointer));
        self.frames += 1;
        self.bytes += frame.bytes().len;
    }
};

test "RTMP bridge demuxes AVC/AAC into shared producer and skips metadata" {
    var producer = media.Pipeline.init(std.testing.allocator, 8);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);

    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
        media.Track.init(2, .audio, .aac, .rtp_aac, 48_000),
    };
    var bridge = RtmpProducerBridge.init(std.testing.allocator, &producer, &tracks);

    const video_payload = [_]u8{ 0x17, 0x01, 0, 0, 0, 0x67, 0x42, 0xc0 };
    const audio_payload = [_]u8{ 0xaf, 0x01, 0x21, 0xe9, 0x88 };
    const sequence_payload = [_]u8{ 0x17, 0x00, 0, 0, 0, 1, 2, 3 };
    const video = protocols.rtmp.OwnedMessage{
        .type_id = protocols.rtmp.MessageTypeId.video,
        .stream_id = 1,
        .timestamp = 100,
        .payload = @constCast(&video_payload),
    };
    const audio = protocols.rtmp.OwnedMessage{
        .type_id = protocols.rtmp.MessageTypeId.audio,
        .stream_id = 1,
        .timestamp = 101,
        .payload = @constCast(&audio_payload),
    };
    const metadata = protocols.rtmp.OwnedMessage{
        .type_id = protocols.rtmp.MessageTypeId.video,
        .stream_id = 1,
        .timestamp = 0,
        .payload = @constCast(&sequence_payload),
    };
    const ignored = protocols.rtmp.OwnedMessage{
        .type_id = protocols.rtmp.MessageTypeId.command_amf0,
        .stream_id = 1,
        .timestamp = 0,
        .payload = @constCast(&[_]u8{0x05}),
    };

    try std.testing.expectEqual(PublishOutcome.published, try bridge.publishMessage(video));
    try std.testing.expectEqual(PublishOutcome.published, try bridge.publishMessage(audio));
    try std.testing.expectEqual(PublishOutcome.metadata, try bridge.publishMessage(metadata));
    try std.testing.expectEqual(PublishOutcome.ignored, try bridge.publishMessage(ignored));
    try std.testing.expectEqual(@as(usize, 2), counting.frames);
    try std.testing.expectEqual(@as(u64, 2), bridge.next_sequence - 1);
}

test "RTP bridge routes interleaved video/audio into shared producer and leaves RTCP aside" {
    var producer = media.Pipeline.init(std.testing.allocator, 8);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
        media.Track.init(2, .audio, .opus, .rtp_opus, 48_000),
    };
    var router = protocols.rtsp.interleaved.Router.init(std.testing.allocator);
    defer router.deinit();
    try router.bindTransport(0, .video, 1, 96, 90_000);
    try router.bindTransport(2, .audio, 2, 97, 48_000);
    var bridge = RtpProducerBridge.init(std.testing.allocator, &producer, &tracks, &router);

    const video_wire = try protocols.rtsp.interleaved.encode(std.testing.allocator, 0, &.{
        0x80, 0x60, 0, 1,
        0,    0,    1, 0,
        0,    0,    0, 1,
        'V',
    });
    defer std.testing.allocator.free(video_wire);
    const audio_wire = try protocols.rtsp.interleaved.encode(std.testing.allocator, 2, &.{
        0x80, 0x61, 0, 2,
        0,    0,    2, 0,
        0,    0,    0, 2,
        'A',
    });
    defer std.testing.allocator.free(audio_wire);
    const rtcp_wire = try protocols.rtsp.interleaved.encode(std.testing.allocator, 1, &.{
        0x80, 0xc9, 0x00, 0x01, 0x12, 0x34, 0x56, 0x78,
    });
    defer std.testing.allocator.free(rtcp_wire);

    try std.testing.expectEqual(PublishOutcome.published, try bridge.publishInterleaved(try protocols.rtsp.interleaved.parseExact(video_wire)));
    try std.testing.expectEqual(PublishOutcome.published, try bridge.publishInterleaved(try protocols.rtsp.interleaved.parseExact(audio_wire)));
    try std.testing.expectEqual(PublishOutcome.rtcp, try bridge.publishInterleaved(try protocols.rtsp.interleaved.parseExact(rtcp_wire)));
    try std.testing.expectEqual(@as(usize, 2), counting.frames);
    try std.testing.expectEqual(@as(u64, 1), bridge.rtcp_packets);
}
