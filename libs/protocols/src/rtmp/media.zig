const std = @import("std");
const net = @import("rivulet-net");
const media = @import("rivulet-media");
const chunk = @import("rivulet_rtmp").chunk;

pub const MediaError = error{
    ProtocolViolation,
    UnsupportedCodec,
    UnsupportedPacketType,
    MessageTooShort,
    OutOfMemory,
};

pub const SoundFormat = enum(u8) {
    aac = 10,
    mp3 = 2,
    unknown = 255,

    pub fn fromRaw(raw: u4) SoundFormat {
        return switch (raw) {
            2 => .mp3,
            10 => .aac,
            else => .unknown,
        };
    }
};

pub const SoundRate = enum(u8) {
    hz_5512 = 0,
    hz_11025 = 1,
    hz_22050 = 2,
    hz_44100 = 3,
};

pub const VideoCodec = enum(u8) {
    h264 = 7,
    unknown = 255,

    pub fn fromRaw(raw: u4) VideoCodec {
        return switch (raw) {
            7 => .h264,
            else => .unknown,
        };
    }
};

pub const VideoFrameType = enum(u8) {
    keyframe = 1,
    interframe = 2,
    disposable_interframe = 3,
    generated_keyframe = 4,
    video_info_command = 5,
};

pub const PacketType = enum(u8) {
    sequence_header = 0,
    coded_frame = 1,
    end_of_sequence = 2,
};

pub const AudioHeader = struct {
    format: SoundFormat,
    rate: SoundRate,
    sample_bit_size: u8,
    channels: u8,
    packet_type: ?PacketType,
    data_offset: usize,

    pub fn aacPacketType(self: *const AudioHeader) MediaError!PacketType {
        if (self.format != .aac) return .coded_frame;
        return self.packet_type orelse error.MessageTooShort;
    }
};

pub const VideoHeader = struct {
    frame_type: VideoFrameType,
    codec: VideoCodec,
    packet_type: PacketType,
    composition_offset_ns: i64,
    data_offset: usize,
};

pub const MediaKind = enum(u8) {
    audio,
    video,
};

pub const MediaEvent = union(enum) {
    audio: AudioHeader,
    video: VideoHeader,
};

pub const DemuxedFrame = struct {
    kind: MediaKind,
    track_id: u16,
    sequence_header: bool,
    end_of_sequence: bool,
    keyframe: bool,
    timestamp_ms: u32,
    composition_offset_ns: i64,
    codec: VideoCodec,
    sound_format: SoundFormat,
    payload: net.Packet,

    pub fn frame(self: *const DemuxedFrame) media.Frame {
        var payload = self.payload;
        payload.retain();
        return .{
            .track_id = self.track_id,
            .sequence = 0,
            .presentation = .{
                .ticks = self.timestamp_ms,
                .clock_rate = 1000,
            },
            .duration_ticks = 0,
            .wallclock_ns = @as(u64, self.timestamp_ms) * std.time.ns_per_ms,
            .flags = .{
                .keyframe = self.keyframe,
                .ends_access_unit = true,
                .recoverable = !self.sequence_header,
            },
            .payload = payload,
        };
    }

    pub fn release(self: *const DemuxedFrame) void {
        self.payload.release();
    }
};

pub const Demuxer = struct {
    video_track_id: u16 = 1,
    audio_track_id: u16 = 2,

    pub fn init() Demuxer {
        return .{};
    }

    pub fn decodeHeader(self: *const Demuxer, message: chunk.OwnedMessage) MediaError!MediaEvent {
        _ = self;
        switch (message.type_id) {
            chunk.MessageTypeId.audio => return .{ .audio = try decodeAudioHeader(message.payload) },
            chunk.MessageTypeId.video => return .{ .video = try decodeVideoHeader(message.payload) },
            else => return error.UnsupportedCodec,
        }
    }

    /// Converts an RTMP audio/video message into a Rivulet media frame.
    ///
    /// Codec-specific sequence headers are metadata and are returned through
    /// `sequence_header=true`; only coded AAC/AVC packets become `Frame`s.
    pub fn demux(
        self: *const Demuxer,
        allocator: std.mem.Allocator,
        message: chunk.OwnedMessage,
    ) (MediaError || std.mem.Allocator.Error)!DemuxedFrame {
        switch (message.type_id) {
            chunk.MessageTypeId.audio => {
                const header = try decodeAudioHeader(message.payload);
                const packet_type = try header.aacPacketType();
                const data = message.payload[header.data_offset..];
                if (header.format != .aac) return error.UnsupportedCodec;
                if (packet_type != .coded_frame) {
                    return DemuxedFrame{
                        .kind = .audio,
                        .track_id = self.audio_track_id,
                        .sequence_header = packet_type == .sequence_header,
                        .end_of_sequence = packet_type == .end_of_sequence,
                        .keyframe = false,
                        .timestamp_ms = message.timestamp,
                        .composition_offset_ns = 0,
                        .codec = .unknown,
                        .sound_format = header.format,
                        .payload = try copyPayload(allocator, data),
                    };
                }
                var packet = try net.Packet.allocate(allocator, data.len);
                errdefer packet.release();
                @memcpy(packet.bytes(), data);
                return DemuxedFrame{
                    .kind = .audio,
                    .track_id = self.audio_track_id,
                    .sequence_header = false,
                    .end_of_sequence = false,
                    .keyframe = false,
                    .timestamp_ms = message.timestamp,
                    .composition_offset_ns = 0,
                    .codec = .unknown,
                    .sound_format = header.format,
                    .payload = packet,
                };
            },
            chunk.MessageTypeId.video => {
                const header = try decodeVideoHeader(message.payload);
                if (header.codec != .h264) return error.UnsupportedCodec;
                if (header.frame_type == .video_info_command) return error.UnsupportedPacketType;
                const data = message.payload[header.data_offset..];
                const packet_type: PacketType = header.packet_type;
                var payload = try net.Packet.allocate(allocator, data.len);
                errdefer payload.release();
                @memcpy(payload.bytes(), data);
                return DemuxedFrame{
                    .kind = .video,
                    .track_id = self.video_track_id,
                    .sequence_header = packet_type == .sequence_header,
                    .end_of_sequence = packet_type == .end_of_sequence,
                    .keyframe = header.frame_type == .keyframe and header.packet_type == .coded_frame,
                    .timestamp_ms = message.timestamp,
                    .composition_offset_ns = header.composition_offset_ns,
                    .codec = header.codec,
                    .sound_format = .unknown,
                    .payload = payload,
                };
            },
            else => return error.UnsupportedCodec,
        }
    }
};

fn copyPayload(allocator: std.mem.Allocator, data: []const u8) std.mem.Allocator.Error!net.Packet {
    var packet = try net.Packet.allocate(allocator, data.len);
    errdefer packet.release();
    @memcpy(packet.bytes(), data);
    return packet;
}

pub fn decodeAudioHeader(payload: []const u8) MediaError!AudioHeader {
    if (payload.len == 0) return error.MessageTooShort;
    const first = payload[0];
    const format = SoundFormat.fromRaw(@intCast(first >> 4));
    const rate: SoundRate = @fromBackingInt(@intCast(@as(u2, @truncate((first >> 2) & 0x03))));
    const sample_bit_size: u8 = if ((first >> 1) & 0x01 != 0) 16 else 8;
    const channels: u8 = if ((first & 0x01) != 0) 2 else 1;
    if (format != .aac) return .{
        .format = format,
        .rate = rate,
        .sample_bit_size = sample_bit_size,
        .channels = channels,
        .packet_type = null,
        .data_offset = 1,
    };
    if (payload.len < 2) return error.MessageTooShort;
    const packet_raw = payload[1];
    if (packet_raw > 2) return error.UnsupportedPacketType;
    return .{
        .format = format,
        .rate = rate,
        .sample_bit_size = sample_bit_size,
        .channels = channels,
        .packet_type = @fromBackingInt(@intCast(packet_raw)),
        .data_offset = 2,
    };
}

pub fn decodeVideoHeader(payload: []const u8) MediaError!VideoHeader {
    if (payload.len < 5) return error.MessageTooShort;
    const first = payload[0];
    const frame_raw: u4 = @intCast(first >> 4);
    const codec_raw: u4 = @intCast(first & 0x0f);
    const frame_type = std.enums.fromInt(VideoFrameType, frame_raw) orelse
        return error.UnsupportedPacketType;
    const packet_raw = payload[1];
    if (packet_raw > 2) return error.UnsupportedPacketType;
    const composition_ms: u32 = (@as(u32, payload[2]) << 16) |
        (@as(u32, payload[3]) << 8) |
        @as(u32, payload[4]);
    const signed_composition: i32 = if ((composition_ms & 0x00800000) != 0)
        @bitCast(composition_ms | 0xff000000)
    else
        @bitCast(composition_ms);
    return .{
        .frame_type = frame_type,
        .codec = VideoCodec.fromRaw(codec_raw),
        .packet_type = @fromBackingInt(@intCast(packet_raw)),
        .composition_offset_ns = @as(i64, signed_composition) * std.time.ns_per_ms,
        .data_offset = 5,
    };
}

fn messageWithType(payload: []const u8, type_id: u8, timestamp: u32) chunk.OwnedMessage {
    return .{
        .type_id = type_id,
        .stream_id = 1,
        .timestamp = timestamp,
        .payload = @constCast(payload),
    };
}

test "audio header decodes AAC sequence metadata" {
    const header = try decodeAudioHeader(&.{ 0xaf, 0x00, 0x11, 0x90 });
    try std.testing.expectEqual(SoundFormat.aac, header.format);
    try std.testing.expectEqual(SoundRate.hz_44100, header.rate);
    try std.testing.expectEqual(@as(u8, 16), header.sample_bit_size);
    try std.testing.expectEqual(@as(u8, 2), header.channels);
    try std.testing.expectEqual(PacketType.sequence_header, try header.aacPacketType());
    try std.testing.expectEqual(@as(usize, 2), header.data_offset);
}

test "video header decodes AVC keyframe and signed composition offset" {
    const header = try decodeVideoHeader(&.{ 0x17, 0x01, 0xff, 0xff, 0xfe, 0x67, 0x42 });
    try std.testing.expectEqual(VideoFrameType.keyframe, header.frame_type);
    try std.testing.expectEqual(VideoCodec.h264, header.codec);
    try std.testing.expectEqual(PacketType.coded_frame, header.packet_type);
    try std.testing.expectEqual(@as(i64, -2 * std.time.ns_per_ms), header.composition_offset_ns);
    try std.testing.expectEqual(@as(usize, 5), header.data_offset);
}

test "demuxer binds AVC and AAC messages to Rivulet frames" {
    var demuxer = Demuxer.init();
    const avc_payload = [_]u8{ 0x17, 0x01, 0, 0, 0, 0x67, 0x42, 0xc0 };
    const audio_payload = [_]u8{ 0xaf, 0x01, 0x21, 0xe9, 0x88 };

    const video_message = messageWithType(&avc_payload, chunk.MessageTypeId.video, 90);
    var video = try demuxer.demux(std.testing.allocator, video_message);
    defer video.release();
    try std.testing.expectEqual(media.TrackKind.video, media.Track.init(video.track_id, .video, .h264, .annexb_elementary, 90_000).kind);
    try std.testing.expect(video.keyframe);
    try std.testing.expect(!video.sequence_header);
    try std.testing.expectEqual(@as(u32, 90), video.timestamp_ms);
    try std.testing.expectEqualSlices(u8, avc_payload[5..], video.payload.bytes());
    var video_frame = video.frame();
    defer video_frame.release();
    try std.testing.expect(video_frame.flags.keyframe);
    try std.testing.expectEqual(@as(u64, 90_000_000), video_frame.wallclock_ns);

    const audio_message = messageWithType(&audio_payload, chunk.MessageTypeId.audio, 100);
    var audio = try demuxer.demux(std.testing.allocator, audio_message);
    defer audio.release();
    try std.testing.expectEqual(SoundFormat.aac, audio.sound_format);
    try std.testing.expect(!audio.sequence_header);
    try std.testing.expectEqualSlices(u8, audio_payload[2..], audio.payload.bytes());

    const sequence = messageWithType(&.{ 0x17, 0x00, 0, 0, 0, 1, 2, 3 }, chunk.MessageTypeId.video, 0);
    var video_sequence = try demuxer.demux(std.testing.allocator, sequence);
    defer video_sequence.release();
    try std.testing.expect(video_sequence.sequence_header);
    try std.testing.expect(!video_sequence.keyframe);

    const event = try demuxer.decodeHeader(video_message);
    try std.testing.expect(event == .video);
}
