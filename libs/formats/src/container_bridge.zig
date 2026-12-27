const std = @import("std");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const mp4 = @import("mp4.zig");
const mpeg_ts = @import("mpeg_ts.zig");
const hls = @import("hls.zig");

/// Bridges borrowed Rivulet frames into Phase 4 container cores.
///
/// CMAF emits one video/audio access unit per movie fragment; callers group
/// fragments into playback segments and choose video random-access boundaries.
/// PES emits one opaque coded access unit per PES packet. HLS emits timing and
/// keyframe events to the playlist segmenter only. These writers are pure state
/// machines: callers own sockets, files, fsync and transport. Track
/// configuration slices must remain valid for each writer's lifetime.
pub const BridgeError = error{
    UnsupportedTrack,
    UnsupportedCodec,
    UnknownTrack,
    InvalidTrack,
    InvalidClock,
    InvalidFrame,
    InvalidTimestamp,
    NotKeyframe,
    BackwardsSequence,
    BackwardsTimestamp,
    SampleTooLarge,
    OutOfCapacity,
};

pub const CmafError = BridgeError || mp4.Mp4Error;
pub const PesError = BridgeError || mpeg_ts.TsError;
pub const HlsError = BridgeError || hls.HlsError;

pub const max_cmaf_tracks = 16;
pub const max_pes_tracks = 64;
pub const max_cmaf_sample = 16 * 1024 * 1024;
pub const max_pes_data = 65_025;
pub const max_pts: u64 = (1 << 33) - 1;

pub const CmafTrack = struct {
    track_id: u16,
    kind: media.TrackKind,
    codec: media.Codec,
    clock_rate: u32,
    width: u16 = 0,
    height: u16 = 0,
    sample_entry: []const u8 = &.{},
};

pub const CmafFrameWriter = struct {
    tracks: []const CmafTrack,
    last_sequences: [max_cmaf_tracks]u64 = @splat(0),
    sequence_seen: [max_cmaf_tracks]bool = @splat(false),
    last_timestamps: [max_cmaf_tracks]u64 = @splat(0),
    timestamp_seen: [max_cmaf_tracks]bool = @splat(false),
    frames_emitted: u64 = 0,

    pub fn init(configured_tracks: []const CmafTrack) BridgeError!CmafFrameWriter {
        if (configured_tracks.len == 0 or configured_tracks.len > max_cmaf_tracks) return error.OutOfCapacity;
        var has_video = false;
        for (configured_tracks, 0..) |track, index| {
            if (track.track_id == 0 or track.clock_rate == 0) return error.InvalidTrack;
            const supported = switch (track.kind) {
                .video => track.codec == .h264,
                .audio => track.codec == .aac,
                else => false,
            };
            if (!supported) return error.UnsupportedCodec;
            if (track.kind == .video) has_video = true;
            for (configured_tracks[0..index]) |other| {
                if (other.track_id == track.track_id) return error.InvalidTrack;
            }
        }
        if (!has_video) return error.InvalidTrack;
        return .{ .tracks = configured_tracks };
    }

    pub fn deinit(self: *CmafFrameWriter) void {
        self.* = undefined;
    }

    pub fn initSegment(self: *const CmafFrameWriter, allocator: std.mem.Allocator) (CmafError || error{WriteFailed})![]u8 {
        var specs: [max_cmaf_tracks]mp4.TrackSpec = undefined;
        for (self.tracks, 0..) |track, index| {
            specs[index] = .{
                .track_id = track.track_id,
                .kind = switch (track.kind) {
                    .video => .video,
                    .audio => .audio,
                    else => return error.UnsupportedTrack,
                },
                .timescale = track.clock_rate,
                .width = track.width,
                .height = track.height,
                .sample_entry = track.sample_entry,
            };
        }
        return mp4.buildCmafInitSegment(allocator, specs[0..self.tracks.len]);
    }

    pub fn appendFrame(self: *CmafFrameWriter, allocator: std.mem.Allocator, frame: *const media.Frame) (CmafError || error{WriteFailed})![]u8 {
        const index = self.findIndex(frame.track_id) orelse return error.UnknownTrack;
        const track = self.tracks[index];
        if (frame.presentation.clock_rate != track.clock_rate or frame.duration_ticks == 0) return error.InvalidClock;
        if (frame.duration_ticks > std.math.maxInt(u32)) return error.InvalidFrame;
        if (frame.sequence == 0 or !frame.flags.ends_access_unit) return error.InvalidFrame;
        if (self.sequence_seen[index] and frame.sequence <= self.last_sequences[index]) return error.BackwardsSequence;
        if (self.timestamp_seen[index] and frame.presentation.ticks <= self.last_timestamps[index]) return error.BackwardsTimestamp;
        const payload = frame.bytes();
        if (payload.len == 0 or payload.len > max_cmaf_sample) return error.SampleTooLarge;

        const fragment: mp4.Fragment = .{
            .track_id = track.track_id,
            .base_decode_time = frame.presentation.ticks,
            .sample_duration = @intCast(frame.duration_ticks),
            .sample_flags = if (frame.flags.keyframe) 0x02000000 else 0x01000000,
            .sample_payload = payload,
        };
        const wire = try mp4.buildCmafFragment(allocator, fragment);
        self.last_sequences[index] = frame.sequence;
        self.sequence_seen[index] = true;
        self.last_timestamps[index] = frame.presentation.ticks;
        self.timestamp_seen[index] = true;
        self.frames_emitted += 1;
        return wire;
    }

    fn findIndex(self: *const CmafFrameWriter, track_id: u16) ?usize {
        for (self.tracks, 0..) |track, index| {
            if (track.track_id == track_id) return index;
        }
        return null;
    }
};

pub const PesTrack = struct {
    track_id: u16,
    pid: u16,
    stream_id: u8,
    stream_type: mpeg_ts.StreamType,
    clock_rate: u32,
};

pub const PesWriter = struct {
    tracks: []const PesTrack,
    started: bool = false,
    last_sequences: [max_pes_tracks]u64 = @splat(0),
    sequence_seen: [max_pes_tracks]bool = @splat(false),
    last_timestamps: [max_pes_tracks]u64 = @splat(0),
    timestamp_seen: [max_pes_tracks]bool = @splat(false),
    frames_emitted: u64 = 0,

    pub fn init(configured_tracks: []const PesTrack) BridgeError!PesWriter {
        if (configured_tracks.len == 0 or configured_tracks.len > max_pes_tracks) return error.OutOfCapacity;
        for (configured_tracks, 0..) |track, index| {
            if (track.track_id == 0 or track.pid < 0x20 or track.pid > 0x1ffe or track.clock_rate == 0) {
                return error.InvalidTrack;
            }
            const supported_stream = switch (track.stream_type) {
                .h264, .h265 => track.stream_id >= 0xe0 and track.stream_id <= 0xef,
                .aac_adts, .aac_latm => track.stream_id >= 0xc0 and track.stream_id <= 0xdf,
                else => false,
            };
            if (!supported_stream or track.pid == 0x100) return error.UnsupportedCodec;
            for (configured_tracks[0..index]) |other| {
                if (other.track_id == track.track_id or other.pid == track.pid) return error.InvalidTrack;
            }
        }
        return .{ .tracks = configured_tracks };
    }

    pub fn deinit(self: *PesWriter) void {
        self.* = undefined;
    }

    pub fn start(self: *const PesWriter, allocator: std.mem.Allocator) (PesError || std.mem.Allocator.Error)![]u8 {
        const programs = [_]mpeg_ts.ProgramEntry{.{ .program_number = 1, .pid = 0x100 }};
        const pat = try mpeg_ts.buildPat(allocator, 1, &programs);
        defer allocator.free(pat);
        var streams: [max_pes_tracks]mpeg_ts.ElementaryStream = undefined;
        for (self.tracks, 0..) |track, index| {
            streams[index] = .{
                .stream_type_raw = @backingInt(track.stream_type),
                .stream_type = track.stream_type,
                .pid = track.pid,
                .info = &.{ 0xf0, 0 },
            };
        }
        const pmt = try mpeg_ts.buildPmt(allocator, programs[0].pid, 1, programs[0].pid, streams[0..self.tracks.len]);
        defer allocator.free(pmt);
        var output: std.ArrayListUnmanaged(u8) = .empty;
        errdefer output.deinit(allocator);
        try output.appendSlice(allocator, pat);
        try output.appendSlice(allocator, pmt);
        return output.toOwnedSlice(allocator);
    }

    pub fn appendFrame(self: *PesWriter, allocator: std.mem.Allocator, frame: *const media.Frame) PesError![]u8 {
        const index = self.findIndex(frame.track_id) orelse return error.UnknownTrack;
        const track = self.tracks[index];
        if (frame.presentation.clock_rate != track.clock_rate or frame.duration_ticks == 0) return error.InvalidClock;
        if (frame.sequence == 0 or !frame.flags.ends_access_unit) return error.InvalidFrame;
        if (self.sequence_seen[index] and frame.sequence <= self.last_sequences[index]) return error.BackwardsSequence;
        if (self.timestamp_seen[index] and frame.presentation.ticks <= self.last_timestamps[index]) return error.BackwardsTimestamp;
        if (frame.presentation.ticks > max_pts) return error.InvalidTimestamp;
        const payload = frame.bytes();
        if (payload.len == 0 or payload.len > max_pes_data) return error.SampleTooLarge;
        if (!self.started) {
            if (!frame.flags.keyframe) return error.NotKeyframe;
            self.started = true;
        }

        const wire = try mpeg_ts.buildPesPacket(allocator, track.stream_id, .{
            .pts = frame.presentation.ticks,
            .dts = null,
        }, payload);
        self.last_sequences[index] = frame.sequence;
        self.sequence_seen[index] = true;
        self.last_timestamps[index] = frame.presentation.ticks;
        self.timestamp_seen[index] = true;
        self.frames_emitted += 1;
        return wire;
    }

    fn findIndex(self: *const PesWriter, track_id: u16) ?usize {
        for (self.tracks, 0..) |track, index| {
            if (track.track_id == track_id) return index;
        }
        return null;
    }
};

pub const HlsTrack = struct {
    track_id: u16,
    codec: media.Codec,
    clock_rate: u32,
};

pub const HlsSourceSegmenter = struct {
    track: HlsTrack,
    segmenter: hls.Segmenter,
    last_sequence: u64 = 0,
    sequence_seen: bool = false,
    frames_seen: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        configured_track: HlsTrack,
        target_duration_ms: u32,
        partial_duration_ms: u32,
        configured_max_segments: usize,
    ) BridgeError!HlsSourceSegmenter {
        if (configured_track.track_id == 0 or configured_track.clock_rate == 0) return error.InvalidTrack;
        return .{
            .track = configured_track,
            .segmenter = hls.Segmenter.init(
                allocator,
                target_duration_ms,
                partial_duration_ms,
                configured_max_segments,
            ),
        };
    }

    pub fn deinit(self: *HlsSourceSegmenter) void {
        self.segmenter.deinit();
        self.* = undefined;
    }

    /// Returns true when the frame crosses a keyframe-aligned segment boundary.
    pub fn appendFrame(self: *HlsSourceSegmenter, frame: *const media.Frame) HlsError!bool {
        if (frame.track_id != self.track.track_id) return error.UnknownTrack;
        if (frame.presentation.clock_rate != self.track.clock_rate or frame.duration_ticks == 0) return error.InvalidClock;
        if (frame.sequence == 0) return error.InvalidFrame;
        if (self.sequence_seen and frame.sequence <= self.last_sequence) return error.BackwardsSequence;
        const scaled = std.math.mul(u64, frame.duration_ticks, 1_000) catch return error.InvalidFrame;
        const duration_ms = scaled / self.track.clock_rate +
            @intFromBool(scaled % self.track.clock_rate != 0);
        if (duration_ms == 0 or duration_ms > std.math.maxInt(u32)) return error.InvalidFrame;
        const emitted = try self.segmenter.pushFrame(@intCast(duration_ms), frame.flags.keyframe);
        self.last_sequence = frame.sequence;
        self.sequence_seen = true;
        self.frames_seen += 1;
        return emitted;
    }

    pub fn finish(self: *HlsSourceSegmenter) HlsError!void {
        try self.segmenter.finishSegment();
    }
};

fn makePacket(allocator: std.mem.Allocator, bytes: []const u8) std.mem.Allocator.Error!net.Packet {
    const packet = try net.Packet.allocate(allocator, bytes.len);
    @memcpy(packet.bytes(), bytes);
    return packet;
}

test "CMAF writer bridges video and audio frames without copying metadata state" {
    const allocator = std.testing.allocator;
    const tracks = [_]CmafTrack{
        .{ .track_id = 1, .kind = .video, .codec = .h264, .clock_rate = 90_000, .width = 640, .height = 360 },
        .{ .track_id = 2, .kind = .audio, .codec = .aac, .clock_rate = 48_000 },
    };
    var writer = try CmafFrameWriter.init(&tracks);
    defer writer.deinit();
    const init_segment = try writer.initSegment(allocator);
    defer allocator.free(init_segment);
    var boxes = try mp4.parseBoxes(init_segment, allocator, 0);
    defer boxes.deinit(allocator);
    try std.testing.expect(boxes.find("ftyp") != null);
    try std.testing.expect(boxes.find("moov") != null);

    {
        const packet = try makePacket(allocator, "video-sample");
        defer packet.release();
        const frame: media.Frame = .{
            .track_id = 1,
            .sequence = 1,
            .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
            .duration_ticks = 3_000,
            .wallclock_ns = 0,
            .flags = .{ .keyframe = true },
            .payload = packet,
        };
        const wire = try writer.appendFrame(allocator, &frame);
        defer allocator.free(wire);
        var fragment = try mp4.parseBoxes(wire, allocator, 0);
        defer fragment.deinit(allocator);
        try std.testing.expect(fragment.find("moof") != null);
        try std.testing.expect(fragment.find("mdat") != null);
    }

    {
        const packet = try makePacket(allocator, "audio-sample");
        defer packet.release();
        const frame: media.Frame = .{
            .track_id = 2,
            .sequence = 8,
            .presentation = .{ .ticks = 48_000, .clock_rate = 48_000 },
            .duration_ticks = 1_024,
            .wallclock_ns = 0,
            .flags = .{},
            .payload = packet,
        };
        const wire = try writer.appendFrame(allocator, &frame);
        defer allocator.free(wire);
        try std.testing.expectEqual(@as(u64, 2), writer.frames_emitted);
    }
}

test "CMAF writer rejects unknown tracks and invalid frame shapes" {
    const allocator = std.testing.allocator;
    const tracks = [_]CmafTrack{.{ .track_id = 1, .kind = .video, .codec = .h264, .clock_rate = 90_000 }};
    var writer = try CmafFrameWriter.init(&tracks);
    defer writer.deinit();
    {
        const packet = try makePacket(allocator, "sample");
        defer packet.release();
        const frame: media.Frame = .{
            .track_id = 2,
            .sequence = 1,
            .presentation = .{ .ticks = 0, .clock_rate = 90_000 },
            .duration_ticks = 3_000,
            .wallclock_ns = 0,
            .flags = .{ .keyframe = true },
            .payload = packet,
        };
        try std.testing.expectError(error.UnknownTrack, writer.appendFrame(allocator, &frame));
    }
    {
        const packet = try makePacket(allocator, "sample");
        defer packet.release();
        const frame: media.Frame = .{
            .track_id = 1,
            .sequence = 1,
            .presentation = .{ .ticks = 0, .clock_rate = 90_000 },
            .duration_ticks = 0,
            .wallclock_ns = 0,
            .flags = .{ .keyframe = true },
            .payload = packet,
        };
        try std.testing.expectError(error.InvalidClock, writer.appendFrame(allocator, &frame));
    }
    {
        const packet = try makePacket(allocator, "sample");
        defer packet.release();
        const frame: media.Frame = .{
            .track_id = 1,
            .sequence = 1,
            .presentation = .{ .ticks = 0, .clock_rate = 90_000 },
            .duration_ticks = 3_000,
            .wallclock_ns = 0,
            .flags = .{ .keyframe = true, .ends_access_unit = false },
            .payload = packet,
        };
        try std.testing.expectError(error.InvalidFrame, writer.appendFrame(allocator, &frame));
    }
}

test "PES writer emits PAT/PMT and parses bridged frames" {
    const allocator = std.testing.allocator;
    const tracks = [_]PesTrack{
        .{ .track_id = 1, .pid = 0x101, .stream_id = 0xe0, .stream_type = .h264, .clock_rate = 90_000 },
        .{ .track_id = 2, .pid = 0x102, .stream_id = 0xc0, .stream_type = .aac_adts, .clock_rate = 48_000 },
    };
    var writer = try PesWriter.init(&tracks);
    defer writer.deinit();
    const start = try writer.start(allocator);
    defer allocator.free(start);
    var pat = try mpeg_ts.parsePat(allocator, start[0..mpeg_ts.packet_size]);
    defer pat.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), pat.programs.len);
    var pmt = try mpeg_ts.parsePmt(allocator, start[mpeg_ts.packet_size .. mpeg_ts.packet_size * 2]);
    defer pmt.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), pmt.streams.len);

    {
        const packet = try makePacket(allocator, "video-pes");
        defer packet.release();
        const frame: media.Frame = .{
            .track_id = 1,
            .sequence = 4,
            .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
            .duration_ticks = 3_000,
            .wallclock_ns = 0,
            .flags = .{ .keyframe = true },
            .payload = packet,
        };
        const wire = try writer.appendFrame(allocator, &frame);
        defer allocator.free(wire);
        const pes = try mpeg_ts.parsePes(wire);
        try std.testing.expectEqual(@as(u8, 0xe0), pes.stream_id);
        try std.testing.expectEqualStrings("video-pes", pes.data);
    }
    {
        const packet = try makePacket(allocator, "audio-pes");
        defer packet.release();
        const frame: media.Frame = .{
            .track_id = 2,
            .sequence = 9,
            .presentation = .{ .ticks = 96_000, .clock_rate = 48_000 },
            .duration_ticks = 1_024,
            .wallclock_ns = 0,
            .flags = .{},
            .payload = packet,
        };
        const wire = try writer.appendFrame(allocator, &frame);
        defer allocator.free(wire);
        const pes = try mpeg_ts.parsePes(wire);
        try std.testing.expectEqual(@as(u8, 0xc0), pes.stream_id);
    }
}

test "HLS source segmenter turns frame timing into playlist boundaries" {
    const allocator = std.testing.allocator;
    var segmenter = try HlsSourceSegmenter.init(
        allocator,
        .{ .track_id = 1, .codec = .h264, .clock_rate = 90_000 },
        1_000,
        250,
        4,
    );
    defer segmenter.deinit();
    var emitted: usize = 0;
    var sequence: u64 = 1;
    while (sequence <= 12) : (sequence += 1) {
        const packet = try makePacket(allocator, "sample");
        defer packet.release();
        const frame: media.Frame = .{
            .track_id = 1,
            .sequence = sequence,
            .presentation = .{ .ticks = (sequence - 1) * 22_500, .clock_rate = 90_000 },
            .duration_ticks = 22_500,
            .wallclock_ns = 0,
            .flags = .{ .keyframe = (sequence - 1) % 4 == 0 },
            .payload = packet,
        };
        if (try segmenter.appendFrame(&frame)) emitted += 1;
    }
    try segmenter.finish();
    try std.testing.expect(emitted > 0);
    try std.testing.expectEqual(@as(u64, 12), segmenter.frames_seen);
    const playlist = try segmenter.segmenter.playlist.render(allocator);
    defer allocator.free(playlist);
    try std.testing.expect(std.mem.indexOf(u8, playlist, "#EXT-X-PART") != null);
    try std.testing.expect(std.mem.indexOf(u8, playlist, "#EXTINF:") != null);
}
