const std = @import("std");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const flv = @import("flv.zig");
const http_flv = @import("http_flv.zig");
const mp4 = @import("mp4.zig");
const mpeg_ts = @import("mpeg_ts.zig");
const hls = @import("hls.zig");

/// Deterministic malformed-input corpus for FLV/HTTP-FLV. This is suitable for
/// CI and is not a coverage-guided fuzz target.
const seed = 0x464c56; // FLV

fn mutations(allocator: std.mem.Allocator, input: []const u8, maximum: usize) std.mem.Allocator.Error![]const []const u8 {
    return mutationsSeeded(allocator, input, maximum, seed);
}

fn mutationsSeeded(
    allocator: std.mem.Allocator,
    input: []const u8,
    maximum: usize,
    corpus_seed: u64,
) std.mem.Allocator.Error![]const []const u8 {
    var outputs: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer {
        for (outputs.items) |item| allocator.free(item);
        outputs.deinit(allocator);
    }
    try outputs.append(allocator, try allocator.dupe(u8, &.{}));
    try outputs.append(allocator, try allocator.dupe(u8, input[0..@min(input.len, 1)]));
    try outputs.append(allocator, try allocator.dupe(u8, input[0..@min(input.len, 4)]));
    try outputs.append(allocator, try allocator.dupe(u8, input[0..@min(input.len, input.len / 2)]));
    try outputs.append(allocator, try allocator.dupe(u8, input));

    var rng = std.Random.DefaultPrng.init(corpus_seed);
    const random = rng.random();
    var index: usize = 0;
    while (index < maximum) : (index += 1) {
        const copy = try allocator.dupe(u8, input);
        const position = random.uintLessThan(usize, copy.len);
        switch (random.uintLessThan(u4, 8)) {
            0 => copy[position] ^= 0xff,
            1 => copy[position] = 0,
            2 => copy[position] = 0xff,
            3 => copy[position] = @truncate(position),
            4 => copy[position] = random.int(u8),
            5 => {
                const other = random.uintLessThan(usize, copy.len);
                std.mem.swap(u8, &copy[position], &copy[other]);
            },
            6 => {
                if (copy.len > 2) {
                    const high: usize = if (position == 0) copy.len - 1 else position - 1;
                    copy[position] ^= @as(u8, 1) << @truncate(high % 8);
                }
            },
            else => copy[position] = @truncate(position * 131 + random.int(u3)),
        }
        try outputs.append(allocator, copy);
    }
    return outputs.toOwnedSlice(allocator);
}

fn freeMutations(allocator: std.mem.Allocator, items: []const []const u8) void {
    for (items) |item| allocator.free(item);
    allocator.free(items);
}

fn inspectMp4Boxes(allocator: std.mem.Allocator, wire: []const u8) anyerror!void {
    var boxes = mp4.parseBoxes(wire, allocator, 0) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return,
    };
    defer boxes.deinit(allocator);
    var consumed: usize = 0;
    for (boxes.boxes) |box| {
        consumed += box.total_length;
        if (box.total_length > wire.len or consumed > wire.len) return error.TestUnexpectedResult;
        if (box.isType("moov") or box.isType("moof") or box.isType("traf")) {
            var children = mp4.childBoxes(box, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
            defer children.deinit(allocator);
            for (children.boxes) |child| {
                if (child.total_length > box.payload.len) return error.TestUnexpectedResult;
            }
        }
    }
}

fn inspectTsPacket(allocator: std.mem.Allocator, wire: []const u8) anyerror!void {
    const packet = mpeg_ts.parsePacket(wire) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return,
    };
    if (packet.header.pid == 0 and packet.header.payload_unit_start) {
        var pat = mpeg_ts.parsePat(allocator, wire) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return,
        };
        defer pat.deinit(allocator);
        if (pat.programs.len > mpeg_ts.max_programs) return error.TestUnexpectedResult;
    }
}

fn inspectPmt(allocator: std.mem.Allocator, wire: []const u8) anyerror!void {
    var pmt = mpeg_ts.parsePmt(allocator, wire) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return,
    };
    defer pmt.deinit(allocator);
    if (pmt.streams.len > mpeg_ts.max_streams) return error.TestUnexpectedResult;
}

fn inspectMediaPlaylist(allocator: std.mem.Allocator, text: []const u8) anyerror!void {
    var playlist = hls.MediaPlaylist.init(allocator, 16);
    defer playlist.deinit();
    playlist.parse(text) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return,
    };
    if (playlist.segments.items.len > 16) return error.TestUnexpectedResult;
    const wire = playlist.render(allocator) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.OutOfMemory,
    };
    allocator.free(wire);
}

fn inspectMasterPlaylist(allocator: std.mem.Allocator, text: []const u8) anyerror!void {
    const playlist = hls.parseMaster(allocator, text) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return,
    };
    defer allocator.free(playlist.variants);
    if (playlist.variants.len > hls.max_variants) return error.TestUnexpectedResult;
    const wire = hls.renderMaster(allocator, playlist) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.OutOfMemory,
    };
    allocator.free(wire);
}

fn makeDelivery(
    allocator: std.mem.Allocator,
    tracks: []const http_flv.TrackConfig,
) std.mem.Allocator.Error!http_flv.HttpFlvDelivery {
    return http_flv.HttpFlvDelivery.init(allocator, tracks);
}

test "FLV header and tag parsers reject deterministic malformed bytes" {
    const header = try flv.encodeHeader(std.testing.allocator, .{
        .version = 1,
        .audio = true,
        .video = true,
        .data_offset = flv.header_length,
    });
    defer std.testing.allocator.free(header);
    const tag = try flv.encodeTag(std.testing.allocator, .{
        .type = .video,
        .timestamp_ms = 123,
        .stream_id = 0,
        .payload = "payload",
    });
    defer std.testing.allocator.free(tag);
    const allocator = std.testing.allocator;

    const header_corpus = try mutations(allocator, header, 32);
    defer freeMutations(allocator, header_corpus);
    for (header_corpus) |payload| {
        if (flv.parseHeader(payload)) |parsed| {
            std.debug.assert(parsed.data_offset == flv.header_length);
        } else |_| {}
    }

    const tag_corpus = try mutations(allocator, tag, 48);
    defer freeMutations(allocator, tag_corpus);
    for (tag_corpus) |payload| {
        if (flv.parseTag(payload)) |parsed| {
            std.debug.assert(parsed.payload.len <= payload.len);
        } else |_| {}
    }
}

test "incremental FLV container parser survives deterministic mutations" {
    const tag = try flv.encodeTag(std.testing.allocator, .{
        .type = .audio,
        .timestamp_ms = 20,
        .stream_id = 0,
        .payload = "audio-frame",
    });
    defer std.testing.allocator.free(tag);
    const allocator = std.testing.allocator;
    const corpus = try mutations(allocator, tag, 48);
    defer freeMutations(allocator, corpus);
    for (corpus) |payload| {
        {
            var parser = flv.ContainerParser.init(allocator, 64);
            var tags: std.ArrayListUnmanaged(flv.Tag) = .empty;
            _ = parser.feed(payload, &tags) catch {};
            for (tags.items) |parsed| allocator.free(parsed.payload);
            tags.deinit(allocator);
            parser.deinit();
        }
    }
}

test "HTTP-FLV delivery survives malformed sequence and coded-frame inputs" {
    const allocator = std.testing.allocator;
    const sequence = [_]u8{ 0x17, 0x00, 0, 0, 0, 0x01, 0x64, 0x00, 0x28 };
    const corpus = try mutations(allocator, &sequence, 48);
    defer freeMutations(allocator, corpus);
    const tracks = [_]http_flv.TrackConfig{
        .{ .track_id = 1, .kind = .video, .codec = .h264 },
        .{ .track_id = 2, .kind = .audio, .codec = .aac },
    };
    for (corpus) |payload| {
        var delivery = try makeDelivery(allocator, &tracks);
        defer delivery.deinit();
        delivery.admitSequence(.video, payload) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => continue,
        };
        const wire = try delivery.start(allocator);
        defer allocator.free(wire);
        const body = std.mem.indexOf(u8, wire, "\r\n\r\n").? + 4;
        const header = flv.parseHeader(wire[body..]) catch continue;
        std.debug.assert(header.video);
    }
}

test "HTTP-FLV frame encoder survives arbitrary opaque payload bytes" {
    const allocator = std.testing.allocator;
    var rng = std.Random.DefaultPrng.init(seed ^ 0x48545450);
    const random = rng.random();
    const tracks = [_]http_flv.TrackConfig{
        .{ .track_id = 1, .kind = .video, .codec = .h264 },
        .{ .track_id = 2, .kind = .audio, .codec = .aac },
    };
    var delivery = try makeDelivery(allocator, &tracks);
    defer delivery.deinit();
    var index: usize = 0;
    while (index < 256) : (index += 1) {
        const length = random.uintLessThan(usize, 256);
        if (length == 0) continue;
        const payload = try allocator.alloc(u8, length);
        defer allocator.free(payload);
        random.bytes(payload);
        const packet = try net.Packet.allocate(allocator, payload.len);
        defer packet.release();
        @memcpy(packet.bytes(), payload);
        const is_audio = index % 2 == 1;
        var frame: media.Frame = .{
            .track_id = 1,
            .sequence = 1,
            .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
            .duration_ticks = 3_000,
            .wallclock_ns = 0,
            .flags = .{ .keyframe = true },
            .payload = undefined,
        };
        frame.payload = packet;
        frame.track_id = if (is_audio) 2 else 1;
        frame.flags.keyframe = !is_audio and index % 4 == 0;
        frame.presentation = .{
            .ticks = random.int(u32),
            .clock_rate = if (is_audio) 48_000 else 90_000,
        };
        const wire = try delivery.appendFrame(allocator, &frame);
        defer allocator.free(wire);
        const tag = flv.parseTag(wire) catch return error.ProtocolViolation;
        try std.testing.expect(if (is_audio) tag.type == .audio else tag.type == .video);
    }
}

test "MP4 box and CMAF parsers survive deterministic mutations" {
    const allocator = std.testing.allocator;
    const simple = try mp4.encodeBox(allocator, "moov", "parent-payload");
    defer allocator.free(simple);
    const tracks = [_]mp4.TrackSpec{
        .{ .track_id = 1, .kind = .video, .timescale = 90_000, .width = 640, .height = 360 },
        .{ .track_id = 2, .kind = .audio, .timescale = 48_000 },
    };
    const init_segment = try mp4.buildCmafInitSegment(allocator, &tracks);
    defer allocator.free(init_segment);
    const fragment = try mp4.buildCmafFragment(allocator, .{
        .track_id = 1,
        .base_decode_time = 90_000,
        .sample_duration = 3_000,
        .sample_flags = 0x02000000,
        .sample_payload = "opaque-sample",
    });
    defer allocator.free(fragment);

    const bases = [_][]const u8{ simple, init_segment, fragment };
    for (bases, 0..) |base, index| {
        const corpus = try mutationsSeeded(allocator, base, 64, 0x4d5034 ^ index);
        defer freeMutations(allocator, corpus);
        for (corpus) |wire| try inspectMp4Boxes(allocator, wire);
    }
}

test "MPEG-TS packets, tables and PES survive deterministic mutations" {
    const allocator = std.testing.allocator;
    const programs = [_]mpeg_ts.ProgramEntry{.{ .program_number = 1, .pid = 0x100 }};
    const pat = try mpeg_ts.buildPat(allocator, 1, &programs);
    defer allocator.free(pat);
    const streams = [_]mpeg_ts.ElementaryStream{
        .{ .stream_type_raw = 0x1b, .stream_type = .h264, .pid = 0x101, .info = &.{ 0xf0, 0 } },
    };
    const pmt = try mpeg_ts.buildPmt(allocator, 0x100, 1, 0x100, &streams);
    defer allocator.free(pmt);
    const pes = try mpeg_ts.buildPesPacket(allocator, 0xe0, .{ .pts = 90_000, .dts = 89_550 }, "opaque-pes");
    defer allocator.free(pes);

    const bases = [_][]const u8{ pat, pmt, pes };
    for (bases, 0..) |base, index| {
        const corpus = try mutationsSeeded(allocator, base, 96, 0x54535453 ^ index);
        defer freeMutations(allocator, corpus);
        for (corpus) |wire| {
            if (wire.len == mpeg_ts.packet_size) try inspectTsPacket(allocator, wire);
            if (index == 1) try inspectPmt(allocator, wire);
            _ = mpeg_ts.parsePes(wire) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {},
            };
        }
    }

    var stream: std.ArrayListUnmanaged(u8) = .empty;
    defer stream.deinit(allocator);
    try stream.appendSlice(allocator, pat);
    try stream.appendSlice(allocator, pmt);
    const corpus = try mutationsSeeded(allocator, stream.items, 48, 0x54534d55);
    defer freeMutations(allocator, corpus);
    for (corpus) |wire| {
        const packets = mpeg_ts.parsePackets(wire, allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        defer allocator.free(packets);
        for (packets) |packet| {
            if (packet.header.pid == 0 and packet.header.payload_unit_start) {
                var parsed = mpeg_ts.parsePat(allocator, packet.bytes) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => continue,
                };
                defer parsed.deinit(allocator);
            }
        }
    }
}

test "HLS master and media parsers survive deterministic attribute mutations" {
    const allocator = std.testing.allocator;
    const master =
        \\#EXTM3U
        \\#EXT-X-INDEPENDENT-SEGMENTS
        \\#EXT-X-STREAM-INF:BANDWIDTH=2000000,CODECS="avc1.64001f,mp4a.40.2",RESOLUTION=1280x720,AUDIO="aac"
        \\video-720p.m3u8
    ;
    const media_text =
        \\#EXTM3U
        \\#EXT-X-VERSION:7
        \\#EXT-X-TARGETDURATION:6
        \\#EXT-X-MEDIA-SEQUENCE:10
        \\#EXT-X-MAP:URI="init.mp4"
        \\#EXT-X-KEY:METHOD=AES-128,URI="key.bin",IV=0x000102030405060708090a0b0c0d0e0f
        \\#EXT-X-PART:DURATION=0.500,URI="part.mp4",INDEPENDENT=YES
        \\#EXTINF:6.000
        \\segment.mp4
    ;

    const bases = [_][]const u8{ master, media_text };
    for (bases, 0..) |base, index| {
        const corpus = try mutationsSeeded(allocator, base, 96, 0x484c5320 ^ index);
        defer freeMutations(allocator, corpus);
        for (corpus) |text| {
            if (index == 0) try inspectMasterPlaylist(allocator, text);
            if (index == 1) try inspectMediaPlaylist(allocator, text);
        }
    }
}
