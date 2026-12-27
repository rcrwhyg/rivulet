const std = @import("std");
const core = @import("rivulet-core");

pub const HlsError = error{
    ProtocolViolation,
    Truncated,
    UnsupportedVersion,
    UnsupportedTag,
    TooManyVariants,
    TooManySegments,
    TooManyPartials,
    InvalidDuration,
    InvalidBandwidth,
    InvalidByterange,
    InvalidSequence,
    OutOfMemory,
};

pub const max_variants = 64;
pub const max_segments = 4096;
pub const max_partials = 256;

pub const Variant = struct {
    uri: []const u8,
    bandwidth: u64,
    average_bandwidth: ?u64 = null,
    codecs: []const u8 = "",
    resolution: []const u8 = "",
    frame_rate: []const u8 = "",
    audio_group: []const u8 = "",
    subtitles_group: []const u8 = "",
};

pub const MasterPlaylist = struct {
    independent_segments: bool = false,
    variants: []Variant,
};

pub const PartialSegment = struct {
    uri: []const u8,
    duration_seconds: f64,
    independent: bool = false,
    byterange_start: ?u64 = null,
    byterange_length: ?u64 = null,
};

pub const MediaSegment = struct {
    uri: []const u8,
    duration_seconds: f64,
    title: []const u8 = "",
    discontinuity: bool = false,
    byterange_start: ?u64 = null,
    byterange_length: ?u64 = null,
    key_method: []const u8 = "",
    key_uri: []const u8 = "",
    key_iv: []const u8 = "",
    map_uri: []const u8 = "",
    partial_segments: std.ArrayListUnmanaged(PartialSegment) = .empty,

    pub fn isLowLatency(self: *const MediaSegment) bool {
        return self.partial_segments.items.len != 0;
    }
};

pub const MediaPlaylist = struct {
    allocator: std.mem.Allocator,
    version: u8 = 6,
    target_duration_seconds: u32 = 6,
    media_sequence: u64 = 0,
    discontinuity_sequence: u64 = 0,
    independent_segments: bool = true,
    endlist: bool = false,
    max_segments: usize,
    segments: std.ArrayListUnmanaged(MediaSegment) = .empty,

    pub fn init(allocator: std.mem.Allocator, configured_max_segments: usize) MediaPlaylist {
        std.debug.assert(configured_max_segments != 0 and configured_max_segments <= max_segments);
        return .{ .allocator = allocator, .max_segments = configured_max_segments };
    }

    pub fn deinit(self: *MediaPlaylist) void {
        self.clearSegments();
        self.segments.deinit(self.allocator);
        self.* = undefined;
    }

    fn clearSegments(self: *MediaPlaylist) void {
        for (self.segments.items) |*segment| destroyOwned(self.allocator, segment);
        self.segments.clearRetainingCapacity();
    }

    pub fn pushSegment(self: *MediaPlaylist, segment: MediaSegment) HlsError!void {
        if (!std.math.isFinite(segment.duration_seconds) or segment.duration_seconds <= 0) return error.InvalidDuration;
        var stored = try cloneSegment(self.allocator, segment);
        errdefer destroyOwned(self.allocator, &stored);
        try self.segments.ensureUnusedCapacity(self.allocator, 1);
        if (self.segments.items.len >= self.max_segments) {
            const oldest = self.segments.orderedRemove(0);
            if (oldest.discontinuity) self.discontinuity_sequence += 1;
            self.media_sequence += 1;
            self.destroySegment(oldest);
        }
        self.segments.appendAssumeCapacity(stored);
    }

    fn destroySegment(self: *MediaPlaylist, segment: MediaSegment) void {
        var owned = segment;
        destroyOwned(self.allocator, &owned);
    }

    pub fn render(self: *const MediaPlaylist, allocator: std.mem.Allocator) (std.mem.Allocator.Error || error{WriteFailed})![]u8 {
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;
        try writer.print("#EXTM3U\n#EXT-X-VERSION:{d}\n", .{self.version});
        try writer.print("#EXT-X-TARGETDURATION:{d}\n", .{self.target_duration_seconds});
        try writer.print("#EXT-X-MEDIA-SEQUENCE:{d}\n", .{self.media_sequence});
        try writer.print("#EXT-X-DISCONTINUITY-SEQUENCE:{d}\n", .{self.discontinuity_sequence});
        if (self.independent_segments) try writer.writeAll("#EXT-X-INDEPENDENT-SEGMENTS\n");
        for (self.segments.items) |*segment| {
            if (segment.discontinuity) try writer.writeAll("#EXT-X-DISCONTINUITY\n");
            for (segment.partial_segments.items) |partial| {
                try writer.print("#EXT-X-PART:DURATION={d:.3},URI=\"{s}\"", .{ partial.duration_seconds, partial.uri });
                if (partial.independent) try writer.writeAll(",INDEPENDENT=YES");
                if (partial.byterange_length) |length| {
                    try writer.print(",BYTERANGE={d}@{d}", .{ length, partial.byterange_start orelse 0 });
                }
                try writer.writeAll("\n");
            }
            if (segment.map_uri.len != 0) {
                try writer.print("#EXT-X-MAP:URI=\"{s}\"\n", .{segment.map_uri});
            }
            if (segment.key_method.len != 0) {
                try writer.print("#EXT-X-KEY:METHOD={s}", .{segment.key_method});
                if (segment.key_uri.len != 0) try writer.print(",URI=\"{s}\"", .{segment.key_uri});
                if (segment.key_iv.len != 0) try writer.print(",IV={s}", .{segment.key_iv});
                try writer.writeAll("\n");
            }
            if (segment.byterange_length) |length| {
                try writer.print("#EXT-X-BYTERANGE:{d}@{d}\n", .{ length, segment.byterange_start orelse 0 });
            }
            if (segment.title.len != 0) {
                try writer.print("#EXTINF:{d:.3},{s}\n{s}\n", .{ segment.duration_seconds, segment.title, segment.uri });
            } else {
                try writer.print("#EXTINF:{d:.3}\n{s}\n", .{ segment.duration_seconds, segment.uri });
            }
        }
        if (self.endlist) try writer.writeAll("#EXT-X-ENDLIST\n");
        return output.toOwnedSlice();
    }

    pub fn parse(self: *MediaPlaylist, text: []const u8) HlsError!void {
        var saw_header = false;
        var current: ?MediaSegment = null;
        defer if (current) |*segment| destroyOwned(self.allocator, segment);
        var lines = std.mem.splitScalar(u8, text, '\n');
        while (lines.next()) |raw_line| {
            const line = std.mem.trim(u8, raw_line, "\r \t");
            if (line.len == 0) continue;
            if (std.mem.startsWith(u8, line, "#EXTM3U")) {
                saw_header = true;
            } else if (std.mem.startsWith(u8, line, "#EXT-X-VERSION:")) {
                const version = std.fmt.parseInt(u8, valueAfter(line), 10) catch return error.UnsupportedVersion;
                if (version == 0) return error.UnsupportedVersion;
                self.version = version;
            } else if (std.mem.startsWith(u8, line, "#EXT-X-TARGETDURATION:")) {
                const target = std.fmt.parseInt(u32, valueAfter(line), 10) catch return error.InvalidDuration;
                self.target_duration_seconds = target;
            } else if (std.mem.startsWith(u8, line, "#EXT-X-MEDIA-SEQUENCE:")) {
                self.media_sequence = std.fmt.parseInt(u64, valueAfter(line), 10) catch return error.InvalidSequence;
            } else if (std.mem.startsWith(u8, line, "#EXT-X-DISCONTINUITY-SEQUENCE:")) {
                self.discontinuity_sequence = std.fmt.parseInt(u64, valueAfter(line), 10) catch return error.InvalidSequence;
            } else if (std.mem.eql(u8, line, "#EXT-X-INDEPENDENT-SEGMENTS")) {
                self.independent_segments = true;
            } else if (std.mem.eql(u8, line, "#EXT-X-ENDLIST")) {
                self.endlist = true;
            } else if (std.mem.eql(u8, line, "#EXT-X-DISCONTINUITY")) {
                if (current) |*segment| segment.discontinuity = true;
            } else if (std.mem.startsWith(u8, line, "#EXT-X-MAP:URI=\"")) {
                const start = "#EXT-X-MAP:URI=\"".len;
                if (line.len < start or !std.mem.endsWith(u8, line, "\"")) return error.ProtocolViolation;
                if (current) |*segment| try self.assign(&segment.map_uri, line[start .. line.len - 1]);
            } else if (std.mem.startsWith(u8, line, "#EXT-X-KEY:")) {
                var parsed = try parseAttributeList(self.allocator, line["#EXT-X-KEY:".len..]);
                defer parsed.deinit(self.allocator);
                if (current) |*segment| {
                    if (parsed.get("METHOD")) |method| try self.assign(&segment.key_method, method);
                    if (parsed.get("URI")) |uri| try self.assign(&segment.key_uri, uri);
                    if (parsed.get("IV")) |iv| try self.assign(&segment.key_iv, iv);
                }
            } else if (std.mem.startsWith(u8, line, "#EXT-X-BYTERANGE:")) {
                const range = try parseByteRange(valueAfter(line));
                if (current) |*segment| {
                    segment.byterange_start = range.start;
                    segment.byterange_length = range.length;
                }
            } else if (std.mem.startsWith(u8, line, "#EXT-X-PART:")) {
                var parsed = try parseAttributeList(self.allocator, line["#EXT-X-PART:".len..]);
                defer parsed.deinit(self.allocator);
                const uri = parsed.get("URI") orelse return error.ProtocolViolation;
                const duration_text = parsed.get("DURATION") orelse return error.ProtocolViolation;
                const duration = std.fmt.parseFloat(f64, duration_text) catch return error.InvalidDuration;
                if (!std.math.isFinite(duration) or !(duration > 0)) return error.InvalidDuration;
                if (current == null) current = .{ .uri = try self.allocator.dupe(u8, ""), .duration_seconds = 0 };
                const partial: PartialSegment = .{
                    .uri = try self.allocator.dupe(u8, uri),
                    .duration_seconds = duration,
                    .independent = std.ascii.eqlIgnoreCase(parsed.get("INDEPENDENT") orelse "NO", "YES"),
                };
                var active = &current.?;
                try active.partial_segments.append(self.allocator, partial);
                if (active.partial_segments.items.len > max_partials) return error.TooManyPartials;
            } else if (std.mem.startsWith(u8, line, "#EXTINF:")) {
                const metadata = line["#EXTINF:".len..];
                const comma = std.mem.indexOfScalar(u8, metadata, ',');
                const duration_text = if (comma) |index| metadata[0..index] else metadata;
                const title = if (comma) |index| metadata[index + 1 ..] else "";
                const duration = std.fmt.parseFloat(f64, duration_text) catch return error.InvalidDuration;
                if (!std.math.isFinite(duration) or !(duration > 0)) return error.InvalidDuration;
                if (current == null) current = .{ .uri = "", .duration_seconds = duration, .title = "" };
                current.?.duration_seconds = duration;
                try self.assign(&current.?.title, title);
            } else if (line.len != 0 and line[0] != '#') {
                if (current == null) return error.ProtocolViolation;
                try self.assign(&current.?.uri, line);
                if (self.segments.items.len >= max_segments) return error.TooManySegments;
                const finished = current.?;
                current = null;
                try self.segments.append(self.allocator, finished);
            }
        }
        if (current != null) return error.ProtocolViolation;
        if (!saw_header and self.segments.items.len == 0) return error.ProtocolViolation;
    }

    fn assign(self: *MediaPlaylist, destination: *[]const u8, source: []const u8) std.mem.Allocator.Error!void {
        const owned = try self.allocator.dupe(u8, source);
        errdefer self.allocator.free(owned);
        if (destination.len != 0) self.allocator.free(@constCast(destination.*));
        destination.* = owned;
    }
};

fn destroyOwned(allocator: std.mem.Allocator, segment: *MediaSegment) void {
    allocator.free(@constCast(segment.uri));
    if (segment.title.len != 0) allocator.free(@constCast(segment.title));
    if (segment.key_method.len != 0) allocator.free(@constCast(segment.key_method));
    if (segment.key_uri.len != 0) allocator.free(@constCast(segment.key_uri));
    if (segment.key_iv.len != 0) allocator.free(@constCast(segment.key_iv));
    if (segment.map_uri.len != 0) allocator.free(@constCast(segment.map_uri));
    for (segment.partial_segments.items) |partial| allocator.free(@constCast(partial.uri));
    segment.partial_segments.deinit(allocator);
}

fn cloneSegment(allocator: std.mem.Allocator, segment: MediaSegment) HlsError!MediaSegment {
    var cloned: MediaSegment = .{
        .uri = try allocator.dupe(u8, segment.uri),
        .duration_seconds = segment.duration_seconds,
        .title = "",
        .discontinuity = segment.discontinuity,
        .byterange_start = segment.byterange_start,
        .byterange_length = segment.byterange_length,
        .key_method = "",
        .key_uri = "",
        .key_iv = "",
        .map_uri = "",
        .partial_segments = .empty,
    };
    errdefer destroyOwned(allocator, &cloned);
    if (segment.title.len != 0) cloned.title = try allocator.dupe(u8, segment.title);
    if (segment.key_method.len != 0) cloned.key_method = try allocator.dupe(u8, segment.key_method);
    if (segment.key_uri.len != 0) cloned.key_uri = try allocator.dupe(u8, segment.key_uri);
    if (segment.key_iv.len != 0) cloned.key_iv = try allocator.dupe(u8, segment.key_iv);
    if (segment.map_uri.len != 0) cloned.map_uri = try allocator.dupe(u8, segment.map_uri);
    try cloned.partial_segments.ensureTotalCapacity(allocator, segment.partial_segments.items.len);
    for (segment.partial_segments.items) |partial| {
        const uri = try allocator.dupe(u8, partial.uri);
        cloned.partial_segments.appendAssumeCapacity(.{
            .uri = uri,
            .duration_seconds = partial.duration_seconds,
            .independent = partial.independent,
            .byterange_start = partial.byterange_start,
            .byterange_length = partial.byterange_length,
        });
    }
    return cloned;
}

pub fn parseMaster(allocator: std.mem.Allocator, text: []const u8) (HlsError || std.mem.Allocator.Error)!MasterPlaylist {
    var saw_header = false;
    var variants: std.ArrayListUnmanaged(Variant) = .empty;
    errdefer variants.deinit(allocator);
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, "\r \t");
        if (std.mem.eql(u8, line, "#EXTM3U")) saw_header = true;
        if (std.mem.startsWith(u8, line, "#EXT-X-STREAM-INF:")) {
            var parsed = try parseAttributeList(allocator, line["#EXT-X-STREAM-INF:".len..]);
            defer parsed.deinit(allocator);
            const uri_line = lines.next() orelse return error.ProtocolViolation;
            const uri = std.mem.trim(u8, uri_line, "\r \t");
            if (uri.len == 0 or uri[0] == '#') return error.ProtocolViolation;
            const bandwidth_text = parsed.get("BANDWIDTH") orelse return error.ProtocolViolation;
            const bandwidth = std.fmt.parseInt(u64, bandwidth_text, 10) catch return error.ProtocolViolation;
            if (bandwidth == 0) return error.InvalidBandwidth;
            try variants.append(allocator, .{
                .uri = uri,
                .bandwidth = bandwidth,
                .average_bandwidth = if (parsed.get("AVERAGE-BANDWIDTH")) |value|
                    std.fmt.parseInt(u64, value, 10) catch null
                else
                    null,
                .codecs = parsed.get("CODECS") orelse "",
                .resolution = parsed.get("RESOLUTION") orelse "",
                .frame_rate = parsed.get("FRAME-RATE") orelse "",
                .audio_group = parsed.get("AUDIO") orelse "",
                .subtitles_group = parsed.get("SUBTITLES") orelse "",
            });
            if (variants.items.len > max_variants) return error.TooManyVariants;
        }
    }
    if (!saw_header) return error.ProtocolViolation;
    return .{
        .independent_segments = std.mem.indexOf(u8, text, "#EXT-X-INDEPENDENT-SEGMENTS") != null,
        .variants = try variants.toOwnedSlice(allocator),
    };
}

pub fn renderMaster(allocator: std.mem.Allocator, playlist: MasterPlaylist) (HlsError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    if (playlist.variants.len > max_variants) return error.TooManyVariants;
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try writer.writeAll("#EXTM3U\n");
    if (playlist.independent_segments) try writer.writeAll("#EXT-X-INDEPENDENT-SEGMENTS\n");
    for (playlist.variants) |variant| {
        try writer.writeAll("#EXT-X-STREAM-INF:BANDWIDTH=");
        try writeU64(writer, variant.bandwidth);
        if (variant.average_bandwidth) |value| try writeAttrU64(writer, ",AVERAGE-BANDWIDTH=", value);
        if (variant.codecs.len != 0) try writeAttrText(writer, ",CODECS=\"", variant.codecs, "\"");
        if (variant.resolution.len != 0) try writeAttrText(writer, ",RESOLUTION=", variant.resolution, "");
        if (variant.frame_rate.len != 0) try writeAttrText(writer, ",FRAME-RATE=", variant.frame_rate, "");
        if (variant.audio_group.len != 0) try writeAttrText(writer, ",AUDIO=\"", variant.audio_group, "\"");
        if (variant.subtitles_group.len != 0) try writeAttrText(writer, ",SUBTITLES=\"", variant.subtitles_group, "\"");
        try writer.writeAll("\n");
        try writer.writeAll(variant.uri);
        try writer.writeAll("\n");
    }
    return output.toOwnedSlice();
}

pub const Segmenter = struct {
    allocator: std.mem.Allocator,
    target_duration_ms: u32,
    partial_duration_ms: u32,
    max_segments: usize,
    playlist: MediaPlaylist,
    partial_index: u64 = 0,
    segment_index: u64 = 0,
    current_duration_ms: u32 = 0,
    current_partial_duration_ms: u32 = 0,
    current_partials: std.ArrayListUnmanaged(PartialSegment) = .empty,
    started: bool = false,

    pub fn init(allocator: std.mem.Allocator, target_duration_ms: u32, partial_duration_ms: u32, configured_max_segments: usize) Segmenter {
        return .{
            .allocator = allocator,
            .target_duration_ms = target_duration_ms,
            .partial_duration_ms = partial_duration_ms,
            .max_segments = configured_max_segments,
            .playlist = MediaPlaylist.init(allocator, configured_max_segments),
        };
    }

    pub fn deinit(self: *Segmenter) void {
        for (self.current_partials.items) |partial| self.allocator.free(@constCast(partial.uri));
        self.current_partials.deinit(self.allocator);
        self.playlist.deinit();
        self.* = undefined;
    }

    pub fn pushFrame(self: *Segmenter, duration_ms: u32, keyframe: bool) HlsError!bool {
        if (duration_ms == 0) return false;
        if (!self.started) {
            if (!keyframe) return false;
            self.started = true;
            self.current_duration_ms = 0;
            self.current_partial_duration_ms = 0;
        }
        if (duration_ms > std.math.maxInt(u32) - self.current_duration_ms) return error.InvalidDuration;
        if (duration_ms > std.math.maxInt(u32) - self.current_partial_duration_ms) return error.InvalidDuration;
        self.current_duration_ms += duration_ms;
        self.current_partial_duration_ms += duration_ms;

        if (self.current_partial_duration_ms >= self.partial_duration_ms or
            (keyframe and self.started and self.current_duration_ms >= self.target_duration_ms))
        {
            try self.emitPartial();
        }
        if (keyframe and self.current_duration_ms >= self.target_duration_ms) {
            try self.finishSegment();
            return true;
        }
        return false;
    }

    pub fn finishSegment(self: *Segmenter) HlsError!void {
        if (!self.started or self.current_duration_ms == 0) return;
        if (self.current_partial_duration_ms != 0) try self.emitPartial();
        const uri = try std.fmt.allocPrint(self.allocator, "segment-{d}.m4s", .{self.segment_index});
        errdefer self.allocator.free(uri);
        const segment: MediaSegment = .{
            .uri = uri,
            .duration_seconds = @as(f64, @floatFromInt(self.current_duration_ms)) / 1000.0,
            .partial_segments = self.current_partials,
        };
        try self.playlist.pushSegment(segment);
        self.allocator.free(@constCast(segment.uri));
        for (self.current_partials.items) |partial| self.allocator.free(@constCast(partial.uri));
        self.current_partials.clearRetainingCapacity();
        self.segment_index += 1;
        self.partial_index = 0;
        self.current_duration_ms = 0;
        self.current_partial_duration_ms = 0;
    }

    fn emitPartial(self: *Segmenter) HlsError!void {
        if (self.current_partial_duration_ms == 0) return;
        const uri = try std.fmt.allocPrint(self.allocator, "part-{d}-{d}.m4s", .{ self.segment_index, self.partial_index });
        const partial: PartialSegment = .{
            .uri = uri,
            .duration_seconds = @as(f64, @floatFromInt(self.current_partial_duration_ms)) / 1000.0,
            .independent = self.current_partial_duration_ms >= self.partial_duration_ms,
        };
        errdefer self.allocator.free(uri);
        try self.current_partials.append(self.allocator, partial);
        if (self.current_partials.items.len > max_partials) {
            const overflow = self.current_partials.pop().?;
            self.allocator.free(@constCast(overflow.uri));
            return error.TooManyPartials;
        }
        self.partial_index += 1;
        self.current_partial_duration_ms = 0;
    }
};

fn valueAfter(line: []const u8) []const u8 {
    const colon = std.mem.indexOfScalar(u8, line, ':') orelse return "";
    return std.mem.trim(u8, line[colon + 1 ..], " \t");
}

fn parseAttributeList(allocator: std.mem.Allocator, text: []const u8) (HlsError || std.mem.Allocator.Error)!std.StringArrayHashMapUnmanaged([]const u8) {
    var map: std.StringArrayHashMapUnmanaged([]const u8) = .empty;
    var cursor: usize = 0;
    var quotes: usize = 0;
    var item_start: usize = 0;
    while (cursor <= text.len) : (cursor += 1) {
        const boundary = cursor == text.len or (text[cursor] == ',' and quotes % 2 == 0);
        if (!boundary) {
            if (text[cursor] == '"') quotes += 1;
            continue;
        }
        const raw_item = text[item_start..cursor];
        const item = std.mem.trim(u8, raw_item, " \t");
        if (item.len == 0) continue;
        const equals = std.mem.indexOfScalar(u8, item, '=') orelse continue;
        const key = std.mem.trim(u8, item[0..equals], " \t");
        var value = std.mem.trim(u8, item[equals + 1 ..], " \t");
        if (value.len >= 2 and value[0] == '"' and value[value.len - 1] == '"') value = value[1 .. value.len - 1];
        try map.put(allocator, key, value);
        if (map.count() > 64) return error.ProtocolViolation;
        item_start = cursor + 1;
        quotes = 0;
    }
    return map;
}

fn parseByteRange(text: []const u8) HlsError!struct { length: u64, start: ?u64 } {
    const at = std.mem.indexOfScalar(u8, text, '@');
    const length = std.fmt.parseInt(u64, if (at) |index| text[0..index] else text, 10) catch return error.InvalidByterange;
    const start: ?u64 = if (at) |index|
        std.fmt.parseInt(u64, text[index + 1 ..], 10) catch return error.InvalidByterange
    else
        null;
    return .{ .length = length, .start = start };
}

fn writeU64(writer: *std.Io.Writer, value: u64) (std.mem.Allocator.Error || error{WriteFailed})!void {
    try writer.print("{d}", .{value});
}

fn writeAttrU64(writer: *std.Io.Writer, prefix: []const u8, value: u64) (std.mem.Allocator.Error || error{WriteFailed})!void {
    try writer.writeAll(prefix);
    try writeU64(writer, value);
}

fn writeAttrText(writer: *std.Io.Writer, prefix: []const u8, value: []const u8, suffix: []const u8) (std.mem.Allocator.Error || error{WriteFailed})!void {
    try writer.writeAll(prefix);
    try writer.writeAll(value);
    try writer.writeAll(suffix);
}

test "media playlist writer round trips LLHLS partials and sliding window" {
    var playlist = MediaPlaylist.init(std.testing.allocator, 2);
    defer playlist.deinit();
    playlist.version = 7;
    playlist.target_duration_seconds = 6;
    playlist.independent_segments = true;

    var partials: std.ArrayListUnmanaged(PartialSegment) = .empty;
    defer partials.deinit(std.testing.allocator);
    try partials.append(std.testing.allocator, .{
        .uri = "part-0.m4s",
        .duration_seconds = 1,
        .independent = true,
    });
    const first: MediaSegment = .{
        .uri = "segment-0.m4s",
        .duration_seconds = 6,
        .partial_segments = partials,
    };
    try playlist.pushSegment(first);

    const second_text = try std.fmt.allocPrint(std.testing.allocator,
        \\#EXT-X-DISCONTINUITY
        \\#EXT-X-PART:DURATION=1.500,URI="part-1.m4s",INDEPENDENT=YES
        \\#EXTINF:4.500
        \\segment-1.m4s
    , .{});
    defer std.testing.allocator.free(second_text);
    try playlist.parse(second_text);

    try playlist.pushSegment(.{ .uri = "temporary", .duration_seconds = 1 });
    try std.testing.expectEqual(@as(usize, 2), playlist.segments.items.len);
    try std.testing.expectEqual(@as(u64, 1), playlist.media_sequence);
    try std.testing.expect(playlist.segments.items[0].partial_segments.items.len != 0);

    const wire = try playlist.render(std.testing.allocator);
    defer std.testing.allocator.free(wire);
    try std.testing.expect(std.mem.indexOf(u8, wire, "#EXT-X-PART:DURATION=1.500,URI=\"part-1.m4s\",INDEPENDENT=YES") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "#EXT-X-DISCONTINUITY") != null);
}

test "master playlist parses and renders variants" {
    const wire =
        \\#EXTM3U
        \\#EXT-X-INDEPENDENT-SEGMENTS
        \\#EXT-X-STREAM-INF:BANDWIDTH=2000000,AVERAGE-BANDWIDTH=1800000,CODECS="avc1.64001f,mp4a.40.2",RESOLUTION=1280x720,FRAME-RATE=30,AUDIO="aac"
        \\video-720p.m3u8
    ;
    const playlist = try parseMaster(std.testing.allocator, wire);
    defer std.testing.allocator.free(playlist.variants);
    try std.testing.expect(playlist.independent_segments);
    try std.testing.expectEqual(@as(usize, 1), playlist.variants.len);
    try std.testing.expectEqual(@as(u64, 2_000_000), playlist.variants[0].bandwidth);
    try std.testing.expectEqualStrings("avc1.64001f,mp4a.40.2", playlist.variants[0].codecs);
    const rendered = try renderMaster(std.testing.allocator, playlist);
    defer std.testing.allocator.free(rendered);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "CODECS=\"avc1.64001f,mp4a.40.2\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "video-720p.m3u8") != null);
}

test "keyframe aligned LLHLS segmenter emits partials and segments" {
    var segmenter = Segmenter.init(std.testing.allocator, 2_000, 500, 8);
    defer segmenter.deinit();
    var index: u32 = 0;
    var emitted: usize = 0;
    while (index < 8) : (index += 1) {
        const keyframe = index % 2 == 0;
        if (try segmenter.pushFrame(500, keyframe)) emitted += 1;
    }
    try segmenter.finishSegment();
    try std.testing.expect(emitted > 0);
    try std.testing.expectEqual(@as(usize, 2), segmenter.playlist.segments.items.len);
    const segment = segmenter.playlist.segments.items[0];
    try std.testing.expect(segment.partial_segments.items.len > 0);
    const wire = try segmenter.playlist.render(std.testing.allocator);
    defer std.testing.allocator.free(wire);
    try std.testing.expect(std.mem.indexOf(u8, wire, "#EXT-X-PART:DURATION=0.500") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "segment-0.m4s") != null);
}

test "media playlist rejects malformed fragments without leaking current segment" {
    var playlist = MediaPlaylist.init(std.testing.allocator, 4);
    defer playlist.deinit();

    const nonfinite =
        \\#EXTM3U
        \\#EXTINF:nan
        \\broken.m4s
    ;
    try std.testing.expectError(error.InvalidDuration, playlist.parse(nonfinite));

    const overflow =
        \\#EXTM3U
        \\#EXT-X-TARGETDURATION:4294967296
    ;
    try std.testing.expectError(error.InvalidDuration, playlist.parse(overflow));

    const low_latency =
        \\#EXTM3U
        \\#EXT-X-TARGETDURATION:0
    ;
    try playlist.parse(low_latency);
    try std.testing.expectEqual(@as(u32, 0), playlist.target_duration_seconds);
    try std.testing.expectEqual(@as(usize, 0), playlist.segments.items.len);
}

test "master playlist requires positive bandwidth and parses quoted commas" {
    const invalid =
        \\#EXTM3U
        \\#EXT-X-STREAM-INF:BANDWIDTH=0
        \\video.m3u8
    ;
    try std.testing.expectError(error.InvalidBandwidth, parseMaster(std.testing.allocator, invalid));
}
