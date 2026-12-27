const std = @import("std");

pub const FlvError = error{
    ProtocolViolation,
    UnsupportedVersion,
    Truncated,
    TrailingData,
    TagTooLarge,
    OutOfMemory,
};

pub const signature = [_]u8{ 'F', 'L', 'V' };
pub const header_length = 9;
pub const previous_tag_size_length = 4;
pub const tag_header_length = 11;
pub const max_tag_payload = 16 * 1024 * 1024;

pub const Header = struct {
    version: u8,
    audio: bool,
    video: bool,
    data_offset: u32,

    pub fn hasAudio(self: *const Header) bool {
        return self.audio;
    }
};

pub const TagType = enum(u8) {
    audio = 8,
    video = 9,
    script = 18,

    pub fn fromRaw(raw: u8) ?TagType {
        return std.enums.fromInt(TagType, raw);
    }

    pub fn label(self: TagType) []const u8 {
        return @tagName(self);
    }
};

pub const Tag = struct {
    type: TagType,
    /// Timestamp in milliseconds. FLV stores this as a 32-bit value; advanced
    /// codecs may interpret wrapping according to their timeline rules.
    timestamp_ms: u32,
    stream_id: u24,
    payload: []const u8,

    pub fn encodedLength(self: *const Tag) usize {
        return tag_header_length + self.payload.len;
    }
};

pub fn encodeHeader(allocator: std.mem.Allocator, header: Header) (FlvError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    if (header.data_offset != header_length) return error.ProtocolViolation;
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try writer.writeAll(&signature);
    try writer.writeByte(header.version);
    try writer.writeByte((@as(u8, if (header.audio) 1 else 0) << 2) |
        @as(u8, if (header.video) 1 else 0));
    try writeU32(writer, header.data_offset);
    return output.toOwnedSlice();
}

pub fn parseHeader(input: []const u8) FlvError!Header {
    if (input.len < header_length) return error.Truncated;
    if (!std.mem.eql(u8, input[0..3], &signature)) return error.ProtocolViolation;
    if (input[3] != 1) return error.UnsupportedVersion;
    const flags = input[4];
    if ((flags & 0xfa) != 0) return error.ProtocolViolation;
    const data_offset = readU32(input[5..9]);
    if (data_offset != header_length) return error.ProtocolViolation;
    return .{
        .version = input[3],
        .audio = (flags & 0x04) != 0,
        .video = (flags & 0x01) != 0,
        .data_offset = data_offset,
    };
}

pub fn encodeTag(allocator: std.mem.Allocator, tag: Tag) (FlvError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    if (tag.payload.len > max_tag_payload) return error.TagTooLarge;
    if (tag.stream_id != 0) return error.ProtocolViolation;
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    try encodeTagInto(&output.writer, tag);
    return output.toOwnedSlice();
}

pub fn encodeTagInto(writer: *std.Io.Writer, tag: Tag) (FlvError || std.mem.Allocator.Error || error{WriteFailed})!void {
    if (tag.payload.len > max_tag_payload) return error.TagTooLarge;
    try writer.writeByte(@backingInt(tag.type));
    try writeU24(writer, tag.payload.len);
    const timestamp: u32 = tag.timestamp_ms;
    try writer.writeByte(@truncate(timestamp >> 16));
    try writer.writeByte(@truncate(timestamp >> 8));
    try writer.writeByte(@truncate(timestamp));
    try writer.writeByte(@truncate(timestamp >> 24));
    try writeU24(writer, tag.stream_id);
    try writer.writeAll(tag.payload);
    try writeU32(writer, @intCast(tag_header_length + tag.payload.len));
}

/// Parses one tag from `input`, including its trailing PreviousTagSize field.
pub fn parseTag(input: []const u8) FlvError!Tag {
    if (input.len < tag_header_length) return error.Truncated;
    const raw_type = input[0];
    const tag_type = TagType.fromRaw(raw_type) orelse return error.ProtocolViolation;
    const payload_length = readU24(input[1..4]);
    if (payload_length > max_tag_payload) return error.TagTooLarge;
    const timestamp: u32 = (@as(u32, input[7]) << 24) |
        (@as(u32, input[4]) << 16) |
        (@as(u32, input[5]) << 8) |
        input[6];
    const stream_id: u24 = (@as(u24, input[8]) << 16) |
        (@as(u24, input[9]) << 8) |
        input[10];
    const total_len = tag_header_length + payload_length + previous_tag_size_length;
    if (input.len < total_len) return error.Truncated;
    const previous_size = readU32(input[tag_header_length + payload_length ..][0..4]);
    if (previous_size != tag_header_length + payload_length) return error.ProtocolViolation;
    return .{
        .type = tag_type,
        .timestamp_ms = timestamp,
        .stream_id = stream_id,
        .payload = input[tag_header_length..][0..payload_length],
    };
}

/// Parses an FLV container after its 9-byte header and initial 4-byte zero.
pub fn parseContainer(input: []const u8, allocator: std.mem.Allocator) (FlvError || std.mem.Allocator.Error)![]Tag {
    var cursor: usize = previous_tag_size_length;
    var tags: std.ArrayListUnmanaged(Tag) = .empty;
    errdefer tags.deinit(allocator);
    while (cursor < input.len) {
        const tag = try parseTag(input[cursor..]);
        const consumed = tag_header_length + tag.payload.len + previous_tag_size_length;
        try tags.append(allocator, tag);
        cursor += consumed;
    }
    return tags.toOwnedSlice(allocator);
}

/// Incremental parser for a container body after header/initial size.
pub const ContainerParser = struct {
    allocator: std.mem.Allocator,
    max_tag_payload: usize,
    pending: std.ArrayListUnmanaged(u8) = .empty,
    completed: usize = 0,

    pub fn init(allocator: std.mem.Allocator, configured_max_payload: usize) ContainerParser {
        std.debug.assert(configured_max_payload != 0 and configured_max_payload <= max_tag_payload);
        return .{ .allocator = allocator, .max_tag_payload = configured_max_payload };
    }

    pub fn deinit(self: *ContainerParser) void {
        self.pending.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn pendingCount(self: *const ContainerParser) usize {
        return self.pending.items.len;
    }

    pub fn feed(
        self: *ContainerParser,
        input: []const u8,
        output: *std.ArrayListUnmanaged(Tag),
    ) (FlvError || std.mem.Allocator.Error)!usize {
        const buffered_before = self.pending.items.len;
        if (buffered_before + input.len > self.max_tag_payload + tag_header_length + previous_tag_size_length) {
            return error.TagTooLarge;
        }
        try self.pending.appendSlice(self.allocator, input);

        while (true) {
            if (self.pending.items.len < tag_header_length) break;
            const payload_length = readU24(self.pending.items[1..4]);
            if (payload_length > self.max_tag_payload) return error.TagTooLarge;
            const total = tag_header_length + payload_length + previous_tag_size_length;
            if (self.pending.items.len < total) break;
            const tag = try parseTag(self.pending.items);
            const owned_payload = try self.allocator.dupe(u8, tag.payload);
            errdefer self.allocator.free(owned_payload);
            try output.append(self.allocator, .{
                .type = tag.type,
                .timestamp_ms = tag.timestamp_ms,
                .stream_id = tag.stream_id,
                .payload = owned_payload,
            });
            const remaining = self.pending.items.len - total;
            if (remaining != 0) {
                std.mem.copyForwards(u8, self.pending.items[0..remaining], self.pending.items[total..]);
            }
            self.pending.shrinkRetainingCapacity(remaining);
        }

        return buffered_before + input.len - self.pending.items.len;
    }
};

fn writeU32(writer: *std.Io.Writer, value: u32) (std.mem.Allocator.Error || error{WriteFailed})!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    try writer.writeAll(&bytes);
}

fn writeU24(writer: *std.Io.Writer, value: usize) (std.mem.Allocator.Error || error{WriteFailed})!void {
    try writer.writeByte(@truncate(value >> 16));
    try writer.writeByte(@truncate(value >> 8));
    try writer.writeByte(@truncate(value));
}

fn readU24(bytes: *const [3]u8) usize {
    return (@as(usize, bytes[0]) << 16) | (@as(usize, bytes[1]) << 8) | bytes[2];
}

fn readU32(bytes: *const [4]u8) u32 {
    return std.mem.readInt(u32, bytes[0..4], .big);
}

test "FLV header round trips audio/video flags" {
    const wire = try encodeHeader(std.testing.allocator, .{ .version = 1, .audio = true, .video = true, .data_offset = header_length });
    defer std.testing.allocator.free(wire);
    const parsed = try parseHeader(wire);
    try std.testing.expect(parsed.audio);
    try std.testing.expect(parsed.video);
    try std.testing.expectEqual(@as(u32, header_length), parsed.data_offset);
    try std.testing.expectEqual(@as(usize, 9), wire.len);
}

test "FLV tag round trips timestamp, payload and previous tag size" {
    const wire = try encodeTag(std.testing.allocator, .{
        .type = .video,
        .timestamp_ms = 0x12345678,
        .stream_id = 0,
        .payload = "video-payload",
    });
    defer std.testing.allocator.free(wire);
    const tag = try parseTag(wire);
    try std.testing.expectEqual(TagType.video, tag.type);
    try std.testing.expectEqual(@as(u32, 0x12345678), tag.timestamp_ms);
    try std.testing.expectEqualStrings("video-payload", tag.payload);
    try std.testing.expectEqual(@as(usize, tag_header_length + 13 + previous_tag_size_length), wire.len);
}

test "FLV container parser round trips multiple tags" {
    const header = try encodeHeader(std.testing.allocator, .{ .version = 1, .audio = true, .video = true, .data_offset = header_length });
    defer std.testing.allocator.free(header);
    const audio = try encodeTag(std.testing.allocator, .{ .type = .audio, .timestamp_ms = 10, .stream_id = 0, .payload = "A" });
    defer std.testing.allocator.free(audio);
    const video = try encodeTag(std.testing.allocator, .{ .type = .video, .timestamp_ms = 20, .stream_id = 0, .payload = "V" });
    defer std.testing.allocator.free(video);
    const initial_size = [4]u8{ 0, 0, 0, 0 };
    const body = try std.mem.concat(std.testing.allocator, u8, &.{ &initial_size, audio, video });
    defer std.testing.allocator.free(body);
    const all = try std.mem.concat(std.testing.allocator, u8, &.{ header, body });
    defer std.testing.allocator.free(all);
    const parsed_header = try parseHeader(all);
    const tags = try parseContainer(all[header_length..], std.testing.allocator);
    defer std.testing.allocator.free(tags);
    try std.testing.expect(parsed_header.audio);
    try std.testing.expectEqual(@as(usize, 2), tags.len);
    try std.testing.expectEqual(TagType.audio, tags[0].type);
    try std.testing.expectEqual(TagType.video, tags[1].type);
}

test "incremental FLV parser handles split tags and bounded payload" {
    var parser = ContainerParser.init(std.testing.allocator, 16);
    defer parser.deinit();
    var tags: std.ArrayListUnmanaged(Tag) = .empty;
    defer {
        for (tags.items) |tag| std.testing.allocator.free(tag.payload);
        tags.deinit(std.testing.allocator);
    }
    const wire = try encodeTag(std.testing.allocator, .{ .type = .audio, .timestamp_ms = 5, .stream_id = 0, .payload = "0123456789" });
    defer std.testing.allocator.free(wire);
    _ = try parser.feed(wire[0..8], &tags);
    try std.testing.expectEqual(@as(usize, 0), tags.items.len);
    _ = try parser.feed(wire[8..], &tags);
    try std.testing.expectEqual(@as(usize, 1), tags.items.len);
    try std.testing.expectEqualStrings("0123456789", tags.items[0].payload);

    const oversized = try std.testing.allocator.alloc(u8, tag_header_length + 17 + previous_tag_size_length);
    defer std.testing.allocator.free(oversized);
    @memset(oversized, 0);
    oversized[0] = @backingInt(TagType.audio);
    oversized[1] = 0;
    oversized[2] = 0;
    oversized[3] = 17;
    try std.testing.expectError(error.TagTooLarge, parser.feed(oversized, &tags));
}
