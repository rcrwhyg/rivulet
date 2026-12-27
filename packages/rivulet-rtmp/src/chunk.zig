const std = @import("std");
const RtmpError = @import("errors.zig").RtmpError;

pub const MessageTypeId = struct {
    pub const set_chunk_size: u8 = 1;
    pub const abort: u8 = 2;
    pub const ack: u8 = 3;
    pub const user_control: u8 = 4;
    pub const window_ack_size: u8 = 5;
    pub const set_peer_bandwidth: u8 = 6;
    pub const audio: u8 = 8;
    pub const video: u8 = 9;
    pub const data_amf0: u8 = 18;
    pub const command_amf0: u8 = 20;
    pub const command_amf3: u8 = 17;
};

pub const OwnedMessage = struct {
    type_id: u8,
    stream_id: i32,
    timestamp: u32,
    payload: []u8,

    pub fn deinit(self: *OwnedMessage, allocator: std.mem.Allocator) void {
        allocator.free(self.payload);
        self.* = undefined;
    }
};

const ChunkState = struct {
    chunk_stream_id: u32,
    message_type_id: u8,
    message_stream_id: i32,
    message_length: usize,
    timestamp: u32,
    last_delta: u32,
    bytes_remaining: usize,
    payload: std.ArrayListUnmanaged(u8) = .empty,
    has_header: bool = false,
};

/// Incremental RTMP chunk decoder.
///
/// The decoder is sans-I/O and owns only protocol buffering. Transport adapters
/// can feed arbitrary slices; `feed` returns exactly how many input bytes were
/// consumed and appends complete messages with caller-owned payloads.
pub const ChunkDecoder = struct {
    allocator: std.mem.Allocator,
    chunk_size: usize,
    max_message_size: usize,
    max_buffered_bytes: usize,
    max_chunk_streams: usize,
    pending: std.ArrayListUnmanaged(u8) = .empty,
    states: []?ChunkState,

    pub fn init(
        allocator: std.mem.Allocator,
        chunk_size: usize,
        max_message_size: usize,
        max_chunk_streams: usize,
    ) std.mem.Allocator.Error!ChunkDecoder {
        std.debug.assert(chunk_size != 0);
        std.debug.assert(max_message_size != 0);
        std.debug.assert(max_chunk_streams != 0);
        const states = try allocator.alloc(?ChunkState, max_chunk_streams);
        @memset(states, null);
        return .{
            .allocator = allocator,
            .chunk_size = chunk_size,
            .max_message_size = max_message_size,
            .max_buffered_bytes = max_message_size + 1024 * 1024,
            .max_chunk_streams = max_chunk_streams,
            .states = states,
        };
    }

    pub fn deinit(self: *ChunkDecoder) void {
        for (self.states) |*optional| {
            if (optional.*) |*state| {
                state.payload.deinit(self.allocator);
                optional.* = null;
            }
        }
        self.pending.deinit(self.allocator);
        self.allocator.free(self.states);
        self.* = undefined;
    }

    pub fn setChunkSize(self: *ChunkDecoder, size: usize) RtmpError!void {
        if (size == 0) return error.ProtocolViolation;
        // A size change between complete messages is safe. Callers should use
        // the Set Chunk Size message event to synchronize this transition.
        for (self.states) |optional| {
            if (optional) |state| {
                if (state.bytes_remaining != 0) return error.InvalidState;
            }
        }
        self.chunk_size = size;
    }

    pub fn pendingCount(self: *const ChunkDecoder) usize {
        return self.pending.items.len;
    }

    pub fn hasPartialMessage(self: *const ChunkDecoder) bool {
        for (self.states) |optional| {
            if (optional) |state| {
                if (state.bytes_remaining != 0) return true;
            }
        }
        return false;
    }

    pub fn reset(self: *ChunkDecoder) void {
        for (self.states) |*optional| {
            if (optional.*) |*state| {
                state.payload.clearRetainingCapacity();
                optional.* = null;
            }
        }
        self.pending.clearRetainingCapacity();
    }

    pub fn feed(
        self: *ChunkDecoder,
        input: []const u8,
        messages: *std.ArrayListUnmanaged(OwnedMessage),
    ) (RtmpError || std.mem.Allocator.Error)!usize {
        const buffered_before = self.pending.items.len;
        if (buffered_before + input.len > self.max_buffered_bytes) return error.MessageTooLarge;
        try self.pending.appendSlice(self.allocator, input);

        while (true) {
            const header = self.parseHeaderLength() catch |err| switch (err) {
                error.Incomplete => break,
                else => return err,
            };
            if (self.pending.items.len < header.total_len) break;
            var extended_timestamp: ?u32 = null;
            if (header.has_extended_timestamp) {
                const start = header.total_len - 4;
                extended_timestamp = std.mem.readInt(u32, self.pending.items[start..][0..4], .big);
            }
            const state = try self.stateForHeader(header);
            try self.applyHeader(state, header, extended_timestamp);
            const payload_len = @min(self.chunk_size, state.bytes_remaining);
            if (self.pending.items.len < header.total_len + payload_len) break;
            const payload_start = header.total_len;
            const payload_end = payload_start + payload_len;

            try state.payload.appendSlice(
                self.allocator,
                self.pending.items[payload_start..payload_end],
            );
            state.bytes_remaining -= payload_len;
            if (state.bytes_remaining == 0) {
                const message: OwnedMessage = .{
                    .type_id = state.message_type_id,
                    .stream_id = state.message_stream_id,
                    .timestamp = state.timestamp,
                    .payload = try self.allocator.dupe(u8, state.payload.items),
                };
                errdefer self.allocator.free(message.payload);
                try messages.append(self.allocator, message);
                state.payload.clearRetainingCapacity();
            }

            const consumed = payload_end;
            const remaining_len = self.pending.items.len - consumed;
            if (remaining_len != 0) {
                std.mem.copyForwards(
                    u8,
                    self.pending.items[0..remaining_len],
                    self.pending.items[consumed..],
                );
            }
            self.pending.shrinkRetainingCapacity(remaining_len);
        }

        return buffered_before + input.len - self.pending.items.len;
    }

    const ParsedHeader = struct {
        format: u2,
        chunk_stream_id: u32,
        timestamp_or_delta: u32 = 0,
        message_length: usize = 0,
        message_type_id: u8 = 0,
        message_stream_id: i32 = 0,
        has_extended_timestamp: bool,
        total_len: usize,
    };

    fn parseHeaderLength(self: *ChunkDecoder) RtmpError!ParsedHeader {
        const bytes = self.pending.items;
        if (bytes.len == 0) return error.Incomplete;
        const format: u2 = @intCast(bytes[0] >> 6);
        const compact_id: u6 = @truncate(bytes[0] & 0x3f);

        var id: u32 = compact_id;
        var basic_len: usize = 1;
        if (compact_id == 0) {
            if (bytes.len < 2) return error.Incomplete;
            id = @as(u32, bytes[1]) + 64;
            basic_len = 2;
        } else if (compact_id == 1) {
            if (bytes.len < 3) return error.Incomplete;
            id = 64 + @as(u32, bytes[1]) + @as(u32, bytes[2]) * 256;
            basic_len = 3;
        }
        if (id == 0 or id >= self.max_chunk_streams) return error.InvalidChunkStreamId;

        const fixed_len: usize = switch (format) {
            0 => 11,
            1 => 7,
            2 => 3,
            3 => 0,
        };
        const required = basic_len + fixed_len;
        if (bytes.len < required) return error.Incomplete;

        var timestamp_or_delta: u32 = 0;
        var message_length: usize = 0;
        var type_id: u8 = 0;
        var stream_id: i32 = 0;
        if (format == 0) {
            timestamp_or_delta = readU24(bytes[basic_len..][0..3]);
            message_length = readU24(bytes[basic_len + 3 ..][0..3]);
            type_id = bytes[basic_len + 6];
            stream_id = std.mem.readInt(i32, bytes[basic_len + 7 ..][0..4], .little);
        } else if (format == 1) {
            timestamp_or_delta = readU24(bytes[basic_len..][0..3]);
            message_length = readU24(bytes[basic_len + 3 ..][0..3]);
            type_id = bytes[basic_len + 6];
        } else if (format == 2) {
            timestamp_or_delta = readU24(bytes[basic_len..][0..3]);
        }

        var has_extended = timestamp_or_delta == 0xffffff;
        if (format == 3 and self.hasPartialMessageForId(id)) has_extended = false;
        const total = required + @as(usize, if (has_extended) 4 else 0);
        return .{
            .format = format,
            .chunk_stream_id = id,
            .timestamp_or_delta = timestamp_or_delta,
            .message_length = message_length,
            .message_type_id = type_id,
            .message_stream_id = stream_id,
            .has_extended_timestamp = has_extended,
            .total_len = total,
        };
    }

    fn stateForHeader(
        self: *ChunkDecoder,
        header: ParsedHeader,
    ) (RtmpError || std.mem.Allocator.Error)!*ChunkState {
        const slot = @as(usize, @intCast(header.chunk_stream_id)) % self.max_chunk_streams;
        const optional = &self.states[slot];
        if (optional.*) |*state| {
            if (state.chunk_stream_id != header.chunk_stream_id) return error.StreamTableFull;
            return state;
        }
        if (header.format != 0) return error.ProtocolViolation;
        optional.* = .{
            .chunk_stream_id = header.chunk_stream_id,
            .message_type_id = header.message_type_id,
            .message_stream_id = header.message_stream_id,
            .message_length = header.message_length,
            .timestamp = header.timestamp_or_delta,
            .last_delta = 0,
            .bytes_remaining = header.message_length,
            .has_header = true,
        };
        if (header.message_length > self.max_message_size) return error.MessageTooLarge;
        return &optional.*.?;
    }

    fn applyHeader(
        self: *ChunkDecoder,
        state: *ChunkState,
        header: ParsedHeader,
        extended: ?u32,
    ) RtmpError!void {
        switch (header.format) {
            0 => {
                if (header.message_length > self.max_message_size) return error.MessageTooLarge;
                state.payload.clearRetainingCapacity();
                state.message_type_id = header.message_type_id;
                state.message_stream_id = header.message_stream_id;
                state.message_length = header.message_length;
                state.timestamp = header.timestamp_or_delta;
                state.last_delta = 0;
                state.bytes_remaining = header.message_length;
                if (header.has_extended_timestamp) state.timestamp = extended.?;
            },
            1 => {
                if (!state.has_header) return error.ProtocolViolation;
                if (header.message_length > self.max_message_size) return error.MessageTooLarge;
                const delta = if (header.has_extended_timestamp)
                    extended.?
                else
                    header.timestamp_or_delta;
                state.payload.clearRetainingCapacity();
                state.message_type_id = header.message_type_id;
                state.message_length = header.message_length;
                state.timestamp +%= delta;
                state.last_delta = delta;
                state.bytes_remaining = header.message_length;
            },
            2 => {
                if (!state.has_header) return error.ProtocolViolation;
                const delta = if (header.has_extended_timestamp)
                    extended.?
                else
                    header.timestamp_or_delta;
                state.payload.clearRetainingCapacity();
                state.timestamp +%= delta;
                state.last_delta = delta;
                state.bytes_remaining = state.message_length;
            },
            3 => {
                if (!state.has_header) return error.ProtocolViolation;
                if (state.bytes_remaining == 0) {
                    // Type 3 can begin a new message using the previous header.
                    const delta = if (header.has_extended_timestamp)
                        extended.?
                    else
                        state.last_delta;
                    state.payload.clearRetainingCapacity();
                    state.timestamp +%= delta;
                    state.bytes_remaining = state.message_length;
                } else if (header.has_extended_timestamp) {
                    // A type 3 continuation does not include the extended byte
                    // except immediately after a type 0/1/2 header that marked it.
                    return error.ProtocolViolation;
                }
            },
        }
        state.has_header = true;
    }

    fn hasPartialMessageForId(self: *ChunkDecoder, id: u32) bool {
        const slot = @as(usize, @intCast(id)) % self.max_chunk_streams;
        const optional = self.states[slot] orelse return false;
        return optional.chunk_stream_id == id and optional.bytes_remaining != 0;
    }
};

fn readU24(bytes: *const [3]u8) u32 {
    return (@as(u32, bytes[0]) << 16) | (@as(u32, bytes[1]) << 8) | bytes[2];
}

test "chunk decoder assembles a type 0 message" {
    var decoder = try ChunkDecoder.init(std.testing.allocator, 128, 1024, 8);
    defer decoder.deinit();
    var messages: std.ArrayListUnmanaged(OwnedMessage) = .empty;
    defer {
        for (messages.items) |*message| message.deinit(std.testing.allocator);
        messages.deinit(std.testing.allocator);
    }

    var bytes: [17]u8 = undefined;
    bytes[0] = 0x02; // format 0, compact chunk id 2
    writeU24(bytes[1..4], 1000);
    writeU24(bytes[4..7], 5);
    bytes[7] = 20;
    std.mem.writeInt(i32, bytes[8..12], 42, .little);
    @memcpy(bytes[12..17], "hello");
    const consumed = try decoder.feed(&bytes, &messages);

    try std.testing.expectEqual(@as(usize, bytes.len), consumed);
    try std.testing.expectEqual(@as(usize, 1), messages.items.len);
    try std.testing.expectEqual(@as(u8, 20), messages.items[0].type_id);
    try std.testing.expectEqual(@as(i32, 42), messages.items[0].stream_id);
    try std.testing.expectEqual(@as(u32, 1000), messages.items[0].timestamp);
    try std.testing.expectEqualStrings("hello", messages.items[0].payload);
}

test "chunk decoder assembles continuation chunks" {
    var decoder = try ChunkDecoder.init(std.testing.allocator, 4, 64, 8);
    defer decoder.deinit();
    var messages: std.ArrayListUnmanaged(OwnedMessage) = .empty;
    defer {
        for (messages.items) |*message| message.deinit(std.testing.allocator);
        messages.deinit(std.testing.allocator);
    }

    var bytes: std.ArrayListUnmanaged(u8) = .empty;
    defer bytes.deinit(std.testing.allocator);
    try appendType0(&bytes, 20, 9, 20, 7, "1234");
    try bytes.append(std.testing.allocator, 0xc2);
    try bytes.appendSlice(std.testing.allocator, "5678");
    try bytes.append(std.testing.allocator, 0xc2);
    try bytes.append(std.testing.allocator, '9');

    _ = try decoder.feed(bytes.items, &messages);
    try std.testing.expectEqual(@as(usize, 1), messages.items.len);
    try std.testing.expectEqualStrings("123456789", messages.items[0].payload);
    try std.testing.expectEqual(@as(usize, 0), decoder.pendingCount());
    try std.testing.expect(!decoder.hasPartialMessage());
}

test "chunk decoder retains incomplete transport input" {
    var decoder = try ChunkDecoder.init(std.testing.allocator, 128, 64, 8);
    defer decoder.deinit();
    var messages: std.ArrayListUnmanaged(OwnedMessage) = .empty;
    defer messages.deinit(std.testing.allocator);

    var bytes: [10]u8 = undefined;
    bytes[0] = 0x02;
    writeU24(bytes[1..4], 5);
    writeU24(bytes[4..7], 12);
    bytes[7] = 9;
    const consumed = try decoder.feed(bytes[0..10], &messages);
    try std.testing.expectEqual(@as(usize, 0), consumed);
    try std.testing.expectEqual(@as(usize, 10), decoder.pendingCount());

    bytes[8] = 0;
    bytes[9] = 0;
    try std.testing.expectEqual(@as(usize, 0), try decoder.feed(&.{}, &messages));
}

test "chunk decoder rejects oversized messages before buffering payload" {
    var decoder = try ChunkDecoder.init(std.testing.allocator, 128, 8, 8);
    defer decoder.deinit();
    var messages: std.ArrayListUnmanaged(OwnedMessage) = .empty;
    defer messages.deinit(std.testing.allocator);
    var bytes: [12]u8 = undefined;
    bytes[0] = 0x02;
    writeU24(bytes[1..4], 0);
    writeU24(bytes[4..7], 9);
    bytes[7] = 9;
    std.mem.writeInt(i32, bytes[8..12], 1, .little);
    try std.testing.expectError(error.MessageTooLarge, decoder.feed(&bytes, &messages));
}

fn appendType0(
    bytes: *std.ArrayListUnmanaged(u8),
    timestamp: u32,
    length: usize,
    type_id: u8,
    stream_id: i32,
    prefix: []const u8,
) std.mem.Allocator.Error!void {
    try bytes.append(std.testing.allocator, 0x02);
    try writeU24At(bytes, timestamp);
    try writeU24At(bytes, @intCast(length));
    try bytes.append(std.testing.allocator, type_id);
    var stream: [4]u8 = undefined;
    std.mem.writeInt(i32, &stream, stream_id, .little);
    try bytes.appendSlice(std.testing.allocator, &stream);
    try bytes.appendSlice(std.testing.allocator, prefix);
}

fn writeU24At(bytes: *std.ArrayListUnmanaged(u8), value: u32) std.mem.Allocator.Error!void {
    var encoded: [3]u8 = undefined;
    writeU24(&encoded, value);
    try bytes.appendSlice(std.testing.allocator, &encoded);
}

fn writeU24(destination: *[3]u8, value: u32) void {
    destination[0] = @truncate(value >> 16);
    destination[1] = @truncate(value >> 8);
    destination[2] = @truncate(value);
}
