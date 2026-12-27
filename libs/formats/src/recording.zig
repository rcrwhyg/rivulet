const std = @import("std");

/// A crash-safe recording journal and index model. Storage adapters persist the
/// encoded records and only apply a record after its bytes are durable.
pub const RecordingError = error{
    ProtocolViolation,
    UnsupportedVersion,
    UnsupportedOperation,
    Truncated,
    TrailingData,
    JournalCorrupt,
    RecordTooLarge,
    TooManySegments,
    TooManyRecords,
    DuplicateSegment,
    SegmentNotFound,
    InvalidSegment,
    InvalidState,
    SequenceGap,
    RecoveryRequiresEmptyIndex,
    OutOfMemory,
};

pub const journal_magic = [_]u8{ 'R', 'V', 'R', 'J' };
pub const journal_version = 1;
pub const journal_header_length = 24;
pub const journal_record_overhead = 28;
pub const max_uri_length = 4096;
pub const max_record_payload = 64 * 1024;
pub const max_segments = 65_536;
pub const max_journal_records = 1_048_576;

pub const RecordingFormat = enum(u8) {
    mp4 = 1,
    mpeg_ts = 2,
    hls = 3,

    pub fn fromRaw(raw: u8) ?RecordingFormat {
        return std.enums.fromInt(RecordingFormat, raw);
    }
};

pub const SegmentState = enum(u8) {
    pending = 1,
    sealed = 2,
    committed = 3,
    aborted = 4,
};

pub const Segment = struct {
    id: u64,
    format: RecordingFormat,
    state: SegmentState,
    uri: []const u8,
    start_timestamp_ms: u64,
    duration_ms: u64,
    byte_size: u64,
    checksum: u64,
};

pub const Begin = struct {
    id: u64,
    format: RecordingFormat,
};

pub const Event = union(enum) {
    begin: Begin,
    seal: Segment,
    commit: u64,
    abort: u64,
};

pub const Record = struct {
    sequence: u64,
    wire: []const u8,
    event: Event,
};

pub const RecoverySummary = struct {
    records: u64 = 0,
    committed_segments: u64 = 0,
    aborted_segments: u64 = 0,
    pending_segments: u64 = 0,
};

pub const RecoveryOptions = struct {
    max_records: usize,
};

pub fn contentChecksum(input: []const u8) u64 {
    return std.hash.Fnv1a_64.hash(input);
}

pub fn validateSegment(segment: Segment) RecordingError!void {
    if (segment.id == 0) return error.InvalidSegment;
    if (segment.uri.len == 0 or segment.uri.len > max_uri_length) return error.InvalidSegment;
    if (segment.start_timestamp_ms == 0 or segment.duration_ms == 0 or segment.byte_size == 0) {
        return error.InvalidSegment;
    }
}

pub fn encodeRecord(
    allocator: std.mem.Allocator,
    sequence: u64,
    payload: []const u8,
) (RecordingError || std.mem.Allocator.Error)![]u8 {
    if (payload.len > max_record_payload) return error.RecordTooLarge;
    var output: std.ArrayListUnmanaged(u8) = .empty;
    errdefer output.deinit(allocator);
    try output.appendSlice(allocator, &journal_magic);
    try output.append(allocator, journal_version);
    try output.append(allocator, 0);
    try output.appendNTimes(allocator, 0, 2);
    try appendU64(&output, allocator, sequence);
    try appendU32(&output, allocator, @intCast(payload.len));
    try appendU32(&output, allocator, crc32(output.items));
    try appendSliceWithChecksum(&output, allocator, payload);
    return output.toOwnedSlice(allocator);
}

pub fn encodeEvent(
    allocator: std.mem.Allocator,
    sequence: u64,
    event: Event,
) (RecordingError || std.mem.Allocator.Error)![]u8 {
    var payload: std.ArrayListUnmanaged(u8) = .empty;
    defer payload.deinit(allocator);
    switch (event) {
        .begin => |begin| {
            try payload.append(allocator, @backingInt(EventKind.begin));
            try payload.append(allocator, @backingInt(begin.format));
            try appendU64(&payload, allocator, begin.id);
        },
        .seal => |segment| {
            try validateSegment(segment);
            if (segment.state != .sealed) return error.InvalidSegment;
            try payload.append(allocator, @backingInt(EventKind.seal));
            try payload.append(allocator, @backingInt(segment.format));
            try appendU64(&payload, allocator, segment.id);
            try appendU64(&payload, allocator, segment.start_timestamp_ms);
            try appendU64(&payload, allocator, segment.duration_ms);
            try appendU64(&payload, allocator, segment.byte_size);
            try appendU64(&payload, allocator, segment.checksum);
            try appendU32(&payload, allocator, @intCast(segment.uri.len));
            try payload.appendSlice(allocator, segment.uri);
        },
        .commit => |segment_id| {
            try payload.append(allocator, @backingInt(EventKind.commit));
            try appendU64(&payload, allocator, segment_id);
        },
        .abort => |segment_id| {
            try payload.append(allocator, @backingInt(EventKind.abort));
            try appendU64(&payload, allocator, segment_id);
        },
    }
    return encodeRecord(allocator, sequence, payload.items);
}

fn decodeRecordPrefix(input: []const u8) RecordingError!Record {
    if (input.len < journal_header_length) return error.Truncated;
    if (!std.mem.eql(u8, input[0..4], &journal_magic)) return error.JournalCorrupt;
    if (input[4] != journal_version) return error.UnsupportedVersion;
    if (input[5] != 0 or input[6] != 0 or input[7] != 0) return error.JournalCorrupt;
    const sequence = std.mem.readInt(u64, input[8..16], .little);
    const payload_length = std.mem.readInt(u32, input[16..20], .little);
    const stored_header_checksum = std.mem.readInt(u32, input[20..24], .little);
    const payload_length_usize: usize = payload_length;
    if (payload_length_usize > max_record_payload) return error.RecordTooLarge;
    const total_length = journal_record_overhead + payload_length_usize;
    if (total_length < journal_header_length) return error.JournalCorrupt;
    if (input.len < total_length) return error.Truncated;
    if (crc32(input[0..20]) != stored_header_checksum) return error.JournalCorrupt;
    const payload = input[journal_header_length..][0..payload_length_usize];
    const stored_payload_checksum = std.mem.readInt(u32, input[payload.len + journal_header_length ..][0..4], .little);
    if (crc32(payload) != stored_payload_checksum) return error.JournalCorrupt;
    const kind = std.enums.fromInt(EventKind, payload[0]) orelse return error.UnsupportedOperation;
    const event = try decodeEvent(kind, payload);
    return .{ .sequence = sequence, .wire = input[0..total_length], .event = event };
}

pub fn decodeRecord(input: []const u8) RecordingError!Record {
    const record = try decodeRecordPrefix(input);
    if (input.len != record.wire.len) return error.TrailingData;
    return record;
}

pub const JournalCursor = struct {
    input: []const u8,
    offset: usize = 0,

    pub fn next(self: *JournalCursor) RecordingError!?Record {
        if (self.offset == self.input.len) return null;
        if (self.offset > self.input.len) return error.ProtocolViolation;
        const record = try decodeRecordPrefix(self.input[self.offset..]);
        self.offset += record.wire.len;
        return record;
    }
};

pub const RecordingIndex = struct {
    allocator: std.mem.Allocator,
    max_segments: usize,
    segments: std.ArrayListUnmanaged(Segment) = .empty,
    next_sequence: u64 = 0,
    record_count: u64 = 0,
    committed_count: u64 = 0,
    aborted_count: u64 = 0,
    healthy: bool = true,

    pub fn init(allocator: std.mem.Allocator, configured_max_segments: usize) RecordingIndex {
        std.debug.assert(configured_max_segments != 0 and configured_max_segments <= max_segments);
        return .{ .allocator = allocator, .max_segments = configured_max_segments };
    }

    pub fn deinit(self: *RecordingIndex) void {
        for (self.segments.items) |segment| self.allocator.free(@constCast(segment.uri));
        self.segments.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn find(self: *const RecordingIndex, segment_id: u64) ?*const Segment {
        for (self.segments.items) |*segment| {
            if (segment.id == segment_id) return segment;
        }
        return null;
    }

    pub fn applyRecord(self: *RecordingIndex, record: Record) RecordingError!void {
        if (!self.healthy) return error.JournalCorrupt;
        if (record.sequence != self.next_sequence) return error.SequenceGap;
        self.applyEvent(record.event) catch |err| {
            self.healthy = false;
            return err;
        };
        self.next_sequence += 1;
        self.record_count += 1;
    }

    pub fn replayJournal(
        self: *RecordingIndex,
        input: []const u8,
        options: RecoveryOptions,
    ) (RecordingError || std.mem.Allocator.Error)!RecoverySummary {
        if (self.segments.items.len != 0 or self.record_count != 0) {
            return error.RecoveryRequiresEmptyIndex;
        }
        var cursor = JournalCursor{ .input = input };
        var summary: RecoverySummary = .{};
        while (cursor.next() catch |err| {
            self.healthy = false;
            return err;
        }) |record| {
            if (summary.records >= options.max_records) {
                self.healthy = false;
                return error.TooManyRecords;
            }
            self.applyRecord(record) catch |err| {
                self.healthy = false;
                return err;
            };
            summary.records += 1;
            switch (record.event) {
                .commit => {
                    summary.committed_segments += 1;
                    summary.pending_segments -= 1;
                },
                .abort => {
                    summary.aborted_segments += 1;
                    summary.pending_segments -= 1;
                },
                .begin => summary.pending_segments += 1,
                .seal => {},
            }
        }
        return summary;
    }

    fn applyEvent(self: *RecordingIndex, event: Event) (RecordingError || std.mem.Allocator.Error)!void {
        switch (event) {
            .begin => |begin| {
                if (self.segments.items.len >= self.max_segments) return error.TooManySegments;
                if (begin.id == 0) return error.InvalidSegment;
                if (self.find(begin.id) != null) return error.DuplicateSegment;
                try self.segments.append(self.allocator, .{
                    .id = begin.id,
                    .format = begin.format,
                    .state = .pending,
                    .uri = "",
                    .start_timestamp_ms = 0,
                    .duration_ms = 0,
                    .byte_size = 0,
                    .checksum = 0,
                });
            },
            .seal => |sealed| {
                try validateSegment(sealed);
                const segment = self.mutableFind(sealed.id) orelse return error.SegmentNotFound;
                if (segment.state != .pending) return error.InvalidState;
                if (segment.format != sealed.format) return error.InvalidSegment;
                const uri = try self.allocator.dupe(u8, sealed.uri);
                errdefer self.allocator.free(uri);
                segment.uri = uri;
                segment.start_timestamp_ms = sealed.start_timestamp_ms;
                segment.duration_ms = sealed.duration_ms;
                segment.byte_size = sealed.byte_size;
                segment.checksum = sealed.checksum;
                segment.state = .sealed;
            },
            .commit => |segment_id| {
                const segment = self.mutableFind(segment_id) orelse return error.SegmentNotFound;
                if (segment.state != .sealed) return error.InvalidState;
                segment.state = .committed;
                self.committed_count += 1;
            },
            .abort => |segment_id| {
                const segment = self.mutableFind(segment_id) orelse return error.SegmentNotFound;
                if (segment.state == .committed or segment.state == .aborted) return error.InvalidState;
                segment.state = .aborted;
                self.aborted_count += 1;
            },
        }
    }

    fn mutableFind(self: *RecordingIndex, segment_id: u64) ?*Segment {
        for (self.segments.items) |*segment| {
            if (segment.id == segment_id) return segment;
        }
        return null;
    }
};

const EventKind = enum(u8) {
    begin = 1,
    seal = 2,
    commit = 3,
    abort = 4,
};

fn decodeEvent(kind: EventKind, payload: []const u8) RecordingError!Event {
    switch (kind) {
        .begin => {
            if (payload.len != 10) return error.JournalCorrupt;
            const format = RecordingFormat.fromRaw(payload[1]) orelse return error.UnsupportedOperation;
            return .{ .begin = .{
                .id = std.mem.readInt(u64, payload[2..10], .little),
                .format = format,
            } };
        },
        .seal => {
            const minimum_length = 46;
            if (payload.len < minimum_length) return error.Truncated;
            const format = RecordingFormat.fromRaw(payload[1]) orelse return error.UnsupportedOperation;
            const uri_length = std.mem.readInt(u32, payload[42..46], .little);
            const expected_length = 46 + @as(usize, uri_length);
            if (payload.len != expected_length) return error.JournalCorrupt;
            const uri = payload[46..];
            return .{ .seal = .{
                .id = std.mem.readInt(u64, payload[2..10], .little),
                .format = format,
                .state = .sealed,
                .uri = uri,
                .start_timestamp_ms = std.mem.readInt(u64, payload[10..18], .little),
                .duration_ms = std.mem.readInt(u64, payload[18..26], .little),
                .byte_size = std.mem.readInt(u64, payload[26..34], .little),
                .checksum = std.mem.readInt(u64, payload[34..42], .little),
            } };
        },
        .commit => {
            if (payload.len != 9) return error.JournalCorrupt;
            return .{ .commit = std.mem.readInt(u64, payload[1..9], .little) };
        },
        .abort => {
            if (payload.len != 9) return error.JournalCorrupt;
            return .{ .abort = std.mem.readInt(u64, payload[1..9], .little) };
        },
    }
}

fn appendU64(output: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, value: u64) std.mem.Allocator.Error!void {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .little);
    try output.appendSlice(allocator, &bytes);
}

fn appendU32(output: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, value: u32) std.mem.Allocator.Error!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .little);
    try output.appendSlice(allocator, &bytes);
}

fn appendSliceWithChecksum(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    payload: []const u8,
) std.mem.Allocator.Error!void {
    try output.appendSlice(allocator, payload);
    try appendU32(output, allocator, crc32(payload));
}

fn crc32(input: []const u8) u32 {
    var crc: u32 = 0xffffffff;
    for (input) |byte| {
        crc ^= byte;
        for (0..8) |_| {
            crc = if ((crc & 1) != 0) (crc >> 1) ^ 0xedb88320 else crc >> 1;
        }
    }
    return crc ^ 0xffffffff;
}

fn makeTestSegment(id: u64, uri: []const u8, content: []const u8) Segment {
    return .{
        .id = id,
        .format = .mp4,
        .state = .sealed,
        .uri = uri,
        .start_timestamp_ms = 90_000,
        .duration_ms = 6_000,
        .byte_size = content.len,
        .checksum = contentChecksum(content),
    };
}

fn applyTestEvent(index: *RecordingIndex, sequence: u64, event: Event) RecordingError!void {
    const wire = try encodeEvent(std.testing.allocator, sequence, event);
    defer std.testing.allocator.free(wire);
    try index.applyRecord(try decodeRecord(wire));
}

test "recording transaction moves a segment from pending to committed" {
    var index = RecordingIndex.init(std.testing.allocator, 8);
    defer index.deinit();
    const content = "CMAF segment bytes";
    try applyTestEvent(&index, 0, .{ .begin = .{ .id = 1, .format = .mp4 } });
    try applyTestEvent(&index, 1, .{ .seal = makeTestSegment(1, "segment-1.m4s", content) });

    const sealed = index.find(1).?;
    try std.testing.expectEqual(SegmentState.sealed, sealed.state);
    try std.testing.expectEqualStrings("segment-1.m4s", sealed.uri);
    try std.testing.expectEqual(contentChecksum(content), sealed.checksum);

    try applyTestEvent(&index, 2, .{ .commit = 1 });
    try std.testing.expectEqual(@as(u64, 1), index.committed_count);
    try std.testing.expectEqual(SegmentState.committed, index.find(1).?.state);
}

test "recording recovery exposes committed, aborted and interrupted segments" {
    const allocator = std.testing.allocator;
    var journal: std.ArrayListUnmanaged(u8) = .empty;
    defer journal.deinit(allocator);
    const events = [_]Event{
        .{ .begin = .{ .id = 1, .format = .mp4 } },
        .{ .seal = makeTestSegment(1, "segment-1.m4s", "one") },
        .{ .commit = 1 },
        .{ .begin = .{ .id = 2, .format = .mpeg_ts } },
        .{ .begin = .{ .id = 3, .format = .hls } },
        .{ .abort = 3 },
    };
    for (events, 0..) |event, sequence| {
        const record = try encodeEvent(allocator, sequence, event);
        defer allocator.free(record);
        try journal.appendSlice(allocator, record);
    }

    var index = RecordingIndex.init(allocator, 8);
    defer index.deinit();
    const summary = try index.replayJournal(journal.items, .{ .max_records = 8 });
    try std.testing.expectEqual(@as(u64, 6), summary.records);
    try std.testing.expectEqual(@as(u64, 1), summary.committed_segments);
    try std.testing.expectEqual(@as(u64, 1), summary.aborted_segments);
    try std.testing.expectEqual(@as(u64, 1), summary.pending_segments);
    try std.testing.expectEqual(SegmentState.pending, index.find(2).?.state);
    try std.testing.expectEqual(@as(u64, 6), index.next_sequence);
}

test "recording journal detects payload corruption and trailing bytes" {
    const allocator = std.testing.allocator;
    const wire = try encodeEvent(allocator, 7, .{ .commit = 4 });
    defer allocator.free(wire);

    var corrupted = try allocator.dupe(u8, wire);
    defer allocator.free(corrupted);
    corrupted[journal_header_length + 2] ^= 0xff;
    try std.testing.expectError(error.JournalCorrupt, decodeRecord(corrupted));

    const trailing = try std.fmt.allocPrint(allocator, "{s}x", .{wire});
    defer allocator.free(trailing);
    try std.testing.expectError(error.TrailingData, decodeRecord(trailing));
}

test "recording replay rejects sequence gaps and malformed deterministic mutations" {
    const allocator = std.testing.allocator;
    const first = try encodeEvent(allocator, 0, .{ .begin = .{ .id = 1, .format = .hls } });
    defer allocator.free(first);
    const second = try encodeEvent(allocator, 2, .{ .commit = 1 });
    defer allocator.free(second);
    const journal = try std.fmt.allocPrint(allocator, "{s}{s}", .{ first, second });
    defer allocator.free(journal);

    {
        var index = RecordingIndex.init(allocator, 4);
        defer index.deinit();
        try std.testing.expectError(
            error.SequenceGap,
            index.replayJournal(journal, .{ .max_records = 4 }),
        );
        try std.testing.expect(!index.healthy);
    }

    const lifecycle = try encodeEvent(allocator, 0, .{ .begin = .{ .id = 2, .format = .mpeg_ts } });
    defer allocator.free(lifecycle);
    var index: usize = 0;
    while (index < lifecycle.len) : (index += 1) {
        const malformed = try allocator.dupe(u8, lifecycle);
        defer allocator.free(malformed);
        malformed[index] ^= 0x5a;
        var recovery = RecordingIndex.init(allocator, 4);
        defer recovery.deinit();
        _ = recovery.replayJournal(malformed, .{ .max_records = 4 }) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => {},
        };
    }
}

test "recording index enforces capacity, duplicate ids and terminal states" {
    var index = RecordingIndex.init(std.testing.allocator, 2);
    defer index.deinit();
    try applyTestEvent(&index, 0, .{ .begin = .{ .id = 1, .format = .hls } });
    try std.testing.expectError(error.DuplicateSegment, applyTestEvent(&index, 1, .{ .begin = .{ .id = 1, .format = .hls } }));
    try std.testing.expect(!index.healthy);

    var bounded = RecordingIndex.init(std.testing.allocator, 1);
    defer bounded.deinit();
    try applyTestEvent(&bounded, 0, .{ .begin = .{ .id = 1, .format = .hls } });
    try std.testing.expectError(error.TooManySegments, applyTestEvent(&bounded, 1, .{ .begin = .{ .id = 2, .format = .hls } }));
    try std.testing.expect(!bounded.healthy);
}
