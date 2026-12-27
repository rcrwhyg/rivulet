const std = @import("std");

/// Bounded DTLS 1.2 record and handshake framing codec. This module owns no
/// sockets, timers, handshake state or cryptographic record protection.
pub const DtlsError = std.mem.Allocator.Error || error{
    ProtocolViolation,
    UnsupportedVersion,
    UnsupportedContentType,
    PacketTooLarge,
    RecordTooLarge,
    HandshakeTooLarge,
    Truncated,
    TrailingData,
    InvalidFragment,
    ConflictingFragment,
    MessageConflict,
    TooManyPendingMessages,
    InvalidState,
};

pub const record_header_length = 13;
pub const handshake_header_length = 12;
pub const max_datagram_length = 65_535;
pub const max_record_payload = 16_384;
pub const max_handshake_message = 16_384;
pub const max_pending_handshake_messages = 8;

pub const ProtocolVersion = enum(u16) {
    dtls_1_0 = 0xFEFF,
    dtls_1_2 = 0xFEFD,
};

pub const ContentType = enum(u8) {
    change_cipher_spec = 20,
    alert = 21,
    handshake = 22,
    application_data = 23,
    heartbeat = 24,
};

pub const HandshakeType = enum(u8) {
    hello_request = 0,
    client_hello = 1,
    server_hello = 2,
    hello_verify_request = 3,
    certificate = 11,
    server_key_exchange = 12,
    certificate_request = 13,
    server_hello_done = 14,
    certificate_verify = 15,
    client_key_exchange = 16,
    finished = 20,
    _,
};

pub const Record = struct {
    content_type: ContentType,
    version: ProtocolVersion,
    epoch: u16,
    sequence_number: u48,
    fragment: []const u8,
};

pub const RecordIterator = struct {
    datagram: []const u8,
    cursor: usize = 0,

    pub fn init(datagram: []const u8) DtlsError!RecordIterator {
        if (datagram.len > max_datagram_length) return error.PacketTooLarge;
        return .{ .datagram = datagram };
    }

    pub fn next(self: *RecordIterator) DtlsError!?Record {
        if (self.cursor == self.datagram.len) return null;
        if (self.datagram.len - self.cursor < record_header_length) return error.Truncated;

        const header = self.datagram[self.cursor..][0..record_header_length];
        const content_type = std.enums.fromInt(ContentType, header[0]) orelse
            return error.UnsupportedContentType;
        const version = std.enums.fromInt(
            ProtocolVersion,
            std.mem.readInt(u16, header[1..3], .big),
        ) orelse return error.UnsupportedVersion;
        const epoch = std.mem.readInt(u16, header[3..5], .big);
        const sequence_number = std.mem.readInt(u48, header[5..11], .big);
        const length = std.mem.readInt(u16, header[11..13], .big);
        if (length > max_record_payload) return error.RecordTooLarge;

        const fragment_start = self.cursor + record_header_length;
        if (self.datagram.len - fragment_start < length) return error.Truncated;
        const fragment = self.datagram[fragment_start..][0..length];
        self.cursor = fragment_start + length;
        return .{
            .content_type = content_type,
            .version = version,
            .epoch = epoch,
            .sequence_number = sequence_number,
            .fragment = fragment,
        };
    }
};

pub fn parseExactRecord(input: []const u8) DtlsError!Record {
    var iterator = try RecordIterator.init(input);
    const record = (try iterator.next()) orelse return error.Truncated;
    if (try iterator.next() != null) return error.TrailingData;
    return record;
}

pub fn encodeRecord(allocator: std.mem.Allocator, record: Record) DtlsError![]u8 {
    if (record.fragment.len > max_record_payload) return error.RecordTooLarge;
    const output = try allocator.alloc(u8, record_header_length + record.fragment.len);
    errdefer allocator.free(output);
    output[0] = @backingInt(record.content_type);
    std.mem.writeInt(u16, output[1..3], @backingInt(record.version), .big);
    std.mem.writeInt(u16, output[3..5], record.epoch, .big);
    std.mem.writeInt(u48, output[5..11], record.sequence_number, .big);
    std.mem.writeInt(u16, output[11..13], @intCast(record.fragment.len), .big);
    @memcpy(output[record_header_length..], record.fragment);
    return output;
}

pub const HandshakeFragment = struct {
    message_type: HandshakeType,
    message_length: usize,
    message_seq: u16,
    fragment_offset: usize,
    body: []const u8,
};

pub const HandshakeFragmentIterator = struct {
    payload: []const u8,
    cursor: usize = 0,

    pub fn init(payload: []const u8) HandshakeFragmentIterator {
        return .{ .payload = payload };
    }

    pub fn next(self: *HandshakeFragmentIterator) DtlsError!?HandshakeFragment {
        if (self.cursor == self.payload.len) return null;
        if (self.payload.len - self.cursor < handshake_header_length) return error.Truncated;

        const header = self.payload[self.cursor..][0..handshake_header_length];
        const message_type: HandshakeType = @fromBackingInt(header[0]);
        const message_length: usize = std.mem.readInt(u24, header[1..4], .big);
        const message_seq = std.mem.readInt(u16, header[4..6], .big);
        const fragment_offset: usize = std.mem.readInt(u24, header[6..9], .big);
        const fragment_length: usize = std.mem.readInt(u24, header[9..12], .big);
        if (message_length > max_handshake_message) return error.HandshakeTooLarge;
        if (fragment_offset > message_length or
            fragment_length > message_length - fragment_offset)
        {
            return error.InvalidFragment;
        }

        const body_start = self.cursor + handshake_header_length;
        if (self.payload.len - body_start < fragment_length) return error.Truncated;
        const body = self.payload[body_start..][0..fragment_length];
        self.cursor = body_start + fragment_length;
        return .{
            .message_type = message_type,
            .message_length = message_length,
            .message_seq = message_seq,
            .fragment_offset = fragment_offset,
            .body = body,
        };
    }
};

fn validateHandshakeFragment(fragment: HandshakeFragment) DtlsError!void {
    if (fragment.message_length > max_handshake_message) return error.HandshakeTooLarge;
    if (fragment.fragment_offset > fragment.message_length or
        fragment.body.len > fragment.message_length - fragment.fragment_offset)
    {
        return error.InvalidFragment;
    }
}

pub fn encodeHandshakeFragment(
    allocator: std.mem.Allocator,
    fragment: HandshakeFragment,
) DtlsError![]u8 {
    try validateHandshakeFragment(fragment);
    const output = try allocator.alloc(u8, handshake_header_length + fragment.body.len);
    errdefer allocator.free(output);
    output[0] = @backingInt(fragment.message_type);
    std.mem.writeInt(u24, output[1..4], @intCast(fragment.message_length), .big);
    std.mem.writeInt(u16, output[4..6], fragment.message_seq, .big);
    std.mem.writeInt(u24, output[6..9], @intCast(fragment.fragment_offset), .big);
    std.mem.writeInt(u24, output[9..12], @intCast(fragment.body.len), .big);
    @memcpy(output[handshake_header_length..], fragment.body);
    return output;
}

pub fn encodeHandshakeMessage(
    allocator: std.mem.Allocator,
    message_type: HandshakeType,
    message_seq: u16,
    body: []const u8,
) DtlsError![]u8 {
    return encodeHandshakeFragment(allocator, .{
        .message_type = message_type,
        .message_length = body.len,
        .message_seq = message_seq,
        .fragment_offset = 0,
        .body = body,
    });
}

const PendingMessage = struct {
    message_type: HandshakeType,
    message_seq: u16,
    total_length: usize,
    bytes: []u8,
    received: std.DynamicBitSetUnmanaged,
    received_count: usize,
};

pub const ReassembledMessage = struct {
    message_type: HandshakeType,
    message_seq: u16,
    body: []u8,

    pub fn deinit(self: *ReassembledMessage, allocator: std.mem.Allocator) void {
        allocator.free(self.body);
        self.* = undefined;
    }
};

pub const HandshakeReassembler = struct {
    allocator: std.mem.Allocator,
    pending: [max_pending_handshake_messages]?PendingMessage = @splat(null),

    pub fn init(allocator: std.mem.Allocator) HandshakeReassembler {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *HandshakeReassembler) void {
        for (&self.pending) |*slot| {
            if (slot.*) |*pending| {
                pending.received.deinit(self.allocator);
                self.allocator.free(pending.bytes);
                slot.* = null;
            }
        }
        self.* = undefined;
    }

    /// Feeds one fragment into the bounded reassembly table. Completed messages
    /// are removed from the table and returned with an owned body; callers are
    /// responsible for suppressing duplicate `message_seq` values after
    /// completion.
    pub fn pushFragment(
        self: *HandshakeReassembler,
        fragment: HandshakeFragment,
    ) DtlsError!?ReassembledMessage {
        try validateHandshakeFragment(fragment);

        var free_index: ?usize = null;
        for (&self.pending, 0..) |*slot, index| {
            if (slot.*) |*pending| {
                if (pending.message_seq != fragment.message_seq) continue;
                if (pending.message_type != fragment.message_type or
                    pending.total_length != fragment.message_length)
                {
                    return error.MessageConflict;
                }
                return self.ingestFragment(index, fragment);
            }
            if (free_index == null) free_index = index;
        }

        const index = free_index orelse return error.TooManyPendingMessages;
        const bytes = try self.allocator.alloc(u8, fragment.message_length);
        errdefer self.allocator.free(bytes);
        var received = try std.DynamicBitSetUnmanaged.initEmpty(
            self.allocator,
            fragment.message_length,
        );
        errdefer received.deinit(self.allocator);
        self.pending[index] = .{
            .message_type = fragment.message_type,
            .message_seq = fragment.message_seq,
            .total_length = fragment.message_length,
            .bytes = bytes,
            .received = received,
            .received_count = 0,
        };
        return self.ingestFragment(index, fragment) catch |err| {
            self.pending[index] = null;
            return err;
        };
    }

    fn ingestFragment(
        self: *HandshakeReassembler,
        index: usize,
        fragment: HandshakeFragment,
    ) DtlsError!?ReassembledMessage {
        const pending = if (self.pending[index]) |*value| value else return error.InvalidFragment;
        for (fragment.body, 0..) |byte, relative| {
            const position = fragment.fragment_offset + relative;
            if (pending.received.isSet(position) and pending.bytes[position] != byte) {
                return error.ConflictingFragment;
            }
        }
        for (fragment.body, 0..) |byte, relative| {
            const position = fragment.fragment_offset + relative;
            if (pending.received.isSet(position)) continue;
            pending.bytes[position] = byte;
            pending.received.set(position);
            pending.received_count += 1;
        }
        if (pending.received_count != pending.total_length) return null;

        const message_type = pending.message_type;
        const message_seq = pending.message_seq;
        const body = pending.bytes;
        pending.received.deinit(self.allocator);
        self.pending[index] = null;
        return .{
            .message_type = message_type,
            .message_seq = message_seq,
            .body = body,
        };
    }
};

test "DTLS 1.2 record codec preserves network byte order" {
    const allocator = std.testing.allocator;
    const record = Record{
        .content_type = .handshake,
        .version = .dtls_1_2,
        .epoch = 0,
        .sequence_number = 0x0102_0304_0506,
        .fragment = &.{ 0xAA, 0xBB, 0xCC, 0xDD },
    };
    const wire = try encodeRecord(allocator, record);
    defer allocator.free(wire);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0x16, 0xFE, 0xFD, 0x00, 0x00,
            0x01, 0x02, 0x03, 0x04, 0x05,
            0x06, 0x00, 0x04, 0xAA, 0xBB,
            0xCC, 0xDD,
        },
        wire,
    );

    const parsed = try parseExactRecord(wire);
    try std.testing.expectEqual(ContentType.handshake, parsed.content_type);
    try std.testing.expectEqual(ProtocolVersion.dtls_1_2, parsed.version);
    try std.testing.expectEqual(@as(u16, 0), parsed.epoch);
    try std.testing.expectEqual(@as(u48, 0x0102_0304_0506), parsed.sequence_number);
    try std.testing.expectEqualSlices(u8, record.fragment, parsed.fragment);

    var legacy = record;
    legacy.version = .dtls_1_0;
    const legacy_wire = try encodeRecord(allocator, legacy);
    defer allocator.free(legacy_wire);
    const legacy_parsed = try parseExactRecord(legacy_wire);
    try std.testing.expectEqual(ProtocolVersion.dtls_1_0, legacy_parsed.version);
}

test "DTLS record iterator parses coalesced records and rejects malformed input" {
    const allocator = std.testing.allocator;
    const first = try encodeRecord(allocator, .{
        .content_type = .change_cipher_spec,
        .version = .dtls_1_2,
        .epoch = 0,
        .sequence_number = 1,
        .fragment = &.{0x01},
    });
    defer allocator.free(first);
    const second = try encodeRecord(allocator, .{
        .content_type = .handshake,
        .version = .dtls_1_2,
        .epoch = 1,
        .sequence_number = 2,
        .fragment = &.{ 0x10, 0x20 },
    });
    defer allocator.free(second);
    const datagram = try std.mem.concat(allocator, u8, &.{ first, second });
    defer allocator.free(datagram);

    var iterator = try RecordIterator.init(datagram);
    const parsed_first = (try iterator.next()).?;
    try std.testing.expectEqual(ContentType.change_cipher_spec, parsed_first.content_type);
    const parsed_second = (try iterator.next()).?;
    try std.testing.expectEqual(ContentType.handshake, parsed_second.content_type);
    try std.testing.expectEqual(@as(u16, 1), parsed_second.epoch);
    try std.testing.expect((try iterator.next()) == null);
    try std.testing.expectError(error.TrailingData, parseExactRecord(datagram));

    try std.testing.expectError(error.Truncated, parseExactRecord(first[0 .. first.len - 1]));
    var bad_content = try allocator.dupe(u8, first);
    defer allocator.free(bad_content);
    bad_content[0] = 0xFF;
    try std.testing.expectError(error.UnsupportedContentType, parseExactRecord(bad_content));
    var bad_version = try allocator.dupe(u8, first);
    defer allocator.free(bad_version);
    bad_version[2] = 0xFC;
    try std.testing.expectError(error.UnsupportedVersion, parseExactRecord(bad_version));
    var bad_length = try allocator.dupe(u8, first);
    defer allocator.free(bad_length);
    std.mem.writeInt(u16, bad_length[11..13], max_record_payload + 1, .big);
    try std.testing.expectError(error.RecordTooLarge, parseExactRecord(bad_length));

    const oversized_datagram = try allocator.alloc(u8, max_datagram_length + 1);
    defer allocator.free(oversized_datagram);
    @memset(oversized_datagram, 0);
    try std.testing.expectError(error.PacketTooLarge, RecordIterator.init(oversized_datagram));
}

test "DTLS handshake fragments encode and parse network byte order" {
    const allocator = std.testing.allocator;
    const body = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF };
    const wire = try encodeHandshakeFragment(allocator, .{
        .message_type = .client_hello,
        .message_length = 300,
        .message_seq = 0x1234,
        .fragment_offset = 10,
        .body = &body,
    });
    defer allocator.free(wire);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0x01, 0x00, 0x01, 0x2C, 0x12, 0x34,
            0x00, 0x00, 0x0A, 0x00, 0x00, 0x04,
            0xDE, 0xAD, 0xBE, 0xEF,
        },
        wire,
    );

    var iterator = HandshakeFragmentIterator.init(wire);
    const parsed = (try iterator.next()).?;
    try std.testing.expectEqual(HandshakeType.client_hello, parsed.message_type);
    try std.testing.expectEqual(@as(usize, 300), parsed.message_length);
    try std.testing.expectEqual(@as(u16, 0x1234), parsed.message_seq);
    try std.testing.expectEqual(@as(usize, 10), parsed.fragment_offset);
    try std.testing.expectEqualSlices(u8, &body, parsed.body);
    try std.testing.expect((try iterator.next()) == null);

    const message = try encodeHandshakeMessage(allocator, .finished, 7, "done");
    defer allocator.free(message);
    var message_iterator = HandshakeFragmentIterator.init(message);
    const parsed_message = (try message_iterator.next()).?;
    try std.testing.expectEqual(HandshakeType.finished, parsed_message.message_type);
    try std.testing.expectEqual(@as(u16, 7), parsed_message.message_seq);
    try std.testing.expectEqual(@as(usize, 0), parsed_message.fragment_offset);
    try std.testing.expectEqual(@as(usize, 4), parsed_message.message_length);
    try std.testing.expectEqualSlices(u8, "done", parsed_message.body);

    try std.testing.expectError(
        error.InvalidFragment,
        encodeHandshakeFragment(allocator, .{
            .message_type = .client_hello,
            .message_length = 4,
            .message_seq = 1,
            .fragment_offset = 2,
            .body = &.{ 1, 2, 3 },
        }),
    );
    try std.testing.expectError(
        error.HandshakeTooLarge,
        encodeHandshakeFragment(allocator, .{
            .message_type = .certificate,
            .message_length = max_handshake_message + 1,
            .message_seq = 1,
            .fragment_offset = 0,
            .body = &.{},
        }),
    );
    var short_header = HandshakeFragmentIterator.init(wire[0..11]);
    try std.testing.expectError(error.Truncated, short_header.next());
    var truncated_iterator = HandshakeFragmentIterator.init(wire[0 .. wire.len - 1]);
    try std.testing.expectError(error.Truncated, truncated_iterator.next());
}

test "DTLS handshake reassembler handles out-of-order overlapping fragments" {
    const allocator = std.testing.allocator;
    var reassembler = HandshakeReassembler.init(allocator);
    defer reassembler.deinit();
    const body = "hello-dtls-1.2";

    const tail = try reassembler.pushFragment(.{
        .message_type = .client_hello,
        .message_length = body.len,
        .message_seq = 1,
        .fragment_offset = 10,
        .body = body[10..],
    });
    try std.testing.expect(tail == null);

    const head = try reassembler.pushFragment(.{
        .message_type = .client_hello,
        .message_length = body.len,
        .message_seq = 1,
        .fragment_offset = 0,
        .body = body[0..6],
    });
    try std.testing.expect(head == null);

    const duplicate_overlap = try reassembler.pushFragment(.{
        .message_type = .client_hello,
        .message_length = body.len,
        .message_seq = 1,
        .fragment_offset = 4,
        .body = body[4..8],
    });
    try std.testing.expect(duplicate_overlap == null);

    const middle = try reassembler.pushFragment(.{
        .message_type = .client_hello,
        .message_length = body.len,
        .message_seq = 1,
        .fragment_offset = 8,
        .body = body[8..12],
    });
    try std.testing.expect(middle != null);
    var completed = middle.?;
    defer completed.deinit(allocator);
    try std.testing.expectEqual(HandshakeType.client_hello, completed.message_type);
    try std.testing.expectEqual(@as(u16, 1), completed.message_seq);
    try std.testing.expectEqualSlices(u8, body, completed.body);
}

test "DTLS handshake reassembler rejects conflicts and bounds pending messages" {
    const allocator = std.testing.allocator;
    var reassembler = HandshakeReassembler.init(allocator);
    defer reassembler.deinit();

    try std.testing.expect(
        (try reassembler.pushFragment(.{
            .message_type = .client_hello,
            .message_length = 6,
            .message_seq = 1,
            .fragment_offset = 0,
            .body = &.{ 1, 2 },
        })) == null,
    );
    try std.testing.expect(
        (try reassembler.pushFragment(.{
            .message_type = .client_hello,
            .message_length = 6,
            .message_seq = 1,
            .fragment_offset = 4,
            .body = &.{ 5, 6 },
        })) == null,
    );
    try std.testing.expectError(
        error.ConflictingFragment,
        reassembler.pushFragment(.{
            .message_type = .client_hello,
            .message_length = 6,
            .message_seq = 1,
            .fragment_offset = 2,
            .body = &.{ 3, 4, 9 },
        }),
    );
    try std.testing.expectError(
        error.MessageConflict,
        reassembler.pushFragment(.{
            .message_type = .server_hello,
            .message_length = 6,
            .message_seq = 1,
            .fragment_offset = 0,
            .body = &.{ 1, 2 },
        }),
    );
    const completed = try reassembler.pushFragment(.{
        .message_type = .client_hello,
        .message_length = 6,
        .message_seq = 1,
        .fragment_offset = 2,
        .body = &.{ 3, 4 },
    });
    try std.testing.expect(completed != null);
    var message = completed.?;
    defer message.deinit(allocator);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6 }, message.body);

    var index: usize = 0;
    while (index < max_pending_handshake_messages) : (index += 1) {
        try std.testing.expect(
            (try reassembler.pushFragment(.{
                .message_type = .certificate,
                .message_length = 4,
                .message_seq = @intCast(10 + index),
                .fragment_offset = 0,
                .body = &.{1},
            })) == null,
        );
    }
    try std.testing.expectError(
        error.TooManyPendingMessages,
        reassembler.pushFragment(.{
            .message_type = .certificate,
            .message_length = 4,
            .message_seq = 99,
            .fragment_offset = 0,
            .body = &.{1},
        }),
    );

    var empty = HandshakeReassembler.init(allocator);
    defer empty.deinit();
    const zero_length = try empty.pushFragment(.{
        .message_type = .server_hello_done,
        .message_length = 0,
        .message_seq = 5,
        .fragment_offset = 0,
        .body = &.{},
    });
    try std.testing.expect(zero_length != null);
    var empty_message = zero_length.?;
    defer empty_message.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), empty_message.body.len);
}
