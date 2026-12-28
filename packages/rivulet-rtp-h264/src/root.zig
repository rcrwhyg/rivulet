//! Sans-I/O RFC 6184 H264 RTP payload package. It implements the project's
//! structural Single NAL Unit, STAP-A and FU-A subset with bounded reordering
//! and canonical Annex B access-unit output.

const std = @import("std");
const rtp = @import("rivulet_rtp");

pub const max_frame_bytes = 4 * 1024 * 1024;
pub const max_reorder_packets = 256;
pub const max_reorder_bytes = 512 * 1024;

pub const Error = rtp.Error || std.mem.Allocator.Error || error{
    PacketTooLarge,
    InvalidArgument,
};

pub const Payload = struct {
    bytes: []u8,

    pub fn deinit(
        self: *Payload,
        allocator: std.mem.Allocator,
    ) void {
        if (self.bytes.len != 0) allocator.free(self.bytes);
        self.* = undefined;
    }
};

pub const FragmentedAccessUnit = struct {
    payloads: []Payload,
    keyframe: bool,

    pub fn deinit(
        self: *FragmentedAccessUnit,
        allocator: std.mem.Allocator,
    ) void {
        for (self.payloads) |*payload| payload.deinit(allocator);
        if (self.payloads.len != 0) allocator.free(self.payloads);
        self.* = undefined;
    }
};

/// Detects an H.264 IDR NAL unit in an Annex B access unit. This is structural
/// wire classification only; NAL payloads are never decoded.
pub fn isKeyframe(input: []const u8) bool {
    var index: usize = 0;
    while (index < input.len) {
        const long_start_code = std.mem.startsWith(
            u8,
            input[index..],
            &.{ 0x00, 0x00, 0x00, 0x01 },
        );
        const short_start_code = std.mem.startsWith(
            u8,
            input[index..],
            &.{ 0x00, 0x00, 0x01 },
        );
        const header_length: usize = if (long_start_code)
            4
        else if (short_start_code)
            3
        else
            0;
        if (header_length == 0) {
            index += 1;
            continue;
        }
        const nalu_index = index + header_length;
        if (nalu_index >= input.len) return false;
        if ((input[nalu_index] & 0x1f) == 5) return true;
        index = nalu_index;
    }
    return false;
}

/// Splits one Annex B or bare-NAL H264 access unit into RTP payload buffers.
/// Callers attach RTP headers, extensions and markers through their transport.
pub fn fragmentAccessUnit(
    allocator: std.mem.Allocator,
    annex_b: []const u8,
    maximum_payload: usize,
    maximum_packets: usize,
) Error!FragmentedAccessUnit {
    if (maximum_payload < 3 or maximum_packets == 0) {
        return error.PacketTooLarge;
    }
    const nal_units = try collectNalUnits(allocator, annex_b);
    defer allocator.free(nal_units);
    if (nal_units.len == 0) return error.ProtocolViolation;

    var payloads: std.ArrayListUnmanaged(Payload) = .empty;
    errdefer {
        for (payloads.items) |*payload| payload.deinit(allocator);
        payloads.deinit(allocator);
    }
    var keyframe = false;

    for (nal_units) |nal| {
        if (nal.len < 2 or (nal[0] & 0x80) != 0) {
            return error.ProtocolViolation;
        }
        const nal_type = nal[0] & 0x1f;
        if (nal_type == 0) return error.ProtocolViolation;
        if (nal_type == 5) keyframe = true;

        if (nal.len <= maximum_payload) {
            if (payloads.items.len >= maximum_packets) {
                return error.PacketTooLarge;
            }
            const bytes = try allocator.dupe(u8, nal);
            errdefer allocator.free(bytes);
            try payloads.append(allocator, .{ .bytes = bytes });
            continue;
        }

        const chunk_maximum = maximum_payload - 2;
        var offset: usize = 1;
        while (offset < nal.len) {
            if (payloads.items.len >= maximum_packets) {
                return error.PacketTooLarge;
            }
            const chunk_length = @min(
                nal.len - offset,
                chunk_maximum,
            );
            const start = offset == 1;
            const end = offset + chunk_length == nal.len;
            const payload = try allocator.alloc(u8, chunk_length + 2);
            errdefer allocator.free(payload);
            payload[0] = (nal[0] & 0xe0) | 28;
            payload[1] = (nal[0] & 0x1f) |
                (if (start) @as(u8, 0x80) else 0) |
                (if (end) @as(u8, 0x40) else 0);
            @memcpy(payload[2..], nal[offset..][0..chunk_length]);
            try payloads.append(allocator, .{ .bytes = payload });
            offset += chunk_length;
        }
    }

    return .{
        .payloads = try payloads.toOwnedSlice(allocator),
        .keyframe = keyframe,
    };
}

pub const PacketizeConfig = struct {
    payload_type: u7,
    ssrc: u32,
    timestamp: u32,
    initial_sequence: u16,
    maximum_payload: usize,
    maximum_packets: usize,
    ends_access_unit: bool = true,
};

pub const EncodedAccessUnit = struct {
    packets: [][]u8,
    keyframe: bool,

    pub fn deinit(
        self: *EncodedAccessUnit,
        allocator: std.mem.Allocator,
    ) void {
        for (self.packets) |packet| allocator.free(packet);
        if (self.packets.len != 0) allocator.free(self.packets);
        self.* = undefined;
    }
};

/// Encodes one structural H264 access unit into complete RTP packets without
/// transport extensions or product metadata.
pub fn packetizeAccessUnit(
    allocator: std.mem.Allocator,
    annex_b: []const u8,
    config: PacketizeConfig,
) Error!EncodedAccessUnit {
    var fragmented = try fragmentAccessUnit(
        allocator,
        annex_b,
        config.maximum_payload,
        config.maximum_packets,
    );
    defer fragmented.deinit(allocator);

    var packets: std.ArrayListUnmanaged([]u8) = .empty;
    errdefer {
        for (packets.items) |packet| allocator.free(packet);
        packets.deinit(allocator);
    }

    for (fragmented.payloads, 0..) |payload, index| {
        const sequence = config.initial_sequence +%
            @as(u16, @truncate(index));
        const marker = config.ends_access_unit and
            index + 1 == fragmented.payloads.len;
        const wire = rtp.encode(allocator, .{
            .marker = marker,
            .payload_type = config.payload_type,
            .sequence = sequence,
            .timestamp = config.timestamp,
            .ssrc = config.ssrc,
            .payload = payload.bytes,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
        packets.append(allocator, wire) catch |err| {
            allocator.free(wire);
            return err;
        };
    }

    return .{
        .packets = try packets.toOwnedSlice(allocator),
        .keyframe = fragmented.keyframe,
    };
}

pub const AccessUnit = struct {
    bytes: []u8,
    timestamp: u32,
    keyframe: bool,

    pub fn deinit(
        self: *AccessUnit,
        allocator: std.mem.Allocator,
    ) void {
        allocator.free(self.bytes);
        self.* = undefined;
    }
};

pub fn deinitAccessUnits(
    allocator: std.mem.Allocator,
    units: []AccessUnit,
) void {
    for (units) |*unit| unit.deinit(allocator);
}

/// Stateful RFC 6184 payload depacketizer. It converts Single NAL Unit, STAP-A
/// and FU-A payloads into owned canonical Annex B access units.
pub const Depacketizer = struct {
    allocator: std.mem.Allocator,
    bytes: std.ArrayListUnmanaged(u8) = .empty,
    timestamp: u32 = 0,
    started: bool = false,
    fragment_active: bool = false,
    fragment_type: u8 = 0,
    last_sequence: u16 = 0,
    keyframe: bool = false,

    pub fn init(allocator: std.mem.Allocator) Depacketizer {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Depacketizer) void {
        self.bytes.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn reset(self: *Depacketizer) void {
        self.bytes.clearRetainingCapacity();
        self.timestamp = 0;
        self.started = false;
        self.fragment_active = false;
        self.fragment_type = 0;
        self.last_sequence = 0;
        self.keyframe = false;
    }

    pub fn push(
        self: *Depacketizer,
        payload: []const u8,
        sequence: u16,
        timestamp: u32,
        marker: bool,
    ) Error!?AccessUnit {
        errdefer self.reset();
        if (payload.len == 0) {
            if (self.started) self.last_sequence = sequence;
            return null;
        }
        if (self.started) {
            if (self.timestamp != timestamp) {
                return error.ProtocolViolation;
            }
            if (sequence != self.last_sequence +% 1) {
                return error.ProtocolViolation;
            }
        } else {
            self.timestamp = timestamp;
            self.started = true;
        }
        self.last_sequence = sequence;

        const nal_type = payload[0] & 0x1f;
        switch (nal_type) {
            1...23 => try self.appendNal(payload),
            24 => try self.appendStapA(payload),
            28 => try self.appendFuA(payload),
            else => return error.ProtocolViolation,
        }
        if (!marker) return null;
        if (self.fragment_active) return error.ProtocolViolation;
        if (self.bytes.items.len == 0) return error.ProtocolViolation;

        const owned = try self.allocator.dupe(u8, self.bytes.items);
        const unit: AccessUnit = .{
            .bytes = owned,
            .timestamp = self.timestamp,
            .keyframe = self.keyframe,
        };
        self.reset();
        return unit;
    }

    fn appendNal(
        self: *Depacketizer,
        nal: []const u8,
    ) Error!void {
        if (nal.len < 2 or (nal[0] & 0x80) != 0) {
            return error.ProtocolViolation;
        }
        const nal_type = nal[0] & 0x1f;
        if (nal_type == 0) return error.ProtocolViolation;
        try self.appendBytes(&annex_b_start_code);
        try self.appendBytes(nal);
        if (nal_type == 5) self.keyframe = true;
    }

    fn appendStapA(
        self: *Depacketizer,
        payload: []const u8,
    ) Error!void {
        if (payload.len < 1) return error.ProtocolViolation;
        var cursor: usize = 1;
        var nal_count: usize = 0;
        while (cursor < payload.len) {
            if (payload.len < cursor + 2) {
                return error.ProtocolViolation;
            }
            const length = std.mem.readInt(
                u16,
                payload[cursor..][0..2],
                .big,
            );
            cursor += 2;
            const nal_length: usize = length;
            if (nal_length == 0 or
                payload.len - cursor < nal_length)
            {
                return error.ProtocolViolation;
            }
            try self.appendNal(payload[cursor..][0..nal_length]);
            cursor += nal_length;
            nal_count += 1;
        }
        if (nal_count == 0) return error.ProtocolViolation;
    }

    fn appendFuA(
        self: *Depacketizer,
        payload: []const u8,
    ) Error!void {
        if (payload.len < 3) return error.ProtocolViolation;
        const indicator = payload[0];
        const fragment_header = payload[1];
        if ((indicator & 0x1f) != 28) return error.ProtocolViolation;
        const nal_type = fragment_header & 0x1f;
        if (nal_type == 0 or nal_type > 23) {
            return error.ProtocolViolation;
        }
        const start = (fragment_header & 0x80) != 0;
        const end = (fragment_header & 0x40) != 0;
        const fragment = payload[2..];
        if (start) {
            if (self.fragment_active) return error.ProtocolViolation;
            try self.appendBytes(&annex_b_start_code);
            const header = [_]u8{
                (indicator & 0xe0) | nal_type,
            };
            try self.appendBytes(&header);
            try self.appendBytes(fragment);
            self.fragment_active = true;
            self.fragment_type = nal_type;
            if (nal_type == 5) self.keyframe = true;
        } else {
            if (!self.fragment_active or
                self.fragment_type != nal_type)
            {
                return error.ProtocolViolation;
            }
            try self.appendBytes(fragment);
        }
        if (end) self.fragment_active = false;
    }

    fn appendBytes(
        self: *Depacketizer,
        bytes: []const u8,
    ) Error!void {
        if (bytes.len > max_frame_bytes -| self.bytes.items.len) {
            return error.PacketTooLarge;
        }
        try self.bytes.appendSlice(self.allocator, bytes);
    }
};

const BufferedPacket = struct {
    sequence: u16,
    wire: []u8,
};

/// Bounded RTP reorder and H264 access-unit reassembly. Completed access units
/// are appended to the caller-owned list, which is never reset by this type.
pub const Reassembler = struct {
    allocator: std.mem.Allocator,
    depacketizer: Depacketizer,
    expected_sequence: ?u16 = null,
    packets: std.ArrayListUnmanaged(BufferedPacket) = .empty,
    bytes: usize = 0,

    pub fn init(allocator: std.mem.Allocator) Reassembler {
        return .{
            .allocator = allocator,
            .depacketizer = Depacketizer.init(allocator),
        };
    }

    pub fn deinit(self: *Reassembler) void {
        for (self.packets.items) |packet| {
            self.allocator.free(packet.wire);
        }
        self.packets.deinit(self.allocator);
        self.depacketizer.deinit();
        self.* = undefined;
    }

    pub fn reset(self: *Reassembler) void {
        for (self.packets.items) |packet| {
            self.allocator.free(packet.wire);
        }
        self.packets.clearRetainingCapacity();
        self.bytes = 0;
        self.expected_sequence = null;
        self.depacketizer.reset();
    }

    /// Feeds one complete RTP datagram and returns how many access units were
    /// appended to `completed`. On error, internal reassembly state is reset;
    /// units already appended to `completed` remain owned by the caller.
    pub fn feed(
        self: *Reassembler,
        wire: []const u8,
        completed: *std.ArrayListUnmanaged(AccessUnit),
    ) Error!usize {
        errdefer self.reset();
        const initial_count = completed.items.len;
        const packet = try rtp.parse(wire);
        if (self.expected_sequence == null) {
            self.expected_sequence = packet.sequence;
        }

        if (packet.sequence == self.expected_sequence.?) {
            try self.processPacket(&packet, completed);
            self.expected_sequence.? +%= 1;
            while (true) {
                const expected = self.expected_sequence.?;
                const index = findBuffered(self, expected) orelse break;
                const buffered = self.packets.orderedRemove(index);
                self.bytes -= buffered.wire.len;
                const buffered_packet = rtp.parse(
                    buffered.wire,
                ) catch |err| {
                    self.allocator.free(buffered.wire);
                    return err;
                };
                const result = self.processPacket(
                    &buffered_packet,
                    completed,
                );
                self.allocator.free(buffered.wire);
                try result;
                self.expected_sequence = expected +% 1;
            }
            return completed.items.len - initial_count;
        }

        const forward = packet.sequence -% self.expected_sequence.?;
        if (forward >= 0x8000) return 0;
        if (findBuffered(self, packet.sequence) != null) return 0;
        if (self.packets.items.len >= max_reorder_packets or
            wire.len > max_reorder_bytes -| self.bytes)
        {
            return error.PacketTooLarge;
        }
        const owned = try self.allocator.dupe(u8, wire);
        errdefer self.allocator.free(owned);
        try self.packets.append(self.allocator, .{
            .sequence = packet.sequence,
            .wire = owned,
        });
        self.bytes += owned.len;
        return 0;
    }

    fn processPacket(
        self: *Reassembler,
        packet: *const rtp.Packet,
        completed: *std.ArrayListUnmanaged(AccessUnit),
    ) Error!void {
        const maybe_unit = try self.depacketizer.push(
            packet.payload,
            packet.sequence,
            packet.timestamp,
            packet.marker,
        );
        const unit = maybe_unit orelse return;
        completed.append(self.allocator, unit) catch |err| {
            var owned = unit;
            owned.deinit(self.allocator);
            return err;
        };
    }
};

fn findBuffered(
    reassembler: *const Reassembler,
    sequence: u16,
) ?usize {
    for (reassembler.packets.items, 0..) |packet, index| {
        if (packet.sequence == sequence) return index;
    }
    return null;
}

const annex_b_start_code = [_]u8{ 0, 0, 0, 1 };

const StartCode = struct {
    index: usize,
    length: usize,
};

fn findStartCode(input: []const u8, start: usize) ?StartCode {
    var index = start;
    while (index + 3 <= input.len) : (index += 1) {
        if (index + 4 <= input.len and
            input[index] == 0 and
            input[index + 1] == 0 and
            input[index + 2] == 0 and
            input[index + 3] == 1)
        {
            return .{ .index = index, .length = 4 };
        }
        if (input[index] == 0 and
            input[index + 1] == 0 and
            input[index + 2] == 1)
        {
            return .{ .index = index, .length = 3 };
        }
    }
    return null;
}

fn collectNalUnits(
    allocator: std.mem.Allocator,
    input: []const u8,
) Error![]const []const u8 {
    const first = findStartCode(input, 0);
    if (first == null) {
        const units = try allocator.alloc([]const u8, 1);
        units[0] = input;
        return units;
    }
    if (first.?.index != 0) return error.ProtocolViolation;
    var units: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer units.deinit(allocator);
    var cursor = first.?.index + first.?.length;
    while (true) {
        const next = findStartCode(input, cursor);
        const end = if (next) |code| code.index else input.len;
        if (end <= cursor) return error.ProtocolViolation;
        try units.append(allocator, input[cursor..end]);
        if (next == null) break;
        cursor = next.?.index + next.?.length;
    }
    return units.toOwnedSlice(allocator);
}

test "isKeyframe classifies Annex B IDR NAL units without decoding" {
    const aud_idr = &[_]u8{
        0x00, 0x00, 0x00, 0x01, 0x09, 0x10,
        0x00, 0x00, 0x01, 0x67, 0x42, 0x00,
        0x00, 0x01, 0x68, 0xce, 0x00, 0x00,
        0x01, 0x65, 0x88, 0x84,
    };
    try std.testing.expect(isKeyframe(aud_idr));
    try std.testing.expect(!isKeyframe(&.{ 0x00, 0x00, 0x01, 0x41, 0x9a }));
    try std.testing.expect(!isKeyframe(&.{ 0x00, 0x00, 0x01 }));
    try std.testing.expect(!isKeyframe(&.{ 0x00, 0x00 }));
}

test "fragmentAccessUnit emits single NAL and FU-A payloads" {
    const allocator = std.testing.allocator;
    const annex_b = "\x00\x00\x00\x01\x65\x88\x00\x00\x01\x41\x9a";
    var access = try fragmentAccessUnit(allocator, annex_b, 1_200, 16);
    defer access.deinit(allocator);
    try std.testing.expect(access.keyframe);
    try std.testing.expectEqual(@as(usize, 2), access.payloads.len);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x65, 0x88 },
        access.payloads[0].bytes,
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x41, 0x9a },
        access.payloads[1].bytes,
    );

    const large_nal = [_]u8{ 0x65, 1, 2, 3, 4, 5, 6, 7, 8 };
    var fragmented = try fragmentAccessUnit(
        allocator,
        &large_nal,
        4,
        16,
    );
    defer fragmented.deinit(allocator);
    try std.testing.expect(fragmented.keyframe);
    try std.testing.expectEqual(@as(usize, 4), fragmented.payloads.len);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x7c, 0x85, 1, 2 },
        fragmented.payloads[0].bytes,
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x7c, 0x45, 7, 8 },
        fragmented.payloads[3].bytes,
    );
}

test "fragmentAccessUnit rejects malformed input and bounds" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        error.ProtocolViolation,
        fragmentAccessUnit(allocator, &.{}, 1_200, 4),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        fragmentAccessUnit(
            allocator,
            "x\x00\x00\x01\x65\x88",
            1_200,
            4,
        ),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        fragmentAccessUnit(
            allocator,
            "\x00\x00\x00\x01\xe5\x88",
            1_200,
            4,
        ),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        fragmentAccessUnit(
            allocator,
            "\x00\x00\x00\x01\x00\x88",
            1_200,
            4,
        ),
    );
    const large_nal = [_]u8{ 0x65, 1, 2, 3, 4, 5, 6, 7, 8 };
    try std.testing.expectError(
        error.PacketTooLarge,
        fragmentAccessUnit(allocator, &large_nal, 4, 3),
    );
    try std.testing.expectError(
        error.PacketTooLarge,
        fragmentAccessUnit(allocator, &large_nal, 2, 16),
    );
}

test "packetizeAccessUnit emits RTP headers, marker and sequence wrap" {
    const allocator = std.testing.allocator;
    const annex_b = "\x00\x00\x00\x01\x65\x88\x00\x00\x01\x41\x9a";
    var encoded = try packetizeAccessUnit(allocator, annex_b, .{
        .payload_type = 96,
        .ssrc = 0x1234_5678,
        .timestamp = 90_000,
        .initial_sequence = 0xffff,
        .maximum_payload = 1_200,
        .maximum_packets = 4,
    });
    defer encoded.deinit(allocator);
    try std.testing.expect(encoded.keyframe);
    try std.testing.expectEqual(@as(usize, 2), encoded.packets.len);

    const first = try rtp.parse(encoded.packets[0]);
    const second = try rtp.parse(encoded.packets[1]);
    try std.testing.expectEqual(@as(u16, 0xffff), first.sequence);
    try std.testing.expectEqual(@as(u16, 0), second.sequence);
    try std.testing.expect(!first.marker);
    try std.testing.expect(second.marker);
    try std.testing.expectEqual(@as(u32, 90_000), first.timestamp);
    try std.testing.expectEqual(@as(u32, 0x1234_5678), first.ssrc);
    try std.testing.expectEqualSlices(u8, &.{ 0x65, 0x88 }, first.payload);
    try std.testing.expectEqualSlices(u8, &.{ 0x41, 0x9a }, second.payload);
}

test "Depacketizer reassembles Single NAL, FU-A and STAP-A" {
    const allocator = std.testing.allocator;
    var depacketizer = Depacketizer.init(allocator);
    defer depacketizer.deinit();

    var single = (try depacketizer.push(
        &.{ 0x65, 0x88, 0x84 },
        1,
        90_000,
        true,
    )).?;
    defer single.deinit(allocator);
    try std.testing.expect(single.keyframe);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x65, 0x88, 0x84 },
        single.bytes,
    );

    try std.testing.expect(
        (try depacketizer.push(
            &.{ 0x7c, 0x85, 1, 2 },
            2,
            90_300,
            false,
        )) == null,
    );
    var fragmented = (try depacketizer.push(
        &.{ 0x7c, 0x45, 3, 4 },
        3,
        90_300,
        true,
    )).?;
    defer fragmented.deinit(allocator);
    try std.testing.expect(fragmented.keyframe);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x65, 1, 2, 3, 4 },
        fragmented.bytes,
    );

    var stap = (try depacketizer.push(
        &.{ 24, 0, 2, 0x67, 0x42, 0, 2, 0x68, 0xce },
        4,
        90_600,
        true,
    )).?;
    defer stap.deinit(allocator);
    try std.testing.expect(!stap.keyframe);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0, 0, 0, 1, 0x67, 0x42,
            0, 0, 0, 1, 0x68, 0xce,
        },
        stap.bytes,
    );
}

test "Depacketizer skips padding-only RTP and rejects gaps" {
    const allocator = std.testing.allocator;
    var depacketizer = Depacketizer.init(allocator);
    defer depacketizer.deinit();

    try std.testing.expect(
        (try depacketizer.push(
            &.{ 0x7c, 0x85, 1, 2 },
            20,
            90_000,
            false,
        )) == null,
    );
    try std.testing.expect(
        (try depacketizer.push(&.{}, 21, 12_345, false)) == null,
    );
    var unit = (try depacketizer.push(
        &.{ 0x7c, 0x45, 5, 6 },
        22,
        90_000,
        true,
    )).?;
    defer unit.deinit(allocator);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x65, 1, 2, 5, 6 },
        unit.bytes,
    );

    try std.testing.expect(
        (try depacketizer.push(
            &.{ 0x7c, 0x85, 1, 2 },
            30,
            90_000,
            false,
        )) == null,
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        depacketizer.push(&.{ 0x41, 1 }, 32, 90_000, true),
    );
    var recovered = (try depacketizer.push(
        &.{ 0x41, 1 },
        40,
        90_300,
        true,
    )).?;
    defer recovered.deinit(allocator);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x41, 1 },
        recovered.bytes,
    );
}

test "Depacketizer enforces frame limit and FU-A marker state" {
    const allocator = std.testing.allocator;
    var depacketizer = Depacketizer.init(allocator);
    defer depacketizer.deinit();
    try depacketizer.bytes.appendNTimes(
        allocator,
        0,
        max_frame_bytes,
    );
    try std.testing.expectError(
        error.PacketTooLarge,
        depacketizer.appendBytes(&.{1}),
    );

    depacketizer.reset();
    try std.testing.expectError(
        error.ProtocolViolation,
        depacketizer.push(
            &.{ 0x7c, 0x85, 1, 2 },
            1,
            90_000,
            true,
        ),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        depacketizer.push(
            &.{ 24, 0 },
            2,
            90_000,
            true,
        ),
    );
}

test "Reassembler drains out-of-order FU-A packets" {
    const allocator = std.testing.allocator;
    var reassembler = Reassembler.init(allocator);
    defer reassembler.deinit();
    var completed: std.ArrayListUnmanaged(AccessUnit) = .empty;
    defer {
        deinitAccessUnits(allocator, completed.items);
        completed.deinit(allocator);
    }

    const first = try encodeTestRtp(
        allocator,
        1,
        90_000,
        false,
        &.{ 0x7c, 0x85, 1, 2 },
    );
    defer allocator.free(first);
    try std.testing.expectEqual(
        @as(usize, 0),
        try reassembler.feed(first, &completed),
    );

    const last = try encodeTestRtp(
        allocator,
        3,
        90_000,
        true,
        &.{ 0x7c, 0x45, 5, 6 },
    );
    defer allocator.free(last);
    try std.testing.expectEqual(
        @as(usize, 0),
        try reassembler.feed(last, &completed),
    );

    const middle = try encodeTestRtp(
        allocator,
        2,
        90_000,
        false,
        &.{ 0x7c, 0x05, 3, 4 },
    );
    defer allocator.free(middle);
    try std.testing.expectEqual(
        @as(usize, 1),
        try reassembler.feed(middle, &completed),
    );
    try std.testing.expectEqual(@as(usize, 1), completed.items.len);
    try std.testing.expect(completed.items[0].keyframe);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x65, 1, 2, 3, 4, 5, 6 },
        completed.items[0].bytes,
    );
}

test "Reassembler emits multiple completed access units" {
    const allocator = std.testing.allocator;
    var reassembler = Reassembler.init(allocator);
    defer reassembler.deinit();
    var completed: std.ArrayListUnmanaged(AccessUnit) = .empty;
    defer {
        deinitAccessUnits(allocator, completed.items);
        completed.deinit(allocator);
    }

    const first = try encodeTestRtp(
        allocator,
        1,
        90_000,
        false,
        &.{ 0x65, 1 },
    );
    defer allocator.free(first);
    _ = try reassembler.feed(first, &completed);

    const third = try encodeTestRtp(
        allocator,
        3,
        90_000,
        true,
        &.{ 0x41, 3 },
    );
    defer allocator.free(third);
    _ = try reassembler.feed(third, &completed);

    const fourth = try encodeTestRtp(
        allocator,
        4,
        90_000,
        true,
        &.{ 0x41, 4 },
    );
    defer allocator.free(fourth);
    _ = try reassembler.feed(fourth, &completed);

    const second = try encodeTestRtp(
        allocator,
        2,
        90_000,
        true,
        &.{ 0x65, 2 },
    );
    defer allocator.free(second);
    try std.testing.expectEqual(
        @as(usize, 3),
        try reassembler.feed(second, &completed),
    );
    try std.testing.expectEqual(@as(usize, 3), completed.items.len);
    try std.testing.expect(completed.items[0].keyframe);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x65, 1, 0, 0, 0, 1, 0x65, 2 },
        completed.items[0].bytes,
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x41, 3 },
        completed.items[1].bytes,
    );
}

test "Reassembler bounds queued packets and bytes" {
    const allocator = std.testing.allocator;
    var reassembler = Reassembler.init(allocator);
    defer reassembler.deinit();
    var completed: std.ArrayListUnmanaged(AccessUnit) = .empty;
    defer {
        deinitAccessUnits(allocator, completed.items);
        completed.deinit(allocator);
    }

    const base = try encodeTestRtp(
        allocator,
        1,
        90_000,
        false,
        &.{ 0x65, 1 },
    );
    defer allocator.free(base);
    _ = try reassembler.feed(base, &completed);

    var sequence: u16 = 3;
    while (sequence < 3 + max_reorder_packets) : (sequence += 1) {
        const wire = try encodeTestRtp(
            allocator,
            sequence,
            90_000,
            false,
            &.{ 0x41, 1 },
        );
        defer allocator.free(wire);
        _ = try reassembler.feed(wire, &completed);
    }
    const overflow = try encodeTestRtp(
        allocator,
        3 + max_reorder_packets,
        90_000,
        false,
        &.{ 0x41, 1 },
    );
    defer allocator.free(overflow);
    try std.testing.expectError(
        error.PacketTooLarge,
        reassembler.feed(overflow, &completed),
    );

    reassembler.reset();
    const base_small = try encodeTestRtp(
        allocator,
        10,
        90_000,
        false,
        &.{ 0x41, 1 },
    );
    defer allocator.free(base_small);
    _ = try reassembler.feed(base_small, &completed);
    const large_payload = try allocator.alloc(u8, max_reorder_bytes);
    defer allocator.free(large_payload);
    @memset(large_payload, 0);
    large_payload[0] = 0x65;
    large_payload[1] = 1;
    const large = try encodeTestRtp(
        allocator,
        12,
        90_000,
        false,
        large_payload,
    );
    defer allocator.free(large);
    _ = reassembler.feed(large, &completed) catch |err| {
        try std.testing.expectEqual(error.PacketTooLarge, err);
        return;
    };
    return error.TestExpectedError;
}

fn encodeTestRtp(
    allocator: std.mem.Allocator,
    sequence: u16,
    timestamp: u32,
    marker: bool,
    payload: []const u8,
) Error![]u8 {
    return rtp.encode(allocator, .{
        .marker = marker,
        .payload_type = 96,
        .sequence = sequence,
        .timestamp = timestamp,
        .ssrc = 0x1234_5678,
        .payload = payload,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ProtocolViolation,
    };
}
