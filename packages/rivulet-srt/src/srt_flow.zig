const std = @import("std");
const srt = @import("srt.zig");

/// Sans-I/O SRT reliability state. Timers select due work; this core never
/// schedules callbacks or sends datagrams.
pub const FlowError = srt.SrtError || error{
    InvalidAck,
    InvalidLossList,
    InvalidFrame,
    QueueFull,
    InvalidState,
    MessageNotFound,
    UnknownAck,
};

pub const light_ack_payload = 4;
pub const small_ack_payload = 16;
pub const full_ack_payload = 28;
pub const max_loss_list_entries = (srt.max_payload / 4);
pub const max_flow_packets = 65_536;
pub const max_retransmissions = 16;

pub const AckKind = enum(u8) {
    light,
    small,
    full,

    pub fn payloadLength(self: AckKind) usize {
        return switch (self) {
            .light => light_ack_payload,
            .small => small_ack_payload,
            .full => full_ack_payload,
        };
    }
};

pub const AckCif = struct {
    last_acknowledged_sequence: u32,
    rtt_microseconds: u32 = 0,
    rtt_variance_microseconds: u32 = 0,
    available_buffer_packets: u32 = 0,
    packets_receiving_rate: u32 = 0,
    estimated_link_capacity: u32 = 0,
    receiving_rate_bytes_per_second: u32 = 0,

    pub fn kind(self: *const AckCif) AckKind {
        if (self.estimated_link_capacity != 0 or self.receiving_rate_bytes_per_second != 0 or
            self.packets_receiving_rate != 0) return .full;
        if (self.available_buffer_packets != 0 or self.rtt_variance_microseconds != 0 or
            self.rtt_microseconds != 0) return .small;
        return .light;
    }
};

pub const AckPacket = struct {
    kind: AckKind,
    ack_number: u32,
    timestamp_microseconds: u32,
    destination_socket_id: u32,
    cif: AckCif,
};

pub const LossRange = struct {
    first: u32,
    last: u32,

    pub fn packetCount(self: LossRange) u64 {
        return if (self.last >= self.first)
            @as(u64, self.last) - self.first + 1
        else
            srt.sequence_modulus - self.first + self.last + 1;
    }

    pub fn contains(self: LossRange, sequence: u32) bool {
        return forwardDistance(self.first, sequence) <= (self.packetCount() -| 1);
    }
};

pub fn encodeAck(
    allocator: std.mem.Allocator,
    packet: AckPacket,
) (FlowError || std.mem.Allocator.Error)![]u8 {
    const kind = packet.kind;
    var cif: std.ArrayListUnmanaged(u8) = .empty;
    defer cif.deinit(allocator);
    try appendU32(&cif, allocator, packet.cif.last_acknowledged_sequence);
    if (kind != .light) {
        try appendU32(&cif, allocator, packet.cif.rtt_microseconds);
        try appendU32(&cif, allocator, packet.cif.rtt_variance_microseconds);
        try appendU32(&cif, allocator, packet.cif.available_buffer_packets);
    }
    if (kind == .full) {
        try appendU32(&cif, allocator, packet.cif.packets_receiving_rate);
        try appendU32(&cif, allocator, packet.cif.estimated_link_capacity);
        try appendU32(&cif, allocator, packet.cif.receiving_rate_bytes_per_second);
    }
    return srt.encodeControl(allocator, .{
        .control_type = .ack,
        .subtype = 0,
        .type_specific_info = if (kind == .full) packet.ack_number else 0,
        .timestamp_microseconds = packet.timestamp_microseconds,
        .destination_socket_id = packet.destination_socket_id,
        .payload = cif.items,
    });
}

pub fn parseAck(input: []const u8) FlowError!AckPacket {
    const parsed = try srt.parseExact(input);
    if (parsed != .control or parsed.control.control_type != .ack or parsed.control.subtype != 0) {
        return error.InvalidAck;
    }
    const payload = parsed.control.payload;
    const kind: AckKind = switch (payload.len) {
        light_ack_payload => .light,
        small_ack_payload => .small,
        full_ack_payload => .full,
        else => return error.InvalidAck,
    };
    if (payload.len < 4) return error.Truncated;
    var cif: AckCif = .{ .last_acknowledged_sequence = readU32(payload[0..4]) };
    if (kind != .light) {
        if (payload.len < 16) return error.Truncated;
        cif.rtt_microseconds = readU32(payload[4..8]);
        cif.rtt_variance_microseconds = readU32(payload[8..12]);
        cif.available_buffer_packets = readU32(payload[12..16]);
    }
    if (kind == .full) {
        cif.packets_receiving_rate = readU32(payload[16..20]);
        cif.estimated_link_capacity = readU32(payload[20..24]);
        cif.receiving_rate_bytes_per_second = readU32(payload[24..28]);
    }
    return .{
        .kind = kind,
        .ack_number = if (kind == .full) parsed.control.type_specific_info else 0,
        .timestamp_microseconds = parsed.control.timestamp_microseconds,
        .destination_socket_id = parsed.control.destination_socket_id,
        .cif = cif,
    };
}

pub fn encodeAckAck(
    allocator: std.mem.Allocator,
    ack_number: u32,
    timestamp_microseconds: u32,
    destination_socket_id: u32,
) (FlowError || std.mem.Allocator.Error)![]u8 {
    if (ack_number == 0) return error.InvalidAck;
    return srt.encodeControl(allocator, .{
        .control_type = .ack_ack,
        .subtype = 0,
        .type_specific_info = ack_number,
        .timestamp_microseconds = timestamp_microseconds,
        .destination_socket_id = destination_socket_id,
        .payload = &.{},
    });
}

pub fn parseAckAck(input: []const u8) FlowError!u32 {
    const parsed = try srt.parseExact(input);
    if (parsed != .control or parsed.control.control_type != .ack_ack or
        parsed.control.subtype != 0 or parsed.control.payload.len != 0 or
        parsed.control.type_specific_info == 0) return error.InvalidAck;
    return parsed.control.type_specific_info;
}

pub fn encodeNakRanges(
    allocator: std.mem.Allocator,
    ranges: []const LossRange,
) (FlowError || std.mem.Allocator.Error)![]u8 {
    var payload: std.ArrayListUnmanaged(u8) = .empty;
    defer payload.deinit(allocator);
    var previous: ?LossRange = null;
    for (ranges) |range| {
        try validateLossRange(range);
        if (previous) |old| {
            if (forwardDistance(old.last, range.first) <= 1) return error.InvalidLossList;
        }
        previous = range;
        if (range.packetCount() == 1) {
            try appendU32(&payload, allocator, range.first);
        } else {
            try appendU32(&payload, allocator, 0x8000_0000 | range.first);
            try appendU32(&payload, allocator, range.last);
        }
        if (payload.items.len > srt.max_payload) return error.PacketTooLarge;
    }
    return payload.toOwnedSlice(allocator);
}

pub fn encodeNakPacket(
    allocator: std.mem.Allocator,
    timestamp_microseconds: u32,
    destination_socket_id: u32,
    ranges: []const LossRange,
) (FlowError || std.mem.Allocator.Error)![]u8 {
    const payload = try encodeNakRanges(allocator, ranges);
    defer allocator.free(payload);
    return srt.encodeControl(allocator, .{
        .control_type = .nak,
        .subtype = 0,
        .type_specific_info = 0,
        .timestamp_microseconds = timestamp_microseconds,
        .destination_socket_id = destination_socket_id,
        .payload = payload,
    });
}

pub fn parseNakRanges(
    allocator: std.mem.Allocator,
    input: []const u8,
) (FlowError || std.mem.Allocator.Error)![]LossRange {
    if (input.len == 0 or input.len % 4 != 0 or
        input.len > srt.max_payload)
    {
        return error.InvalidLossList;
    }
    var ranges: std.ArrayListUnmanaged(LossRange) = .empty;
    errdefer ranges.deinit(allocator);
    var previous: ?LossRange = null;
    var cursor: usize = 0;
    while (cursor < input.len) {
        const first_word = readU32(input[cursor..][0..4]);
        cursor += 4;
        if ((first_word & 0x8000_0000) == 0) {
            const sequence = first_word & srt.sequence_mask;
            const range = LossRange{ .first = sequence, .last = sequence };
            try validateLossRange(range);
            try checkOrdered(previous, range);
            previous = range;
            try ranges.append(allocator, range);
            continue;
        }
        if (input.len < cursor + 4) return error.InvalidLossList;
        const last_word = readU32(input[cursor..][0..4]);
        cursor += 4;
        if ((last_word & 0x8000_0000) != 0) return error.InvalidLossList;
        const range = LossRange{
            .first = first_word & srt.sequence_mask,
            .last = last_word & srt.sequence_mask,
        };
        try validateLossRange(range);
        if (range.packetCount() <= 1) return error.InvalidLossList;
        try checkOrdered(previous, range);
        previous = range;
        try ranges.append(allocator, range);
    }
    return ranges.toOwnedSlice(allocator);
}

pub const LossTracker = struct {
    allocator: std.mem.Allocator,
    expected_sequence: u32,
    max_ranges: usize,
    ranges: std.ArrayListUnmanaged(LossRange) = .empty,
    destination_socket_id: u32,
    destination_seen: bool = false,
    packets_received: u64 = 0,
    duplicate_packets: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        initial_sequence: u32,
        destination_socket_id: u32,
        configured_max_ranges: usize,
    ) FlowError!LossTracker {
        if (initial_sequence >= srt.sequence_modulus or configured_max_ranges == 0 or
            configured_max_ranges > max_loss_list_entries) return error.InvalidState;
        return .{
            .allocator = allocator,
            .expected_sequence = initial_sequence,
            .max_ranges = configured_max_ranges,
            .destination_socket_id = destination_socket_id,
        };
    }

    pub fn deinit(self: *LossTracker) void {
        self.ranges.deinit(self.allocator);
        self.* = undefined;
    }

    pub const ObserveResult = enum {
        in_order,
        created_gap,
        recovered,
        duplicate,
    };

    pub fn observe(self: *LossTracker, packet: *const srt.DataPacket) FlowError!ObserveResult {
        if (packet.sequence >= srt.sequence_modulus) return error.InvalidState;
        if (self.destination_seen and packet.destination_socket_id != self.destination_socket_id) {
            return error.InvalidState;
        }
        self.destination_seen = true;
        if (packet.sequence != self.expected_sequence and
            isBehind(packet.sequence, self.expected_sequence))
        {
            const removed = self.removeThrough(packet.sequence);
            if (removed == 0) {
                self.duplicate_packets += 1;
                return .duplicate;
            }
            self.duplicate_packets += 1;
            return .recovered;
        }
        if (packet.sequence == self.expected_sequence) {
            self.expected_sequence = packet.nextSequence();
            _ = self.removeThrough(packet.sequence);
            self.packets_received += 1;
            return .in_order;
        }
        const gap_last = previousSequence(packet.sequence);
        if (gap_last != (@as(u32, @intCast(0)) -| 0)) {
            const gap = LossRange{ .first = self.expected_sequence, .last = gap_last };
            try self.addLossRange(gap);
        }
        self.expected_sequence = packet.nextSequence();
        self.packets_received += 1;
        return .created_gap;
    }

    pub fn lossCount(self: *const LossTracker) u64 {
        var total: u64 = 0;
        for (self.ranges.items) |range| total += range.packetCount();
        return total;
    }

    pub fn rangesSnapshot(
        self: *const LossTracker,
        allocator: std.mem.Allocator,
    ) (FlowError || std.mem.Allocator.Error)![]LossRange {
        return allocator.dupe(LossRange, self.ranges.items);
    }

    pub fn expectedSequence(self: *const LossTracker) u32 {
        return self.expected_sequence;
    }

    pub fn addLossRange(self: *LossTracker, new_range: LossRange) FlowError!void {
        try validateLossRange(new_range);
        var index: usize = 0;
        while (index < self.ranges.items.len and
            forwardDistance(self.ranges.items[index].last, new_range.first) == 0) : (index += 1)
        {}
        try self.ranges.insert(self.allocator, index, new_range);
        try self.normalizeAround(index);
        if (self.ranges.items.len > self.max_ranges) {
            _ = self.ranges.orderedRemove(index);
            try self.normalizeAround(index);
            return error.QueueFull;
        }
    }

    fn removeThrough(self: *LossTracker, sequence: u32) usize {
        var removed: usize = 0;
        var index: usize = 0;
        while (index < self.ranges.items.len) {
            const range = self.ranges.items[index];
            const sequence_at_or_after_first = forwardDistance(sequence, range.first) == 0 or
                isBehind(range.first, sequence);
            if (!sequence_at_or_after_first) {
                index += 1;
                continue;
            }
            if (range.contains(sequence) or isBehind(range.last, sequence)) {
                if (range.contains(sequence)) {
                    const before_count = forwardDistance(range.first, sequence);
                    const after_count = forwardDistance(sequence, range.last);
                    if (before_count == 0 and after_count == 0) {
                        _ = self.ranges.orderedRemove(index);
                        removed += 1;
                        continue;
                    }
                    if (before_count == 0) {
                        self.ranges.items[index] = .{
                            .first = previousSequence(sequence),
                            .last = range.last,
                        };
                        index += 1;
                        continue;
                    }
                    if (after_count == 0) {
                        self.ranges.items[index] = .{
                            .first = range.first,
                            .last = previousSequence(sequence),
                        };
                        index += 1;
                        continue;
                    }
                    const tail: LossRange = .{
                        .first = previousSequence(sequence),
                        .last = range.last,
                    };
                    self.ranges.items[index] = .{
                        .first = range.first,
                        .last = previousSequence(sequence),
                    };
                    self.ranges.insert(self.allocator, index + 1, tail) catch {
                        return removed;
                    };
                    index += 2;
                    continue;
                }
                _ = self.ranges.orderedRemove(index);
                removed += 1;
                continue;
            }
            index += 1;
        }
        return removed;
    }

    fn normalizeAround(self: *LossTracker, index: usize) std.mem.Allocator.Error!void {
        var current: usize = index;
        while (current > 0 and canMerge(
            self.ranges.items[current - 1],
            self.ranges.items[current],
        )) {
            const first = self.ranges.items[current - 1];
            const second = self.ranges.items[current];
            self.ranges.items[current - 1] = .{
                .first = first.first,
                .last = if (isBehind(first.last, second.last)) second.last else first.last,
            };
            _ = self.ranges.orderedRemove(current);
            current -= 1;
        }
        while (current + 1 < self.ranges.items.len and
            canMerge(self.ranges.items[current], self.ranges.items[current + 1]))
        {
            const first = self.ranges.items[current];
            const second = self.ranges.items[current + 1];
            self.ranges.items[current] = .{
                .first = first.first,
                .last = if (isBehind(first.last, second.last)) second.last else first.last,
            };
            _ = self.ranges.orderedRemove(current + 1);
        }
    }
};

pub const EnqueueRequest = struct {
    payload: []const u8,
    position: srt.PacketPosition,
    ordered: bool,
    retransmitted: bool = false,
    encryption: srt.Encryption,
    message_number: u32,
    timestamp_microseconds: u32,
    destination_socket_id: u32,
    enqueued_at_microseconds: u64,
};

pub const QueuedRetransmission = struct {
    sequence: u32,
    message_number: u32,
    wire: []const u8,
    transmission: u32,
};

pub const SendQueue = struct {
    allocator: std.mem.Allocator,
    initial_sequence: u32,
    next_sequence: u32,
    max_packets: usize,
    max_bytes: usize,
    max_transmissions: u32,
    packets: std.ArrayListUnmanaged(Packet) = .empty,
    bytes: usize = 0,
    packets_sent: u64 = 0,
    packets_retransmitted: u64 = 0,
    packets_dropped: u64 = 0,
    packets_acked: u64 = 0,

    const Packet = struct {
        wire: []u8,
        sequence: u32,
        message_number: u32,
        timestamp_microseconds: u32,
        destination_socket_id: u32,
        enqueued_at_microseconds: u64,
        last_sent_at_microseconds: u64,
        transmissions: u32,
    };

    pub fn init(
        allocator: std.mem.Allocator,
        configured_initial_sequence: u32,
        configured_max_packets: usize,
        configured_max_bytes: usize,
        configured_max_transmissions: u32,
    ) FlowError!SendQueue {
        if (configured_initial_sequence >= srt.sequence_modulus or configured_max_packets == 0 or
            configured_max_bytes == 0 or configured_max_transmissions == 0 or
            configured_max_transmissions > max_retransmissions) return error.InvalidState;
        return .{
            .allocator = allocator,
            .initial_sequence = configured_initial_sequence,
            .next_sequence = configured_initial_sequence,
            .max_packets = configured_max_packets,
            .max_bytes = configured_max_bytes,
            .max_transmissions = configured_max_transmissions,
        };
    }

    pub fn deinit(self: *SendQueue) void {
        for (self.packets.items) |*packet| self.allocator.free(packet.wire);
        self.packets.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn enqueue(
        self: *SendQueue,
        request: EnqueueRequest,
    ) (FlowError || std.mem.Allocator.Error)!srt.DataPacket {
        if (request.payload.len == 0 or
            request.payload.len > srt.max_payload)
        {
            return error.InvalidFrame;
        }
        if (request.message_number > srt.message_mask) return error.InvalidFrame;
        if (self.packets.items.len >= self.max_packets or
            self.bytes + request.payload.len > self.max_bytes) return error.QueueFull;
        const packet: srt.DataPacket = .{
            .sequence = self.next_sequence,
            .position = request.position,
            .ordered = request.ordered,
            .retransmitted = request.retransmitted,
            .encryption = request.encryption,
            .message_number = request.message_number,
            .timestamp_microseconds = request.timestamp_microseconds,
            .destination_socket_id = request.destination_socket_id,
            .payload = request.payload,
        };
        const wire = try srt.encodeData(self.allocator, packet);
        errdefer self.allocator.free(wire);
        try self.packets.append(self.allocator, .{
            .wire = wire,
            .sequence = packet.sequence,
            .message_number = packet.message_number,
            .timestamp_microseconds = packet.timestamp_microseconds,
            .destination_socket_id = packet.destination_socket_id,
            .enqueued_at_microseconds = request.enqueued_at_microseconds,
            .last_sent_at_microseconds = request.enqueued_at_microseconds,
            .transmissions = 1,
        });
        self.next_sequence = packet.nextSequence();
        self.bytes += packet.payload.len;
        self.packets_sent += 1;
        return packet;
    }

    pub fn outstandingPackets(self: *const SendQueue) usize {
        return self.packets.items.len;
    }

    pub fn nextSequence(self: *const SendQueue) u32 {
        return self.next_sequence;
    }

    pub fn outstandingBytes(self: *const SendQueue) usize {
        return self.bytes;
    }

    pub fn acknowledgeThrough(
        self: *SendQueue,
        first_unacked_sequence: u32,
    ) FlowError!void {
        if (self.packets.items.len == 0) {
            if (first_unacked_sequence != self.next_sequence) return error.InvalidAck;
            return;
        }
        const oldest = self.packets.items[0].sequence;
        const newest = self.packets.items[self.packets.items.len - 1].sequence;
        const is_at_or_after_oldest = forwardDistance(oldest, first_unacked_sequence) <=
            forwardDistance(oldest, newest) + 1;
        if (!is_at_or_after_oldest) return error.InvalidAck;
        while (self.packets.items.len != 0 and
            forwardDistance(self.packets.items[0].sequence, first_unacked_sequence) != 0)
        {
            var packet = self.packets.orderedRemove(0);
            self.bytes -= packet.wire.len - srt.header_length;
            self.packets_acked += 1;
            self.allocator.free(packet.wire);
            packet.wire = &.{};
        }
    }

    pub fn latestSendTimeBefore(self: *const SendQueue, first_unacked_sequence: u32) ?u64 {
        var latest: ?u64 = null;
        for (self.packets.items) |packet| {
            if (packet.sequence == first_unacked_sequence) break;
            latest = @max(latest orelse 0, packet.last_sent_at_microseconds);
        }
        return latest;
    }

    pub fn collectRetransmissions(
        self: *SendQueue,
        allocator: std.mem.Allocator,
        now_microseconds: u64,
        timeout_microseconds: u64,
    ) (FlowError || std.mem.Allocator.Error)![]QueuedRetransmission {
        return self.collectRetransmissionsBudgeted(
            allocator,
            now_microseconds,
            timeout_microseconds,
            std.math.maxInt(usize),
        );
    }

    pub fn collectRetransmissionsForRanges(
        self: *SendQueue,
        allocator: std.mem.Allocator,
        now_microseconds: u64,
        ranges: []const LossRange,
    ) (FlowError || std.mem.Allocator.Error)![]QueuedRetransmission {
        var output: std.ArrayListUnmanaged(QueuedRetransmission) = .empty;
        errdefer output.deinit(allocator);
        try output.ensureTotalCapacity(allocator, self.packets.items.len);
        for (self.packets.items) |*packet| {
            if (packet.transmissions >= self.max_transmissions) continue;
            if (!containsSequence(ranges, packet.sequence)) continue;
            packet.transmissions += 1;
            packet.last_sent_at_microseconds = now_microseconds;
            if (packet.transmissions == 2) packet.wire[4] |= 0x04;
            self.packets_retransmitted += 1;
            output.appendAssumeCapacity(.{
                .sequence = packet.sequence,
                .message_number = packet.message_number,
                .wire = packet.wire,
                .transmission = packet.transmissions,
            });
        }
        return output.toOwnedSlice(allocator);
    }

    pub fn collectRetransmissionsBudgeted(
        self: *SendQueue,
        allocator: std.mem.Allocator,
        now_microseconds: u64,
        timeout_microseconds: u64,
        maximum_bytes: usize,
    ) (FlowError || std.mem.Allocator.Error)![]QueuedRetransmission {
        var output: std.ArrayListUnmanaged(QueuedRetransmission) = .empty;
        errdefer output.deinit(allocator);
        try output.ensureTotalCapacity(allocator, self.packets.items.len);
        var selected_bytes: usize = 0;
        for (self.packets.items) |*packet| {
            if (packet.transmissions >= self.max_transmissions) continue;
            if (now_microseconds <
                packet.last_sent_at_microseconds + timeout_microseconds)
            {
                continue;
            }
            if (packet.wire.len > maximum_bytes -| selected_bytes) continue;
            packet.transmissions += 1;
            packet.last_sent_at_microseconds = now_microseconds;
            if (packet.transmissions == 2) packet.wire[4] |= 0x04;
            self.packets_retransmitted += 1;
            output.appendAssumeCapacity(.{
                .sequence = packet.sequence,
                .message_number = packet.message_number,
                .wire = packet.wire,
                .transmission = packet.transmissions,
            });
            selected_bytes += packet.wire.len;
        }
        return output.toOwnedSlice(allocator);
    }

    pub fn dropTooLate(
        self: *SendQueue,
        now_microseconds: u64,
        maximum_age_microseconds: u64,
    ) FlowError!usize {
        var dropped: usize = 0;
        var index: usize = 0;
        while (index < self.packets.items.len) {
            const age = now_microseconds -| self.packets.items[index].enqueued_at_microseconds;
            if (age <= maximum_age_microseconds) {
                index += 1;
                continue;
            }
            var packet = self.packets.orderedRemove(index);
            self.bytes -= packet.wire.len - srt.header_length;
            self.packets_dropped += 1;
            dropped += 1;
            self.allocator.free(packet.wire);
            packet.wire = &.{};
        }
        return dropped;
    }

    pub fn dropMessage(self: *SendQueue, message_number: u32) FlowError!usize {
        var dropped: usize = 0;
        var index: usize = 0;
        while (index < self.packets.items.len) {
            if (self.packets.items[index].message_number != message_number) {
                index += 1;
                continue;
            }
            var packet = self.packets.orderedRemove(index);
            self.bytes -= packet.wire.len - srt.header_length;
            self.packets_dropped += 1;
            dropped += 1;
            self.allocator.free(packet.wire);
            packet.wire = &.{};
        }
        if (dropped == 0) return error.MessageNotFound;
        return dropped;
    }

    pub fn dropRanges(self: *SendQueue, ranges: []const LossRange) FlowError!usize {
        if (ranges.len == 0) return error.InvalidLossList;
        var dropped: usize = 0;
        var index: usize = 0;
        while (index < self.packets.items.len) {
            const sequence = self.packets.items[index].sequence;
            var should_drop = false;
            for (ranges) |range| {
                try validateLossRange(range);
                if (range.contains(sequence)) {
                    should_drop = true;
                    break;
                }
            }
            if (!should_drop) {
                index += 1;
                continue;
            }
            var packet = self.packets.orderedRemove(index);
            self.bytes -= packet.wire.len - srt.header_length;
            self.packets_dropped += 1;
            dropped += 1;
            self.allocator.free(packet.wire);
            packet.wire = &.{};
        }
        return dropped;
    }
};

fn containsSequence(ranges: []const LossRange, sequence: u32) bool {
    for (ranges) |range| {
        if (range.contains(sequence)) return true;
    }
    return false;
}

fn validateLossRange(range: LossRange) FlowError!void {
    if (range.first >= srt.sequence_modulus or range.last >= srt.sequence_modulus) {
        return error.InvalidLossList;
    }
}

fn checkOrdered(previous: ?LossRange, range: LossRange) FlowError!void {
    if (previous) |old| {
        if (forwardDistance(old.last, range.first) <= 1) return error.InvalidLossList;
    }
}

fn forwardDistance(first: u32, later: u32) u32 {
    const distance: u64 = if (later >= first)
        @as(u64, later) - first
    else
        srt.sequence_modulus - first + later;
    return @intCast(distance % srt.sequence_modulus);
}

fn isBehind(first: u32, later: u32) bool {
    const distance = forwardDistance(first, later);
    return distance != 0 and distance < srt.sequence_modulus / 2;
}

fn previousSequence(sequence: u32) u32 {
    return @intCast((@as(u64, sequence) + srt.sequence_modulus - 1) % srt.sequence_modulus);
}

fn canMerge(first: LossRange, second: LossRange) bool {
    return forwardDistance(first.last, second.first) <= 1;
}

fn appendU32(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    value: u32,
) std.mem.Allocator.Error!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    try output.appendSlice(allocator, &bytes);
}

fn readU32(bytes: *const [4]u8) u32 {
    return std.mem.readInt(u32, bytes, .big);
}

test "ACK packet codec round trips light, small and full forms" {
    const allocator = std.testing.allocator;
    const light = try encodeAck(allocator, .{
        .kind = .light,
        .ack_number = 0,
        .timestamp_microseconds = 1,
        .destination_socket_id = 2,
        .cif = .{ .last_acknowledged_sequence = 101 },
    });
    defer allocator.free(light);
    try std.testing.expectEqual(srt.header_length + light_ack_payload, light.len);
    var parsed = try parseAck(light);
    try std.testing.expectEqual(AckKind.light, parsed.kind);
    try std.testing.expectEqual(@as(u32, 101), parsed.cif.last_acknowledged_sequence);

    const small = try encodeAck(allocator, .{
        .kind = .small,
        .ack_number = 0,
        .timestamp_microseconds = 2,
        .destination_socket_id = 2,
        .cif = .{
            .last_acknowledged_sequence = 101,
            .rtt_microseconds = 20_000,
            .rtt_variance_microseconds = 2_000,
            .available_buffer_packets = 512,
        },
    });
    defer allocator.free(small);
    try std.testing.expectEqual(srt.header_length + small_ack_payload, small.len);
    parsed = try parseAck(small);
    try std.testing.expectEqual(AckKind.small, parsed.kind);
    try std.testing.expectEqual(@as(u32, 20_000), parsed.cif.rtt_microseconds);

    const full = try encodeAck(allocator, .{
        .kind = .full,
        .ack_number = 7,
        .timestamp_microseconds = 3,
        .destination_socket_id = 2,
        .cif = .{
            .last_acknowledged_sequence = 101,
            .rtt_microseconds = 20_000,
            .rtt_variance_microseconds = 2_000,
            .available_buffer_packets = 512,
            .packets_receiving_rate = 3_000,
            .estimated_link_capacity = 4_000,
            .receiving_rate_bytes_per_second = 5_000,
        },
    });
    defer allocator.free(full);
    try std.testing.expectEqual(srt.header_length + full_ack_payload, full.len);
    parsed = try parseAck(full);
    try std.testing.expectEqual(AckKind.full, parsed.kind);
    try std.testing.expectEqual(@as(u32, 7), parsed.ack_number);
    try std.testing.expectEqual(@as(u32, 5_000), parsed.cif.receiving_rate_bytes_per_second);

    const ackack = try encodeAckAck(allocator, 7, 4, 3);
    defer allocator.free(ackack);
    try std.testing.expectEqual(@as(u32, 7), try parseAckAck(ackack));
}

test "NAK loss list encodes singles and canonical ranges" {
    const allocator = std.testing.allocator;
    const ranges = [_]LossRange{
        .{ .first = 5, .last = 5 },
        .{ .first = 10, .last = 12 },
        .{ .first = 20, .last = 20 },
    };
    const payload = try encodeNakRanges(allocator, &ranges);
    defer allocator.free(payload);
    try std.testing.expectEqual(@as(usize, 16), payload.len);
    const parsed = try parseNakRanges(allocator, payload);
    defer allocator.free(parsed);
    try std.testing.expectEqual(@as(usize, 3), parsed.len);
    try std.testing.expectEqual(@as(u32, 5), parsed[0].first);
    try std.testing.expectEqual(@as(u32, 10), parsed[1].first);
    try std.testing.expectEqual(@as(u32, 12), parsed[1].last);

    const wire = try encodeNakPacket(allocator, 123, 456, &ranges);
    defer allocator.free(wire);
    const control = try srt.parseExact(wire);
    try std.testing.expectEqual(srt.ControlType.nak, control.control.control_type);
}

test "loss tracker creates gaps and recovers with retransmission" {
    const allocator = std.testing.allocator;
    const tracker_packet = srt.DataPacket{
        .sequence = 101,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = 1,
        .destination_socket_id = 9,
        .payload = "abc",
    };
    var tracker = try LossTracker.init(std.testing.allocator, 100, 9, 16);
    defer tracker.deinit();
    var first = tracker_packet;
    first.sequence = 101;
    try std.testing.expectEqual(LossTracker.ObserveResult.created_gap, try tracker.observe(&first));
    try std.testing.expectEqual(@as(u64, 1), tracker.lossCount());

    var recovered = first;
    recovered.sequence = 100;
    recovered.retransmitted = true;
    try std.testing.expectEqual(
        LossTracker.ObserveResult.recovered,
        try tracker.observe(&recovered),
    );
    try std.testing.expectEqual(@as(u64, 0), tracker.lossCount());

    const snapshot = try tracker.rangesSnapshot(std.testing.allocator);
    defer allocator.free(snapshot);
}

test "send queue retransmits, acknowledges and applies late drop policy" {
    const allocator = std.testing.allocator;
    var queue = try SendQueue.init(allocator, 100, 8, 64_000, 3);
    defer queue.deinit();
    var sequence: u32 = 100;
    while (sequence < 103) : (sequence += 1) {
        _ = try queue.enqueue(.{
            .payload = "payload",
            .position = .single,
            .ordered = true,
            .encryption = .none,
            .message_number = 1,
            .timestamp_microseconds = sequence,
            .destination_socket_id = 9,
            .enqueued_at_microseconds = 100,
        });
    }
    try std.testing.expectEqual(@as(usize, 3), queue.outstandingPackets());
    const retransmissions = try queue.collectRetransmissions(allocator, 300, 100);
    defer allocator.free(retransmissions);
    try std.testing.expectEqual(@as(usize, 3), retransmissions.len);
    const wire = try srt.parseExact(retransmissions[0].wire);
    try std.testing.expect(wire.data.retransmitted);

    try queue.acknowledgeThrough(102);
    try std.testing.expectEqual(@as(usize, 1), queue.outstandingPackets());
    try std.testing.expectEqual(@as(u64, 2), queue.packets_acked);
    try std.testing.expectEqual(@as(usize, 1), try queue.dropTooLate(1_000, 500));
    try std.testing.expectEqual(@as(usize, 0), queue.outstandingPackets());
    try std.testing.expectEqual(@as(u64, 1), queue.packets_dropped);
}

test "send queue retransmits only NAK-selected sequence ranges" {
    const allocator = std.testing.allocator;
    var queue = try SendQueue.init(allocator, 100, 8, 64_000, 3);
    defer queue.deinit();
    var sequence: u32 = 100;
    while (sequence < 103) : (sequence += 1) {
        _ = try queue.enqueue(.{
            .payload = "payload",
            .position = .single,
            .ordered = true,
            .encryption = .none,
            .message_number = 1,
            .timestamp_microseconds = sequence,
            .destination_socket_id = 9,
            .enqueued_at_microseconds = 100,
        });
    }
    const selected = try queue.collectRetransmissionsForRanges(
        allocator,
        300,
        &.{.{ .first = 101, .last = 101 }},
    );
    defer allocator.free(selected);
    try std.testing.expectEqual(@as(usize, 1), selected.len);
    try std.testing.expectEqual(@as(u32, 101), selected[0].sequence);
    try std.testing.expectEqual(@as(u64, 1), queue.packets_retransmitted);
    const wire = try srt.parseExact(selected[0].wire);
    try std.testing.expect(wire.data.retransmitted);
}

test "send queue honors retransmission byte budgets" {
    const allocator = std.testing.allocator;
    var queue = try SendQueue.init(allocator, 100, 4, 4_096, 4);
    defer queue.deinit();
    for (0..2) |index| {
        _ = try queue.enqueue(.{
            .payload = "budgeted",
            .position = .single,
            .ordered = true,
            .encryption = .none,
            .message_number = @intCast(index + 1),
            .timestamp_microseconds = @intCast(index),
            .destination_socket_id = 9,
            .enqueued_at_microseconds = 0,
        });
    }
    const first = try queue.collectRetransmissionsBudgeted(allocator, 100, 50, 25);
    defer allocator.free(first);
    try std.testing.expectEqual(@as(usize, 1), first.len);
    const second = try queue.collectRetransmissionsBudgeted(allocator, 100, 50, 25);
    defer allocator.free(second);
    try std.testing.expectEqual(@as(usize, 1), second.len);
    try std.testing.expect(first[0].sequence != second[0].sequence);
}

test "flow codec rejects malformed loss lists" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidLossList, encodeNakRanges(allocator, &.{
        .{ .first = 10, .last = 12 },
        .{ .first = 12, .last = 14 },
    }));
    var swapped_bytes: [8]u8 = undefined;
    std.mem.writeInt(u32, swapped_bytes[0..4], 0x8000_0001, .big);
    std.mem.writeInt(u32, swapped_bytes[4..8], 0x8000_0000, .big);
    try std.testing.expectError(error.InvalidLossList, parseNakRanges(allocator, &swapped_bytes));
}

test "send queue enforces bounded message drop policy" {
    const allocator = std.testing.allocator;
    var queue = try SendQueue.init(allocator, 10, 4, 1_000, 2);
    defer queue.deinit();
    var message: u32 = 1;
    while (message <= 3) : (message += 1) {
        _ = try queue.enqueue(.{
            .payload = "message",
            .position = .single,
            .ordered = true,
            .encryption = .none,
            .message_number = message,
            .timestamp_microseconds = message,
            .destination_socket_id = 1,
            .enqueued_at_microseconds = message,
        });
    }
    try std.testing.expectEqual(@as(usize, 1), try queue.dropMessage(2));
    try std.testing.expectEqual(@as(usize, 2), queue.outstandingPackets());
    try std.testing.expectError(error.MessageNotFound, queue.dropMessage(99));
}
