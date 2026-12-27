const std = @import("std");
const srt = @import("srt.zig");

/// A bounded, timestamp-based packet delivery queue for SRT.
///
/// The caller owns UDP, timers and NAK/retransmission policy. `push` accepts a
/// borrowed parsed packet and copies only the datagram bytes that need to live
/// until delivery. `popDue` returns those owned bytes exactly once.
pub const TsbpdError = srt.SrtError || error{
    QueueFull,
    PacketTooLate,
    SequenceTooFar,
    InvalidPolicy,
    InvalidDropTarget,
};

pub const max_packets = 65_536;
pub const max_latency_us = 60 * std.time.us_per_s;
pub const max_late_tolerance_us = 10 * std.time.us_per_s;
pub const timestamp_modulus: u64 = 1 << 32;
pub const timestamp_mask: u32 = 0xffff_ffff;
const sequence_half = srt.sequence_modulus / 2;

pub const Config = struct {
    delivery_delay_us: u32,
    late_tolerance_us: u32,
    destination_socket_id: u32,
    initial_sequence: u32,
    maximum_packets: usize,
    maximum_bytes: usize,

    pub fn validate(self: *const Config) TsbpdError!void {
        if (self.delivery_delay_us == 0 or
            self.delivery_delay_us > max_latency_us)
        {
            return error.InvalidPolicy;
        }
        if (self.late_tolerance_us > max_late_tolerance_us) return error.InvalidPolicy;
        if (self.initial_sequence >= srt.sequence_modulus) return error.InvalidPolicy;
        if (self.destination_socket_id == 0) return error.InvalidPolicy;
        if (self.maximum_packets == 0 or
            self.maximum_packets > max_packets)
        {
            return error.InvalidPolicy;
        }
        if (self.maximum_bytes == 0 or
            self.maximum_bytes > 256 * 1024 * 1024)
        {
            return error.InvalidPolicy;
        }
    }
};

pub const Delivered = struct {
    sequence: u32,
    message_number: u32,
    position: srt.PacketPosition,
    timestamp_microseconds: u32,
    timestamp_unwrapped_microseconds: u64,
    delivery_at_us: u64,
    wire: []u8,

    pub fn deinit(self: *Delivered, allocator: std.mem.Allocator) void {
        allocator.free(self.wire);
        self.* = undefined;
    }
};

const StoredPacket = struct {
    wire: []u8,
    sequence: u32,
    message_number: u32,
    position: srt.PacketPosition,
    timestamp_microseconds: u32,
    timestamp_unwrapped_microseconds: u64,
    delivery_at_us: u64,
};

pub const Tsbpd = struct {
    allocator: std.mem.Allocator,
    config: Config,
    packets: std.ArrayListUnmanaged(StoredPacket) = .empty,
    bytes: usize = 0,
    expected_sequence: u32,
    previous_timestamp: u32 = 0,
    previous_unwrapped: u64 = 0,
    previous_timeline_us: u64 = 0,
    time_initialized: bool = false,
    packets_received: u64 = 0,
    packets_duplicated: u64 = 0,
    packets_late_dropped: u64 = 0,
    gap_packets_abandoned: u64 = 0,
    packets_delivered: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, config: Config) TsbpdError!Tsbpd {
        try config.validate();
        return .{
            .allocator = allocator,
            .config = config,
            .expected_sequence = config.initial_sequence,
        };
    }

    pub fn deinit(self: *Tsbpd) void {
        for (self.packets.items) |*packet| self.allocator.free(packet.wire);
        self.packets.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn queuedPackets(self: *const Tsbpd) usize {
        return self.packets.items.len;
    }

    pub fn queuedBytes(self: *const Tsbpd) usize {
        return self.bytes;
    }

    pub fn nextDueAt(self: *const Tsbpd) ?u64 {
        if (self.packets.items.len == 0) return null;
        return self.packets.items[0].delivery_at_us;
    }

    /// Returns the next absolute microsecond deadline at which timer polling
    /// can make delivery progress. A sequence gap waits for gap abandonment
    /// when enabled and otherwise has no timer deadline until missing data
    /// arrives.
    pub fn nextDeadlineAt(self: *const Tsbpd, gap_abandonment_timeout_us: u32) ?u64 {
        if (self.packets.items.len == 0) return null;
        const head = self.packets.items[0];
        if (head.sequence == self.expected_sequence) return head.delivery_at_us;
        if (gap_abandonment_timeout_us == 0) return null;
        return head.delivery_at_us +| gap_abandonment_timeout_us;
    }

    /// Adds one received datagram. Payload bytes are copied because the queue
    /// may outlive the caller's UDP receive buffer until its delivery time.
    pub fn push(self: *Tsbpd, packet: *const srt.DataPacket, now_us: u64) TsbpdError!void {
        if (packet.destination_socket_id !=
            self.config.destination_socket_id)
        {
            return error.InvalidPolicy;
        }
        const payload = packet.payload;
        if (payload.len > srt.max_payload) return error.PacketTooLarge;
        if (packet.sequence >= srt.sequence_modulus) return error.ProtocolViolation;

        const distance = self.forwardFromExpected(packet.sequence);
        if (distance >= sequence_half) return error.PacketTooLate;
        if (distance > max_packets * 2) return error.SequenceTooFar;

        const timestamps = self.unwrapTimestamp(packet.timestamp_microseconds, now_us);
        const delivery_at = timestamps.monotonic_us + self.config.delivery_delay_us;
        if (self.time_initialized and isLate(delivery_at, now_us, self.config.late_tolerance_us)) {
            self.packets_late_dropped += 1;
            return error.PacketTooLate;
        }
        if (self.packets.items.len >= self.config.maximum_packets or
            self.bytes + payload.len > self.config.maximum_bytes) return error.QueueFull;

        const wire = self.allocator.dupe(u8, payload) catch |err| return mapAllocator(err);
        errdefer self.allocator.free(wire);
        const stored: StoredPacket = .{
            .wire = wire,
            .sequence = packet.sequence,
            .message_number = packet.message_number,
            .position = packet.position,
            .timestamp_microseconds = packet.timestamp_microseconds,
            .timestamp_unwrapped_microseconds = timestamps.relative_us,
            .delivery_at_us = delivery_at,
        };
        var index: usize = 0;
        while (index < self.packets.items.len) {
            const queued = self.packets.items[index];
            const forward = forwardSequenceDistance(queued.sequence, packet.sequence);
            if (forward == 0) {
                self.allocator.free(wire);
                self.packets_duplicated += 1;
                return;
            }
            if (isBehind(packet.sequence, queued.sequence)) break;
            index += 1;
        }
        self.packets.insert(self.allocator, index, stored) catch |err| {
            self.allocator.free(wire);
            return mapAllocator(err);
        };
        self.bytes += payload.len;
        self.packets_received += 1;
    }

    /// Pops one head packet when its TSBPD delivery time has passed. Missing
    /// sequence gaps intentionally block delivery until the caller explicitly
    /// gives up on them with `dropThrough`.
    pub fn popDue(self: *Tsbpd, now_us: u64) (TsbpdError || std.mem.Allocator.Error)!?Delivered {
        if (self.packets.items.len == 0) return null;
        const head = self.packets.items[0];
        if (head.sequence != self.expected_sequence) return null;
        if (!self.canDeliver(now_us)) return null;
        const packet = self.packets.orderedRemove(0);
        self.bytes -= packet.wire.len;
        self.expected_sequence = @intCast((@as(u64, packet.sequence) + 1) % srt.sequence_modulus);
        self.packets_delivered += 1;
        return .{
            .sequence = packet.sequence,
            .message_number = packet.message_number,
            .position = packet.position,
            .timestamp_microseconds = packet.timestamp_microseconds,
            .timestamp_unwrapped_microseconds = packet.timestamp_unwrapped_microseconds,
            .delivery_at_us = packet.delivery_at_us,
            .wire = packet.wire,
        };
    }

    /// Explicitly gives up on every packet through `last_dropped_sequence`
    /// (inclusive). The caller uses this only after its NAK policy has failed;
    /// delivery then resumes at the next sequence.
    pub fn dropThrough(self: *Tsbpd, last_dropped_sequence: u32) TsbpdError!usize {
        if (last_dropped_sequence >= srt.sequence_modulus) return error.InvalidDropTarget;
        if (self.forwardFromExpected(last_dropped_sequence) >= sequence_half) {
            return error.InvalidDropTarget;
        }

        var dropped: usize = 0;
        var index: usize = 0;
        while (index < self.packets.items.len) {
            const queued = self.packets.items[index];
            if (isBehind(queued.sequence, last_dropped_sequence)) {
                var packet = self.packets.orderedRemove(index);
                self.bytes -= packet.wire.len;
                self.allocator.free(packet.wire);
                packet.wire = &.{};
                dropped += 1;
                self.packets_late_dropped += 1;
                continue;
            }
            index += 1;
        }
        self.expected_sequence = @intCast(
            (@as(u64, last_dropped_sequence) + 1) %
                srt.sequence_modulus,
        );
        return dropped;
    }

    pub fn pendingLossCount(self: *const Tsbpd) u64 {
        if (self.packets.items.len == 0) return 0;
        return self.forwardFromExpected(self.packets.items[0].sequence);
    }

    /// Abandons the contiguous sequence gap preceding the first queued packet
    /// once its delivery deadline has been overdue for `timeout_us`. This keeps
    /// one missing packet from blocking all later packets forever.
    pub fn abandonHeadGap(
        self: *Tsbpd,
        now_us: u64,
        timeout_us: u32,
    ) TsbpdError!u64 {
        if (timeout_us == 0 or self.packets.items.len == 0) return 0;
        const head = self.packets.items[0];
        if (head.sequence == self.expected_sequence) return 0;
        const overdue_at = head.delivery_at_us +| timeout_us;
        if (now_us < overdue_at) return 0;
        const abandoned = self.pendingLossCount();
        _ = try self.dropThrough(previousSequence(head.sequence));
        self.gap_packets_abandoned += abandoned;
        return abandoned;
    }

    fn forwardFromExpected(self: *const Tsbpd, sequence: u32) u32 {
        const distance: u64 = if (sequence >= self.expected_sequence)
            @as(u64, sequence) - self.expected_sequence
        else
            srt.sequence_modulus - self.expected_sequence + sequence;
        return @intCast(distance % srt.sequence_modulus);
    }

    fn previousSequence(sequence: u32) u32 {
        return @intCast((@as(u64, sequence) + srt.sequence_modulus - 1) %
            srt.sequence_modulus);
    }

    fn canDeliver(self: *const Tsbpd, now_us: u64) bool {
        if (self.packets.items.len == 0) return false;
        return now_us >= self.packets.items[0].delivery_at_us;
    }

    const UnwrappedTimestamp = struct {
        relative_us: u64,
        monotonic_us: u64,
    };

    fn unwrapTimestamp(self: *Tsbpd, timestamp: u32, arrival_us: u64) UnwrappedTimestamp {
        if (!self.time_initialized) {
            self.time_initialized = true;
            self.previous_timestamp = timestamp;
            self.previous_unwrapped = timestamp;
            self.previous_timeline_us = arrival_us;
            return .{
                .relative_us = timestamp,
                .monotonic_us = arrival_us,
            };
        }
        const forward: u64 = if (timestamp >= self.previous_timestamp)
            @as(u64, timestamp) - self.previous_timestamp
        else
            timestamp_modulus - @as(u64, self.previous_timestamp) + timestamp;
        var unwrapped = self.previous_unwrapped;
        if (forward < timestamp_modulus / 2) {
            unwrapped += forward;
            self.previous_timeline_us += forward;
        } else {
            const backward = timestamp_modulus - forward;
            unwrapped -= backward;
            self.previous_timeline_us = self.previous_timeline_us -| backward;
        }
        self.previous_timestamp = timestamp;
        self.previous_unwrapped = unwrapped;
        return .{
            .relative_us = unwrapped,
            .monotonic_us = self.previous_timeline_us,
        };
    }
};

fn isBehind(first: u32, later: u32) bool {
    const distance = (later + srt.sequence_modulus - first) % srt.sequence_modulus;
    return distance != 0 and distance < sequence_half;
}

fn forwardSequenceDistance(first: u32, later: u32) u32 {
    const distance: u64 = if (later >= first)
        @as(u64, later) - first
    else
        srt.sequence_modulus - first + later;
    return @intCast(distance % srt.sequence_modulus);
}

fn isLate(delivery_at_us: u64, now_us: u64, tolerance_us: u32) bool {
    if (now_us <= delivery_at_us) return false;
    return now_us - delivery_at_us > tolerance_us;
}

fn mapAllocator(err: std.mem.Allocator.Error) TsbpdError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn makePacket(sequence: u32, timestamp: u32, payload: []const u8) srt.DataPacket {
    return .{
        .sequence = sequence,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = 1,
        .timestamp_microseconds = timestamp,
        .destination_socket_id = 0x5352_5401,
        .payload = payload,
    };
}

fn testConfig(initial_sequence: u32) Config {
    return .{
        .delivery_delay_us = 100,
        .late_tolerance_us = 50,
        .destination_socket_id = 0x5352_5401,
        .initial_sequence = initial_sequence,
        .maximum_packets = 8,
        .maximum_bytes = 64_000,
    };
}

test "TSBPD anchors the first packet to monotonic arrival time" {
    const allocator = std.testing.allocator;
    var queue = try Tsbpd.init(allocator, testConfig(100));
    defer queue.deinit();
    const packet = makePacket(100, 1_000, "media");
    try queue.push(&packet, 9_000_000_000);
    try std.testing.expectEqual(@as(u64, 9_000_000_100), queue.nextDueAt().?);
    try std.testing.expectEqual(@as(?u64, 9_000_000_100), queue.nextDeadlineAt(100));
    try std.testing.expect((try queue.popDue(9_000_000_099)) == null);

    var delivered = (try queue.popDue(9_000_000_100)).?;
    defer delivered.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 100), delivered.sequence);
    try std.testing.expectEqualStrings("media", delivered.wire);
    try std.testing.expectEqual(@as(u64, 1), queue.packets_delivered);
    try std.testing.expectEqual(@as(usize, 0), queue.queuedPackets());
    try std.testing.expectEqual(@as(?u64, null), queue.nextDueAt());
    try std.testing.expectEqual(@as(?u64, null), queue.nextDeadlineAt(100));
    try std.testing.expect((try queue.popDue(2_000)) == null);
}

test "TSBPD reorders out-of-order packets and preserves sequence delivery" {
    const allocator = std.testing.allocator;
    var queue = try Tsbpd.init(allocator, testConfig(100));
    defer queue.deinit();
    const second = makePacket(101, 1_100, "second");
    const first = makePacket(100, 1_000, "first");
    try queue.push(&second, 1_060);
    try std.testing.expectEqual(@as(u64, 1), queue.pendingLossCount());
    try queue.push(&first, 1_070);
    try std.testing.expectEqual(@as(u64, 0), queue.pendingLossCount());
    try std.testing.expectEqual(@as(usize, 2), queue.queuedPackets());

    var delivered = (try queue.popDue(2_100)).?;
    defer delivered.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 100), delivered.sequence);
    try std.testing.expectEqualStrings("first", delivered.wire);
    var next = (try queue.popDue(2_100)).?;
    defer next.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 101), next.sequence);
    try std.testing.expectEqualStrings("second", next.wire);
}

test "TSBPD explicit drop-through skips a lost packet and queued successor" {
    const allocator = std.testing.allocator;
    var queue = try Tsbpd.init(allocator, testConfig(100));
    defer queue.deinit();
    const second = makePacket(101, 1_000, "second");
    try queue.push(&second, 1_000);
    try std.testing.expectEqual(@as(u64, 1), queue.pendingLossCount());
    try std.testing.expectEqual(@as(usize, 0), try queue.dropThrough(100));
    try std.testing.expectEqual(@as(u32, 101), queue.expected_sequence);
    try std.testing.expectEqual(@as(usize, 1), queue.queuedPackets());

    var delivered = (try queue.popDue(1_100)).?;
    defer delivered.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 101), delivered.sequence);
}

test "TSBPD rejects late arrivals beyond configured tolerance" {
    const allocator = std.testing.allocator;
    var queue = try Tsbpd.init(allocator, testConfig(100));
    defer queue.deinit();
    const first = makePacket(100, 1_000, "first");
    try queue.push(&first, 1_000);
    const stale = makePacket(101, 0, "stale");
    try std.testing.expectError(error.PacketTooLate, queue.push(&stale, 5_000));
    try std.testing.expectEqual(@as(u64, 1), queue.packets_late_dropped);
}

test "TSBPD abandons an overdue head gap and resumes queued packets" {
    const allocator = std.testing.allocator;
    var queue = try Tsbpd.init(allocator, testConfig(100));
    defer queue.deinit();
    const later = makePacket(101, 1_000, "later");
    try queue.push(&later, 1_000);
    try std.testing.expectEqual(@as(?u64, 1_200), queue.nextDeadlineAt(100));
    try std.testing.expectEqual(@as(?u64, null), queue.nextDeadlineAt(0));

    try std.testing.expect((try queue.popDue(1_099)) == null);
    try std.testing.expectEqual(@as(u64, 1), queue.pendingLossCount());
    try std.testing.expectEqual(@as(u64, 0), try queue.abandonHeadGap(1_199, 100));
    try std.testing.expectEqual(@as(u64, 1), try queue.abandonHeadGap(1_200, 100));
    try std.testing.expectEqual(@as(u64, 1), queue.gap_packets_abandoned);
    try std.testing.expectEqual(@as(u32, 101), queue.expected_sequence);
    try std.testing.expectEqual(@as(u64, 0), queue.pendingLossCount());

    var delivered = (try queue.popDue(1_200)).?;
    defer delivered.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 101), delivered.sequence);
    try std.testing.expectEqualStrings("later", delivered.wire);
}

test "TSBPD unwraps timestamps across the 32-bit boundary" {
    const allocator = std.testing.allocator;
    var queue = try Tsbpd.init(allocator, testConfig(0x7fff_fffe));
    defer queue.deinit();
    const first = makePacket(0x7fff_fffe, 0xffff_ff00, "before");
    const second = makePacket(0x7fff_ffff, 0, "wrap");
    _ = try queue.push(&first, 0xffff_ff00);
    _ = try queue.push(&second, 100);
    var before = (try queue.popDue(0xffff_ff00 + 100)).?;
    defer before.deinit(allocator);
    try std.testing.expectEqualStrings("before", before.wire);
    try std.testing.expectEqual(
        @as(u64, 0xffff_ff00),
        before.timestamp_unwrapped_microseconds,
    );
    var after = (try queue.popDue(0xffff_ff00 + 600)).?;
    defer after.deinit(allocator);
    try std.testing.expectEqualStrings("wrap", after.wire);
    try std.testing.expectEqual(
        @as(u64, 0x1_0000_0000),
        after.timestamp_unwrapped_microseconds,
    );
}
