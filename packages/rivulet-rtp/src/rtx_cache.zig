//! Bounded, time-aware RTP retransmission cache with caller-injected time.

const std = @import("std");

pub const max_entries: usize = 256;

pub const Error = error{
    InvalidConfig,
    PacketTooLarge,
    OutOfMemory,
};

pub const Config = struct {
    max_packets: usize = 128,
    max_bytes: usize = 256 * 1024,
    max_age_us: u64 = 2_000_000,
    max_packet_bytes: usize = 2_048,

    pub fn validate(self: *const Config) Error!void {
        if (self.max_packets == 0 or self.max_packets > max_entries) {
            return error.InvalidConfig;
        }
        if (self.max_bytes == 0 or self.max_packet_bytes == 0 or
            self.max_packet_bytes > self.max_bytes)
        {
            return error.InvalidConfig;
        }
        if (self.max_age_us == 0) return error.InvalidConfig;
    }
};

pub const Snapshot = struct {
    entries: usize,
    bytes: usize,
    inserted: u64,
    replaced: u64,
    evicted: u64,
    expired: u64,
    removed: u64,
    hits: u64,
    misses: u64,
};

const Entry = struct {
    ssrc: u32,
    sequence: u16,
    stored_at_us: u64,
    serial: u64,
    wire: []u8,
};

/// Owns bounded packet copies without owning a media queue. All timestamps are
/// injected by the caller.
pub const Cache = struct {
    allocator: std.mem.Allocator,
    config: Config,
    entries: [max_entries]?Entry = @splat(null),
    used_bytes: usize = 0,
    count: usize = 0,
    next_serial: u64 = 0,
    inserted: u64 = 0,
    replaced: u64 = 0,
    evicted: u64 = 0,
    expired: u64 = 0,
    removed: u64 = 0,
    hits: u64 = 0,
    misses: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, config: Config) Error!Cache {
        try config.validate();
        return .{
            .allocator = allocator,
            .config = config,
        };
    }

    pub fn deinit(self: *Cache) void {
        for (&self.entries) |*slot| {
            if (slot.*) |entry| self.allocator.free(entry.wire);
            slot.* = null;
        }
        self.used_bytes = 0;
        self.count = 0;
    }

    pub fn clear(self: *Cache) void {
        for (&self.entries) |*slot| {
            if (slot.*) |entry| self.allocator.free(entry.wire);
            slot.* = null;
        }
        self.used_bytes = 0;
        self.count = 0;
    }

    pub fn reset(self: *Cache) void {
        self.clear();
        self.next_serial = 0;
        self.inserted = 0;
        self.replaced = 0;
        self.evicted = 0;
        self.expired = 0;
        self.removed = 0;
        self.hits = 0;
        self.misses = 0;
    }

    pub fn put(
        self: *Cache,
        ssrc: u32,
        sequence: u16,
        wire: []const u8,
        now_us: u64,
    ) Error!void {
        if (wire.len > self.config.max_packet_bytes) {
            return error.PacketTooLarge;
        }
        _ = self.evictExpired(now_us);

        if (self.findIndex(ssrc, sequence)) |index| {
            const entry = &self.entries[index].?;
            const owned = self.allocator.dupe(u8, wire) catch {
                return error.OutOfMemory;
            };
            self.used_bytes -= entry.wire.len;
            self.allocator.free(entry.wire);
            entry.wire = owned;
            entry.stored_at_us = now_us;
            entry.serial = self.next_serial;
            self.next_serial +%= 1;
            self.used_bytes += owned.len;
            self.replaced +|= 1;
            while (self.used_bytes > self.config.max_bytes) {
                if (!self.evictOldestExcept(ssrc, sequence)) break;
            }
            return;
        }

        const owned = self.allocator.dupe(u8, wire) catch {
            return error.OutOfMemory;
        };
        errdefer self.allocator.free(owned);
        while (self.count >= self.config.max_packets or
            owned.len > self.config.max_bytes -| self.used_bytes)
        {
            if (!self.evictOldest()) return error.PacketTooLarge;
        }
        const slot_index = self.emptySlot() orelse return error.PacketTooLarge;
        self.entries[slot_index] = .{
            .ssrc = ssrc,
            .sequence = sequence,
            .stored_at_us = now_us,
            .serial = self.next_serial,
            .wire = owned,
        };
        self.next_serial +%= 1;
        self.count += 1;
        self.used_bytes += owned.len;
        self.inserted +|= 1;
    }

    /// Returns a borrowed packet slice valid until the next mutating cache
    /// operation or `deinit`.
    pub fn get(
        self: *Cache,
        ssrc: u32,
        sequence: u16,
        now_us: u64,
    ) ?[]const u8 {
        const index = self.findIndex(ssrc, sequence) orelse {
            self.misses +|= 1;
            return null;
        };
        const entry = &self.entries[index].?;
        if (now_us -| entry.stored_at_us > self.config.max_age_us) {
            self.freeSlot(index);
            self.expired +|= 1;
            self.misses +|= 1;
            return null;
        }
        self.hits +|= 1;
        return entry.wire;
    }

    pub fn evictExpired(self: *Cache, now_us: u64) usize {
        var removed_count: usize = 0;
        for (&self.entries, 0..) |*slot, index| {
            const entry = slot.* orelse continue;
            if (now_us -| entry.stored_at_us <= self.config.max_age_us) continue;
            self.freeSlot(index);
            self.expired +|= 1;
            removed_count += 1;
        }
        return removed_count;
    }

    pub fn remove(self: *Cache, ssrc: u32, sequence: u16) bool {
        const index = self.findIndex(ssrc, sequence) orelse return false;
        self.freeSlot(index);
        self.removed +|= 1;
        return true;
    }

    pub fn removeSsrc(self: *Cache, ssrc: u32) usize {
        var removed_count: usize = 0;
        for (self.entries, 0..) |entry, index| {
            if (entry == null or entry.?.ssrc != ssrc) continue;
            self.freeSlot(index);
            self.removed +|= 1;
            removed_count += 1;
        }
        return removed_count;
    }

    pub fn snapshot(self: *const Cache) Snapshot {
        return .{
            .entries = self.count,
            .bytes = self.used_bytes,
            .inserted = self.inserted,
            .replaced = self.replaced,
            .evicted = self.evicted,
            .expired = self.expired,
            .removed = self.removed,
            .hits = self.hits,
            .misses = self.misses,
        };
    }

    fn findIndex(self: *const Cache, ssrc: u32, sequence: u16) ?usize {
        for (&self.entries, 0..) |*slot, index| {
            if (slot.*) |*entry| {
                if (entry.ssrc == ssrc and entry.sequence == sequence) {
                    return index;
                }
            }
        }
        return null;
    }

    fn emptySlot(self: *const Cache) ?usize {
        for (self.entries, 0..) |entry, index| {
            if (entry == null) return index;
        }
        return null;
    }

    fn evictOldest(self: *Cache) bool {
        return self.evictOldestExcept(null, null);
    }

    fn evictOldestExcept(
        self: *Cache,
        excluded_ssrc: ?u32,
        excluded_sequence: ?u16,
    ) bool {
        var oldest_index: ?usize = null;
        var oldest_serial: u64 = std.math.maxInt(u64);
        for (self.entries, 0..) |entry, index| {
            const candidate = entry orelse continue;
            if (excluded_ssrc) |ssrc| {
                if (candidate.ssrc == ssrc and
                    candidate.sequence == excluded_sequence.?)
                {
                    continue;
                }
            }
            if (oldest_index == null or candidate.serial < oldest_serial) {
                oldest_index = index;
                oldest_serial = candidate.serial;
            }
        }
        const index = oldest_index orelse return false;
        self.freeSlot(index);
        self.evicted +|= 1;
        return true;
    }

    fn freeSlot(self: *Cache, index: usize) void {
        const entry = self.entries[index] orelse return;
        self.used_bytes -= entry.wire.len;
        self.count -= 1;
        self.allocator.free(entry.wire);
        self.entries[index] = null;
    }
};

test "RTX cache stores, expires, replaces and evicts bounded entries" {
    const allocator = std.testing.allocator;
    var cache = try Cache.init(allocator, .{
        .max_packets = 2,
        .max_bytes = 64,
        .max_age_us = 100,
        .max_packet_bytes = 32,
    });
    defer cache.deinit();

    try cache.put(1, 10, "abc", 1_000);
    try std.testing.expectEqualStrings("abc", cache.get(1, 10, 1_050).?);
    try std.testing.expect(cache.get(1, 10, 1_101) == null);
    try cache.put(1, 11, "def", 1_102);
    try cache.put(1, 12, "ghi", 1_103);
    try cache.put(1, 13, "jkl", 1_104);
    try std.testing.expect(cache.get(1, 11, 1_105) == null);
    try std.testing.expectEqualStrings("ghi", cache.get(1, 12, 1_105).?);
    try std.testing.expectEqualStrings("jkl", cache.get(1, 13, 1_105).?);

    try cache.put(1, 12, "wxyz", 1_106);
    try std.testing.expectEqualStrings("wxyz", cache.get(1, 12, 1_107).?);
    const snapshot = cache.snapshot();
    try std.testing.expectEqual(@as(usize, 2), snapshot.entries);
    try std.testing.expectEqual(@as(u64, 4), snapshot.inserted);
    try std.testing.expectEqual(@as(u64, 1), snapshot.replaced);
    try std.testing.expectEqual(@as(u64, 1), snapshot.evicted);
    try std.testing.expectEqual(@as(u64, 1), snapshot.expired);
    try std.testing.expectEqual(@as(u64, 4), snapshot.hits);
}

test "RTX cache enforces byte limits and per-SSRC removal" {
    const allocator = std.testing.allocator;
    var cache = try Cache.init(allocator, .{
        .max_packets = 8,
        .max_bytes = 8,
        .max_age_us = 1_000,
        .max_packet_bytes = 8,
    });
    defer cache.deinit();

    try cache.put(1, 1, "1234", 0);
    try cache.put(1, 2, "5678", 0);
    try cache.put(2, 3, "ab", 0);
    try std.testing.expect(cache.get(1, 1, 10) == null);
    try std.testing.expectEqualStrings("5678", cache.get(1, 2, 10).?);
    try std.testing.expectEqualStrings("ab", cache.get(2, 3, 10).?);

    try std.testing.expectError(error.PacketTooLarge, cache.put(1, 4, "123456789", 0));
    try std.testing.expectEqual(@as(usize, 1), cache.removeSsrc(1));
    try std.testing.expect(cache.get(1, 2, 10) == null);
    try std.testing.expectEqualStrings("ab", cache.get(2, 3, 10).?);
    try std.testing.expect(cache.remove(2, 3));
    try std.testing.expect(!cache.remove(2, 3));
    try std.testing.expectEqual(@as(usize, 0), cache.evictExpired(1_001));

    try std.testing.expectError(error.InvalidConfig, Cache.init(allocator, .{
        .max_packets = 0,
    }));
    try std.testing.expectError(error.InvalidConfig, Cache.init(allocator, .{
        .max_bytes = 8,
        .max_packet_bytes = 9,
    }));
}
