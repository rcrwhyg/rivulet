const std = @import("std");

pub const max_entries = 256;

pub const Config = struct {
    suppress_interval_us: u64 = 20_000,
};

pub const Entry = struct {
    media_ssrc: u32,
    sequence: u16,
    requested_at_us: u64,
};

pub const Suppressor = struct {
    config: Config,
    entries: [max_entries]?Entry = @splat(null),
    next_slot: usize = 0,
    suppressed: u64 = 0,

    pub fn init(config: Config) Suppressor {
        return .{ .config = config };
    }

    pub fn isSuppressed(self: *Suppressor, media_ssrc: u32, sequence: u16, now_us: u64) bool {
        for (&self.entries) |*slot| {
            const entry = slot.* orelse continue;
            if (entry.media_ssrc != media_ssrc or entry.sequence != sequence) continue;
            if (now_us -| entry.requested_at_us < self.config.suppress_interval_us) {
                self.suppressed += 1;
                return true;
            }
            slot.* = null;
            return false;
        }
        return false;
    }

    pub fn mark(self: *Suppressor, media_ssrc: u32, sequence: u16, now_us: u64) void {
        for (&self.entries) |*slot| {
            const entry = slot.* orelse continue;
            if (entry.media_ssrc == media_ssrc and entry.sequence == sequence) {
                slot.* = .{
                    .media_ssrc = media_ssrc,
                    .sequence = sequence,
                    .requested_at_us = now_us,
                };
                return;
            }
        }
        self.entries[self.next_slot] = .{
            .media_ssrc = media_ssrc,
            .sequence = sequence,
            .requested_at_us = now_us,
        };
        self.next_slot = (self.next_slot + 1) % max_entries;
    }
};

test "RTX request suppression is bounded and time-based" {
    var suppressor = Suppressor.init(.{ .suppress_interval_us = 100 });
    try std.testing.expect(!suppressor.isSuppressed(1, 10, 0));
    suppressor.mark(1, 10, 0);
    try std.testing.expect(suppressor.isSuppressed(1, 10, 99));
    try std.testing.expect(!suppressor.isSuppressed(1, 10, 100));
    suppressor.mark(1, 10, 100);
    try std.testing.expect(suppressor.isSuppressed(1, 10, 150));
    try std.testing.expectEqual(@as(u64, 2), suppressor.suppressed);
}

test "RTX suppressor evicts entries under pressure" {
    var suppressor = Suppressor.init(.{ .suppress_interval_us = 1_000 });
    for (0..max_entries + 1) |index| {
        suppressor.mark(1, @intCast(index), 0);
    }
    try std.testing.expect(!suppressor.isSuppressed(1, 0, 10));
    try std.testing.expect(suppressor.isSuppressed(1, 1, 10));
}
