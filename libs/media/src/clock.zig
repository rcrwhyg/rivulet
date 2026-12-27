const std = @import("std");
const core = @import("rivulet-core");
const NetError = core.Error;

/// A timestamp on one track timeline. Ticks are integral and clock_rate is
/// explicit; conversion to wallclock nanoseconds is saturating and exact
/// within integer division.
pub const Timestamp = struct {
    ticks: u64,
    clock_rate: u32,

    pub fn toNanoseconds(self: Timestamp) u64 {
        if (self.clock_rate == 0) return 0;
        const seconds = self.ticks / self.clock_rate;
        const remainder = self.ticks % self.clock_rate;
        const second_ns = std.math.mul(u64, seconds, std.time.ns_per_s) catch
            return std.math.maxInt(u64);
        const fraction_ns = (remainder * std.time.ns_per_s) / self.clock_rate;
        return std.math.add(u64, second_ns, fraction_ns) catch std.math.maxInt(u64);
    }

    pub fn durationTo(self: Timestamp, other: Timestamp) u64 {
        std.debug.assert(self.clock_rate == other.clock_rate);
        return other.ticks -| self.ticks;
    }
};

/// Maps a monotonic media timeline to a wallclock origin and detects
/// backwards/discontinuous updates. It does not smooth or rewrite timestamps;
/// protocol adapters can add jitter buffers above it.
pub const MediaClock = struct {
    timescale: u32,
    wallclock_origin_ns: u64,
    presentation_origin_ticks: u64 = 0,
    latest_presentation_ticks: ?u64 = null,
    discontinuities: u64 = 0,
    paused_at_ticks: ?u64 = null,

    pub fn init(timescale: u32, wallclock_origin_ns: u64) MediaClock {
        std.debug.assert(timescale != 0);
        return .{
            .timescale = timescale,
            .wallclock_origin_ns = wallclock_origin_ns,
        };
    }

    pub fn wallclockFor(self: *const MediaClock, ticks: u64) u64 {
        const timestamp = Timestamp{ .ticks = ticks -| self.presentation_origin_ticks, .clock_rate = self.timescale };
        const relative_ns = timestamp.toNanoseconds();
        return std.math.add(u64, self.wallclock_origin_ns, relative_ns) catch
            std.math.maxInt(u64);
    }

    pub fn observe(self: *MediaClock, ticks: u64, wallclock_ns: u64) NetError!void {
        if (self.paused_at_ticks != null) return error.InvalidState;
        if (self.latest_presentation_ticks) |latest| {
            if (ticks < latest) {
                self.discontinuities += 1;
                return error.Discontinuity;
            }
        }
        // A wallclock more than 50 milliseconds behind the media mapping is a
        // discontinuity, not silently corrected jitter.
        const mapped = self.wallclockFor(ticks);
        if (mapped > wallclock_ns and mapped - wallclock_ns > 50 * std.time.ns_per_ms) {
            self.discontinuities += 1;
            return error.Discontinuity;
        }
        self.latest_presentation_ticks = ticks;
    }

    pub fn pause(self: *MediaClock, ticks: u64) NetError!void {
        if (self.paused_at_ticks != null) return error.InvalidState;
        if (self.latest_presentation_ticks) |latest| {
            if (ticks < latest) return error.Discontinuity;
        }
        self.paused_at_ticks = ticks;
    }

    pub fn resumeAt(self: *MediaClock, new_origin_ticks: u64, wallclock_ns: u64) void {
        _ = self.paused_at_ticks orelse return;
        self.presentation_origin_ticks = new_origin_ticks;
        self.wallclock_origin_ns = wallclock_ns;
        self.latest_presentation_ticks = new_origin_ticks;
        self.paused_at_ticks = null;
    }

    pub fn markDiscontinuity(self: *MediaClock, new_origin_ticks: u64, wallclock_ns: u64) void {
        self.discontinuities += 1;
        self.presentation_origin_ticks = new_origin_ticks;
        self.wallclock_origin_ns = wallclock_ns;
        self.latest_presentation_ticks = new_origin_ticks;
        self.paused_at_ticks = null;
    }
};

test "timestamp conversion is timescale aware" {
    const timestamp = Timestamp{ .ticks = 90_000, .clock_rate = 90_000 };
    try std.testing.expectEqual(@as(u64, std.time.ns_per_s), timestamp.toNanoseconds());
    const fraction = Timestamp{ .ticks = 48_000, .clock_rate = 48_000 };
    try std.testing.expectEqual(@as(u64, std.time.ns_per_s), fraction.toNanoseconds());
    try std.testing.expectEqual(@as(u64, std.time.ns_per_s / 2), (Timestamp{ .ticks = 45_000, .clock_rate = 90_000 }).toNanoseconds());
}

test "media clock detects backwards timestamps and resumes explicitly" {
    var clock = MediaClock.init(90_000, 1_000);
    try clock.observe(90_000, 1_000 + std.time.ns_per_s);
    try std.testing.expectError(error.Discontinuity, clock.observe(89_999, 2_000));
    try std.testing.expectEqual(@as(u64, 1), clock.discontinuities);
    clock.markDiscontinuity(180_000, 3_000);
    try clock.observe(270_000, 3_000 + std.time.ns_per_s);
    try std.testing.expectEqual(@as(u64, 2), clock.discontinuities);
    try clock.pause(270_000);
    clock.resumeAt(360_000, 10_000);
    try std.testing.expectEqual(@as(u64, 10_000 + std.time.ns_per_s), clock.wallclockFor(450_000));
}
