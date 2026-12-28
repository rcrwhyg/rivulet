const std = @import("std");

pub fn readMonotonicNs(io: std.Io) u64 {
    const nanoseconds = std.Io.Clock.awake.now(io).nanoseconds;
    if (nanoseconds <= 0) return 0;
    return @intCast(@min(nanoseconds, @as(i96, std.math.maxInt(u64))));
}

pub fn earliestDeadline(a: ?u64, b: ?u64) ?u64 {
    if (a == null) return b;
    if (b == null) return a;
    return @min(a.?, b.?);
}

pub fn boundedPollTimeoutMs(
    deadline_ns: ?u64,
    now_ns: u64,
    maximum_ms: i32,
) i32 {
    if (deadline_ns == null or maximum_ms <= 0) return maximum_ms;
    const deadline = deadline_ns.?;
    if (deadline <= now_ns) return 0;
    const delta_ns = deadline - now_ns;
    const delta_ms = @divCeil(delta_ns, std.time.ns_per_ms);
    return @intCast(@min(@as(u64, @intCast(maximum_ms)), delta_ms));
}

test "bounded poll timeout follows SRT timer deadlines" {
    const now_ns: u64 = 1_000_000;
    try std.testing.expectEqual(@as(i32, 250), boundedPollTimeoutMs(null, now_ns, 250));
    try std.testing.expectEqual(@as(i32, 0), boundedPollTimeoutMs(now_ns - 1, now_ns, 250));
    try std.testing.expectEqual(@as(i32, 0), boundedPollTimeoutMs(now_ns, now_ns, 250));
    try std.testing.expectEqual(@as(i32, 1), boundedPollTimeoutMs(now_ns + 1, now_ns, 250));
    try std.testing.expectEqual(
        @as(i32, 10),
        boundedPollTimeoutMs(now_ns + 10 * std.time.ns_per_ms, now_ns, 250),
    );
    try std.testing.expectEqual(
        @as(i32, 250),
        boundedPollTimeoutMs(now_ns + 500 * std.time.ns_per_ms, now_ns, 250),
    );
}
