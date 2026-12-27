const std = @import("std");
const loop_mod = @import("loop.zig");
const Loop = loop_mod.Loop;
const Timer = loop_mod.Timer;
const TimerCallback = loop_mod.TimerCallback;
const TimerSet = loop_mod.TimerSet;
const Nanoseconds = loop_mod.Nanoseconds;

/// Deterministic loop for protocol and lifecycle tests. Time only advances at
/// the head of the timer queue; therefore tests have no real sleeps and no
/// platform scheduling flakes.
pub const MockLoop = struct {
    allocator: std.mem.Allocator,
    timers: TimerSet,
    now_ns: Nanoseconds = 0,
    stop_requested: bool = false,

    pub fn init(allocator: std.mem.Allocator) MockLoop {
        return .{ .allocator = allocator, .timers = TimerSet.init(allocator) };
    }

    pub fn deinit(self: *MockLoop) void {
        self.timers.deinit();
        self.* = undefined;
    }

    pub fn advance(self: *MockLoop, delta_ns: Nanoseconds) void {
        self.now_ns = std.math.add(Nanoseconds, self.now_ns, delta_ns) catch
            std.math.maxInt(Nanoseconds);
    }

    pub fn requestStop(self: *MockLoop) void {
        self.stop_requested = true;
    }

    pub fn asLoop(self: *MockLoop) Loop {
        return .{ .pointer = self, .vtable = &vtable };
    }

    const vtable = Loop.VTable{
        .now = nowImpl,
        .schedule = scheduleImpl,
        .cancel = cancelImpl,
        .runUntilIdle = runUntilIdleImpl,
        .requestStop = requestStopImpl,
        .isStopRequested = isStopRequestedImpl,
    };

    fn nowImpl(pointer: *anyopaque) Nanoseconds {
        const self: *MockLoop = @ptrCast(@alignCast(pointer));
        return self.now_ns;
    }

    fn scheduleImpl(pointer: *anyopaque, delay_ns: Nanoseconds, callback: TimerCallback, context: ?*anyopaque) std.mem.Allocator.Error!Timer {
        const self: *MockLoop = @ptrCast(@alignCast(pointer));
        return self.timers.schedule(self.now_ns, delay_ns, callback, context);
    }

    fn cancelImpl(pointer: *anyopaque, timer: Timer) bool {
        const self: *MockLoop = @ptrCast(@alignCast(pointer));
        return self.timers.cancel(timer);
    }

    fn runUntilIdleImpl(pointer: *anyopaque) usize {
        const self: *MockLoop = @ptrCast(@alignCast(pointer));
        var executed: usize = 0;
        while (self.timers.nextDeadline()) |deadline| {
            self.now_ns = deadline;
            if (self.timers.popDue(deadline)) |entry| {
                entry.callback(entry.context, deadline);
                executed += 1;
            }
            if (self.stop_requested) break;
        }
        return executed;
    }

    fn requestStopImpl(pointer: *anyopaque) void {
        const self: *MockLoop = @ptrCast(@alignCast(pointer));
        self.stop_requested = true;
    }

    fn isStopRequestedImpl(pointer: *anyopaque) bool {
        const self: *MockLoop = @ptrCast(@alignCast(pointer));
        return self.stop_requested;
    }
};

const Recorder = struct {
    loop: *MockLoop,
    values: [8]u8 = @splat(0),
    length: usize = 0,

    fn record(context: ?*anyopaque, now: Nanoseconds) void {
        const self: *Recorder = @ptrCast(@alignCast(context.?));
        self.values[self.length] = @intCast(now);
        self.length += 1;
        if (self.length == 2) self.loop.requestStop();
    }
};

test "mock loop executes due timers and exposes stop semantics" {
    var loop = MockLoop.init(std.testing.allocator);
    defer loop.deinit();
    var recorder: Recorder = .{ .loop = &loop };

    const cancelled = try loop.asLoop().schedule(30, Recorder.record, &recorder);
    try std.testing.expect(loop.asLoop().cancel(cancelled));
    _ = try loop.asLoop().schedule(10, Recorder.record, &recorder);
    _ = try loop.asLoop().schedule(20, Recorder.record, &recorder);
    try std.testing.expectEqual(@as(usize, 2), loop.asLoop().runUntilIdle());
    try std.testing.expect(loop.asLoop().isStopRequested());
    try std.testing.expectEqual(@as(Nanoseconds, 20), loop.now_ns);
    try std.testing.expectEqual(@as(usize, 2), recorder.length);
    try std.testing.expectEqual(@as(u8, 10), recorder.values[0]);
    try std.testing.expectEqual(@as(u8, 20), recorder.values[1]);
}
