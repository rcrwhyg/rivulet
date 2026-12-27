const std = @import("std");
const NetError = @import("errors.zig").NetError;

pub const Nanoseconds = u64;
pub const TimerCallback = *const fn (context: ?*anyopaque, now: Nanoseconds) void;

/// Mutable timer ownership belongs to the event loop. `Timer` is only an
/// opaque handle; cancellation is idempotent.
pub const Timer = struct {
    state: *TimerState,
};

pub const TimerState = struct {
    id: u64,
    active: bool,
};

/// Backend-neutral event-loop handle. Library code should accept this value;
/// applications select the concrete backend (mock or a platform/std backend).
pub const Loop = struct {
    pointer: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        now: *const fn (*anyopaque) Nanoseconds,
        schedule: *const fn (*anyopaque, Nanoseconds, TimerCallback, ?*anyopaque) std.mem.Allocator.Error!Timer,
        cancel: *const fn (*anyopaque, Timer) bool,
        runUntilIdle: *const fn (*anyopaque) usize,
        requestStop: *const fn (*anyopaque) void,
        isStopRequested: *const fn (*anyopaque) bool,
    };

    pub fn now(self: Loop) Nanoseconds {
        return self.vtable.now(self.pointer);
    }

    pub fn schedule(self: Loop, delay_ns: Nanoseconds, callback: TimerCallback, context: ?*anyopaque) std.mem.Allocator.Error!Timer {
        return self.vtable.schedule(self.pointer, delay_ns, callback, context);
    }

    pub fn cancel(self: Loop, timer: Timer) bool {
        return self.vtable.cancel(self.pointer, timer);
    }

    pub fn runUntilIdle(self: Loop) usize {
        return self.vtable.runUntilIdle(self.pointer);
    }

    pub fn requestStop(self: Loop) void {
        self.vtable.requestStop(self.pointer);
    }

    pub fn isStopRequested(self: Loop) bool {
        return self.vtable.isStopRequested(self.pointer);
    }
};

/// An absolute deadline expressed on the event loop's monotonic timeline.
pub const Deadline = struct {
    expires_at_ns: Nanoseconds,

    pub fn after(now: Nanoseconds, delay_ns: Nanoseconds) Deadline {
        return .{ .expires_at_ns = saturatedAdd(now, delay_ns) };
    }

    pub fn isExpired(self: Deadline, now: Nanoseconds) bool {
        return now >= self.expires_at_ns;
    }

    pub fn remaining(self: Deadline, now: Nanoseconds) Nanoseconds {
        return if (now >= self.expires_at_ns) 0 else self.expires_at_ns - now;
    }
};

/// The transport-independent policy used by bounded queues and writers.
pub const BackpressurePolicy = struct {
    high_watermark: usize,
    low_watermark: usize,
    drop_oldest: bool = false,

    pub fn init(high_watermark: usize, low_watermark: usize) BackpressurePolicy {
        std.debug.assert(high_watermark != 0);
        std.debug.assert(low_watermark <= high_watermark);
        return .{ .high_watermark = high_watermark, .low_watermark = low_watermark };
    }

    pub fn shouldDrop(self: BackpressurePolicy, queued: usize) bool {
        return queued >= self.high_watermark and self.drop_oldest;
    }

    pub fn shouldBlock(self: BackpressurePolicy, queued: usize) bool {
        return queued >= self.high_watermark and !self.drop_oldest;
    }

    pub fn shouldResume(self: BackpressurePolicy, queued: usize) bool {
        return queued <= self.low_watermark;
    }
};

const HeapEntry = struct {
    expires_at_ns: Nanoseconds,
    id: u64,
    state: *TimerState,
    callback: TimerCallback,
    context: ?*anyopaque,
};

/// Minimal deadline-ordered timer list. A platform backend can retain this API
/// while replacing the storage and wake-up implementation.
pub const TimerSet = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayListUnmanaged(HeapEntry) = .empty,
    states: std.ArrayListUnmanaged(*TimerState) = .empty,
    next_timer_id: u64 = 1,

    pub fn init(allocator: std.mem.Allocator) TimerSet {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *TimerSet) void {
        for (self.states.items) |state| self.allocator.destroy(state);
        self.states.deinit(self.allocator);
        self.entries.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn schedule(self: *TimerSet, now: Nanoseconds, delay_ns: Nanoseconds, callback: TimerCallback, context: ?*anyopaque) std.mem.Allocator.Error!Timer {
        const state = try self.allocator.create(TimerState);
        state.* = .{ .id = self.next_timer_id, .active = true };
        self.next_timer_id += 1;
        try self.states.append(self.allocator, state);
        try self.entries.append(self.allocator, .{
            .expires_at_ns = saturatedAdd(now, delay_ns),
            .id = state.id,
            .state = state,
            .callback = callback,
            .context = context,
        });
        self.siftUp(self.entries.items.len - 1);
        return .{ .state = state };
    }

    pub fn cancel(self: *TimerSet, timer: Timer) bool {
        _ = self;
        // Ownership of timer states is still held by the heap entry. A final
        // callback must not observe this cancellation until its deadline.
        const was_active = timer.state.active;
        timer.state.active = false;
        return was_active;
    }

    pub fn nextDeadline(self: *const TimerSet) ?Nanoseconds {
        return if (self.entries.items.len == 0) null else self.entries.items[0].expires_at_ns;
    }

    pub fn pendingCount(self: *const TimerSet) usize {
        return self.entries.items.len;
    }

    pub fn popDue(self: *TimerSet, now: Nanoseconds) ?HeapEntry {
        while (self.entries.items.len != 0 and self.entries.items[0].expires_at_ns <= now) {
            const entry = self.removeMin();
            const active = entry.state.active;
            entry.state.active = false;
            if (active) return entry;
        }
        return null;
    }
    fn removeMin(self: *TimerSet) HeapEntry {
        const first = self.entries.items[0];
        const last = self.entries.pop().?;
        if (self.entries.items.len != 0) {
            self.entries.items[0] = last;
            self.siftDown(0);
        }
        return first;
    }

    fn siftUp(self: *TimerSet, start_index: usize) void {
        var child = start_index;
        while (child != 0) {
            const parent = (child - 1) / 2;
            if (self.entries.items[parent].expires_at_ns <= self.entries.items[child].expires_at_ns) break;
            std.mem.swap(HeapEntry, &self.entries.items[parent], &self.entries.items[child]);
            child = parent;
        }
    }

    fn siftDown(self: *TimerSet, start_index: usize) void {
        var parent = start_index;
        const len = self.entries.items.len;
        while (true) {
            const left = parent * 2 + 1;
            const right = left + 1;
            var selected = parent;
            if (left < len and self.entries.items[left].expires_at_ns < self.entries.items[selected].expires_at_ns) selected = left;
            if (right < len and self.entries.items[right].expires_at_ns < self.entries.items[selected].expires_at_ns) selected = right;
            if (selected == parent) break;
            std.mem.swap(HeapEntry, &self.entries.items[parent], &self.entries.items[selected]);
            parent = selected;
        }
    }
};

fn saturatedAdd(left: Nanoseconds, right: Nanoseconds) Nanoseconds {
    return std.math.add(Nanoseconds, left, right) catch std.math.maxInt(Nanoseconds);
}

test "deadline arithmetic and backpressure transitions" {
    const deadline = Deadline.after(10, 5);
    try std.testing.expectEqual(@as(Nanoseconds, 15), deadline.expires_at_ns);
    try std.testing.expect(!deadline.isExpired(14));
    try std.testing.expect(deadline.isExpired(15));
    try std.testing.expectEqual(@as(Nanoseconds, 1), deadline.remaining(14));

    const blocking = BackpressurePolicy.init(10, 4);
    try std.testing.expect(blocking.shouldBlock(10));
    try std.testing.expect(!blocking.shouldDrop(10));
    try std.testing.expect(blocking.shouldResume(4));
    try std.testing.expect(!blocking.shouldResume(5));

    const with_drop = BackpressurePolicy{ .high_watermark = 10, .low_watermark = 4, .drop_oldest = true };
    try std.testing.expect(with_drop.shouldDrop(10));
    try std.testing.expect(!with_drop.shouldBlock(10));
}

test "timer set preserves deadline order and cancellation" {
    var timers = TimerSet.init(std.testing.allocator);
    defer timers.deinit();

    const Callback = struct {
        fn call(_: ?*anyopaque, _: Nanoseconds) void {}
    };
    const timer_c = try timers.schedule(100, 30, Callback.call, null);
    const timer_a = try timers.schedule(100, 5, Callback.call, null);
    const timer_b = try timers.schedule(100, 20, Callback.call, null);
    try std.testing.expectEqual(@as(usize, 3), timers.pendingCount());
    try std.testing.expectEqual(@as(?Nanoseconds, 105), timers.nextDeadline());
    try std.testing.expect(timers.cancel(timer_b));
    try std.testing.expect(!timers.cancel(timer_b));

    const first = timers.popDue(105).?;
    try std.testing.expectEqual(@as(Nanoseconds, 105), first.expires_at_ns);
    try std.testing.expectEqual(@as(?HeapEntry, null), timers.popDue(119));
    const second = timers.popDue(200).?;
    try std.testing.expectEqual(@as(Nanoseconds, 130), second.expires_at_ns);
    try std.testing.expectEqual(@as(usize, 0), timers.pendingCount());
    try std.testing.expect(!timers.cancel(timer_a));
    _ = timer_c;
}
