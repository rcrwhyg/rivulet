const std = @import("std");
const rivulet_config = @import("rivulet-config");
const rivulet_observability = @import("rivulet-observability");
const clock = @import("clock.zig");

const readMonotonicNs = clock.readMonotonicNs;

const CapacityState = enum(u8) {
    ok = 0,
    warning = 1,
    critical = 2,
};

fn evaluateCapacityState(
    snapshot_count: usize,
    maximum_snapshots: usize,
    encoded_bytes: usize,
    maximum_file_bytes: usize,
    warning_percent: u8,
    critical_percent: u8,
) CapacityState {
    std.debug.assert(maximum_snapshots > 0);
    std.debug.assert(maximum_file_bytes > 0);
    if (capacityExceeds(
        snapshot_count,
        maximum_snapshots,
        critical_percent,
    ) or capacityExceeds(encoded_bytes, maximum_file_bytes, critical_percent)) {
        return .critical;
    }
    if (capacityExceeds(
        snapshot_count,
        maximum_snapshots,
        warning_percent,
    ) or capacityExceeds(encoded_bytes, maximum_file_bytes, warning_percent)) {
        return .warning;
    }
    return .ok;
}

fn capacityExceeds(value: usize, maximum: usize, percent: u8) bool {
    return @as(u128, value) * 100 >= @as(u128, maximum) * percent;
}

fn capacityTransitionEvent(
    previous: CapacityState,
    current: CapacityState,
) ?rivulet_observability.EventType {
    if (current == previous) return null;
    if (@backingInt(current) < @backingInt(previous)) {
        return .metric_history_capacity_recovered;
    }
    return switch (current) {
        .ok => null,
        .warning => .metric_history_capacity_warning,
        .critical => .metric_history_capacity_critical,
    };
}

fn persistenceTransitionEvent(
    previously_failed: bool,
    succeeded: bool,
) ?rivulet_observability.EventType {
    if (!previously_failed and !succeeded) return .metric_history_save_failed;
    if (previously_failed and succeeded) return .metric_history_save_recovered;
    return null;
}

pub const MetricsHistoryRuntime = struct {
    io: std.Io,
    events: *rivulet_observability.EventBus,
    event_subject: rivulet_observability.EventSubject,
    history: rivulet_observability.MetricHistory,
    store: rivulet_observability.MetricHistoryFileStore,
    scheduler: rivulet_observability.MetricHistorySaveScheduler,
    restored_generation: ?u7 = null,
    maximum_snapshots: usize,
    maximum_file_bytes: usize,
    warning_capacity_percent: u8,
    critical_capacity_percent: u8,
    last_capacity_state: CapacityState = .ok,
    capacity_alert_transitions: u64 = 0,
    save_failed: bool = false,
    consecutive_save_failures: u64 = 0,

    pub fn init(
        self: *MetricsHistoryRuntime,
        allocator: std.mem.Allocator,
        io: std.Io,
        events: *rivulet_observability.EventBus,
        config: rivulet_config.MetricsHistoryConfig,
        now_ns: u64,
    ) !void {
        const save_interval_ns = std.math.mul(
            u64,
            config.save_interval_seconds,
            std.time.ns_per_s,
        ) catch return error.InvalidConfig;
        const retry_interval_ns = std.math.mul(
            u64,
            config.retry_interval_seconds,
            std.time.ns_per_s,
        ) catch return error.InvalidConfig;
        const history_config: rivulet_observability.MetricHistoryConfig = .{
            .maximum_snapshots = config.max_snapshots,
            .snapshot_limits = .{
                .maximum_metrics = config.max_metrics_per_snapshot,
                .maximum_encoded_bytes = config.max_snapshot_bytes,
            },
        };
        self.* = undefined;
        self.io = io;
        self.events = events;
        self.event_subject = try rivulet_observability.EventSubject.init(
            "rivulet",
            "metrics",
            "history",
        );
        self.restored_generation = null;
        self.last_capacity_state = .ok;
        self.capacity_alert_transitions = 0;
        self.save_failed = false;
        self.consecutive_save_failures = 0;
        self.maximum_snapshots = config.max_snapshots;
        self.maximum_file_bytes = config.max_file_bytes;
        self.warning_capacity_percent = config.warning_capacity_percent;
        self.critical_capacity_percent = config.critical_capacity_percent;
        self.store = try rivulet_observability.MetricHistoryFileStore.init(
            allocator,
            io,
            std.Io.Dir.cwd(),
            .{
                .primary_path = config.path,
                .backup_path = if (config.backup_path.len == 0)
                    null
                else
                    config.backup_path,
                .backup_generations = config.backup_generations,
                .maximum_file_bytes = config.max_file_bytes,
            },
        );
        errdefer self.store.deinit();
        const loaded = self.store.loadWithFallback(history_config) catch |err| switch (err) {
            error.NoValidMetricHistory => null,
            else => return err,
        };
        if (loaded) |outcome| {
            self.history = outcome.history;
            self.restored_generation = outcome.source_generation;
        } else {
            self.history = try rivulet_observability.MetricHistory.init(
                allocator,
                history_config,
            );
            self.restored_generation = null;
        }
        errdefer self.history.deinit();
        self.scheduler = try rivulet_observability.MetricHistorySaveScheduler.init(
            &self.store,
            now_ns,
            .{
                .interval_ns = save_interval_ns,
                .retry_interval_ns = retry_interval_ns,
                .save_on_start = config.save_on_start,
            },
        );
    }

    pub fn deinit(self: *MetricsHistoryRuntime) void {
        self.store.deinit();
        self.history.deinit();
        self.* = undefined;
    }

    pub fn clock(self: *MetricsHistoryRuntime) rivulet_observability.MetricHistoryClock {
        return .{
            .context = self,
            .now_ns = clockNowNs,
        };
    }

    pub fn publishMetrics(
        self: *MetricsHistoryRuntime,
        metrics: *rivulet_observability.MetricRegistry,
    ) !void {
        try metrics.setCounter(
            "rivulet_metric_history_saves_total",
            "Successful metric-history file saves.",
            self.scheduler.successful_saves,
        );
        try metrics.setCounter(
            "rivulet_metric_history_save_failures_total",
            "Failed metric-history file saves.",
            self.scheduler.failed_saves,
        );
        try metrics.setGauge(
            "rivulet_metric_history_next_save_ns",
            "Next metric-history save deadline in monotonic nanoseconds.",
            @floatFromInt(self.scheduler.nextDeadlineNs()),
        );
        if (self.scheduler.last_saved_ns) |last_saved_ns| {
            try metrics.setGauge(
                "rivulet_metric_history_last_save_ns",
                "Last successful metric-history save in monotonic nanoseconds.",
                @floatFromInt(last_saved_ns),
            );
        }
        try metrics.setGauge(
            "rivulet_metric_history_restored",
            "Whether metric history was restored from disk at startup.",
            @floatFromInt(@intFromBool(self.restored_generation != null)),
        );
        try metrics.setGauge(
            "rivulet_metric_history_restored_generation",
            "Restored generation; zero is primary and positive values are backups.",
            if (self.restored_generation) |generation|
                @floatFromInt(generation)
            else
                -1,
        );
        const snapshot_capacity_ratio =
            @as(f64, @floatFromInt(self.history.count())) /
            @as(f64, @floatFromInt(self.maximum_snapshots));
        const file_capacity_ratio =
            @as(f64, @floatFromInt(self.history.byteSize())) /
            @as(f64, @floatFromInt(self.maximum_file_bytes));
        const capacity_state = evaluateCapacityState(
            self.history.count(),
            self.maximum_snapshots,
            self.history.byteSize(),
            self.maximum_file_bytes,
            self.warning_capacity_percent,
            self.critical_capacity_percent,
        );
        if (capacityTransitionEvent(self.last_capacity_state, capacity_state)) |event_type| {
            var detail_buffer: [96]u8 = undefined;
            const detail = std.fmt.bufPrint(
                &detail_buffer,
                "state={s};snapshot_ratio={d:.3};file_ratio={d:.3}",
                .{
                    @tagName(capacity_state),
                    snapshot_capacity_ratio,
                    file_capacity_ratio,
                },
            ) catch return error.CapacityEventDetailTooLong;
            _ = try self.events.publish(
                event_type,
                self.event_subject,
                detail,
                readMonotonicNs(self.io),
            );
            if (@backingInt(capacity_state) > @backingInt(self.last_capacity_state)) {
                self.capacity_alert_transitions += 1;
            }
            self.last_capacity_state = capacity_state;
        }
        try metrics.setGauge(
            "rivulet_metric_history_snapshot_capacity_ratio",
            "Metric-history snapshot count divided by configured capacity.",
            snapshot_capacity_ratio,
        );
        try metrics.setGauge(
            "rivulet_metric_history_file_capacity_ratio",
            "Metric-history encoded bytes divided by maximum file bytes.",
            file_capacity_ratio,
        );
        try metrics.setGauge(
            "rivulet_metric_history_capacity_state",
            "Metric-history capacity state: zero ok, one warning, two critical.",
            @floatFromInt(@backingInt(capacity_state)),
        );
        try metrics.setCounter(
            "rivulet_metric_history_capacity_alerts_total",
            "Metric-history transitions into a more severe capacity state.",
            self.capacity_alert_transitions,
        );
        try metrics.setGauge(
            "rivulet_metric_history_save_failed",
            "Whether the most recent due metric-history save attempt failed.",
            @floatFromInt(@intFromBool(self.save_failed)),
        );
        try metrics.setGauge(
            "rivulet_metric_history_consecutive_save_failures",
            "Consecutive failed metric-history save attempts.",
            @floatFromInt(self.consecutive_save_failures),
        );
    }

    fn pollPersistence(
        self: *MetricsHistoryRuntime,
        now_ns: u64,
    ) !rivulet_observability.MetricHistorySaveOutcome {
        const outcome = self.scheduler.poll(&self.history, now_ns) catch |err| {
            const failures_before = self.consecutive_save_failures;
            self.consecutive_save_failures += 1;
            if (persistenceTransitionEvent(self.save_failed, false)) |event_type| {
                self.save_failed = true;
                var detail_buffer: [96]u8 = undefined;
                const detail = std.fmt.bufPrint(
                    &detail_buffer,
                    "consecutive_failures={d}",
                    .{failures_before + 1},
                ) catch return err;
                self.publishPersistenceEvent(event_type, detail) catch |event_err| {
                    std.debug.print(
                        "cannot publish metric history save failure: {t}\n",
                        .{event_err},
                    );
                };
            }
            return err;
        };
        if (outcome == .saved) {
            if (persistenceTransitionEvent(self.save_failed, true)) |event_type| {
                const failures_before = self.consecutive_save_failures;
                self.save_failed = false;
                self.consecutive_save_failures = 0;
                var detail_buffer: [96]u8 = undefined;
                const detail = std.fmt.bufPrint(
                    &detail_buffer,
                    "recovered_after_failures={d}",
                    .{failures_before},
                ) catch return error.PersistenceEventDetailTooLong;
                try self.publishPersistenceEvent(event_type, detail);
            } else {
                self.consecutive_save_failures = 0;
            }
        }
        return outcome;
    }

    fn publishPersistenceEvent(
        self: *MetricsHistoryRuntime,
        event_type: rivulet_observability.EventType,
        detail: []const u8,
    ) !void {
        _ = try self.events.publish(
            event_type,
            self.event_subject,
            detail,
            readMonotonicNs(self.io),
        );
    }

    fn clockNowNs(context: *anyopaque) u64 {
        const self: *MetricsHistoryRuntime = @ptrCast(@alignCast(context));
        return readMonotonicNs(self.io);
    }
};

pub fn pollMetricsHistory(
    runtime: *MetricsHistoryRuntime,
    metrics: *rivulet_observability.MetricRegistry,
) void {
    const now_ns = readMonotonicNs(runtime.io);
    _ = runtime.pollPersistence(now_ns) catch |err| {
        std.debug.print("metric history save failed: {t}\n", .{err});
    };
    runtime.publishMetrics(metrics) catch |err| {
        std.debug.print("cannot publish metric history save status: {t}\n", .{err});
    };
}

test "metric history capacity states cover snapshot and byte thresholds" {
    try std.testing.expectEqual(
        CapacityState.ok,
        evaluateCapacityState(10, 100, 10, 100, 80, 95),
    );
    try std.testing.expectEqual(
        CapacityState.warning,
        evaluateCapacityState(80, 100, 10, 100, 80, 95),
    );
    try std.testing.expectEqual(
        CapacityState.warning,
        evaluateCapacityState(10, 100, 80, 100, 80, 95),
    );
    try std.testing.expectEqual(
        CapacityState.critical,
        evaluateCapacityState(95, 100, 10, 100, 80, 95),
    );
    try std.testing.expectEqual(
        CapacityState.critical,
        evaluateCapacityState(10, 100, 100, 100, 80, 95),
    );
}

test "metric history capacity transitions select warning, critical and recovery events" {
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, null),
        capacityTransitionEvent(.ok, .ok),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, .metric_history_capacity_warning),
        capacityTransitionEvent(.ok, .warning),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, .metric_history_capacity_critical),
        capacityTransitionEvent(.warning, .critical),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, .metric_history_capacity_recovered),
        capacityTransitionEvent(.critical, .warning),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, .metric_history_capacity_recovered),
        capacityTransitionEvent(.warning, .ok),
    );
}

test "metric history persistence transitions select failure and recovery events" {
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, .metric_history_save_failed),
        persistenceTransitionEvent(false, false),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, null),
        persistenceTransitionEvent(true, false),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, .metric_history_save_recovered),
        persistenceTransitionEvent(true, true),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, null),
        persistenceTransitionEvent(false, true),
    );
}
