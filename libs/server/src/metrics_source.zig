const std = @import("std");
const core = @import("rivulet-core");
const observability = @import("rivulet-observability");

pub const RefreshError = observability.PublicationError;
/// Refreshes must publish absolute current values, not deltas, because the
/// control plane may invoke them against a fresh per-scrape metrics registry.
pub const RefreshHook = *const fn (
    context: *anyopaque,
    metrics: *observability.MetricRegistry,
) RefreshError!void;

/// A session-owned metrics source. The adapter must unregister this exact
/// session before destroying its context; the registry never owns the context.
pub const MetricsSource = struct {
    session_id: core.StableId,
    context: *anyopaque,
    refresh: RefreshHook,
};

pub const RegisterError = std.mem.Allocator.Error || error{
    InvalidMetricsSource,
    MetricsSourceDuplicate,
    OutOfCapacity,
};

pub const AttachError = RegisterError || error{MetricsAlreadyRegistered};
pub const SessionAttachError = AttachError || error{MetricsUnavailable};

/// Owns only the registry relationship, not the session context. Calling
/// `deinit` removes the source before the surrounding session memory dies.
pub const MetricsRegistration = struct {
    registry: ?*ProtocolMetricsRegistry = null,
    session_id: core.StableId = core.StableId.zero,
    registered: bool = false,

    pub fn attach(
        self: *MetricsRegistration,
        registry: *ProtocolMetricsRegistry,
        source: MetricsSource,
    ) AttachError!void {
        if (self.registered) return error.MetricsAlreadyRegistered;
        try registry.register(source);
        self.registry = registry;
        self.session_id = source.session_id;
        self.registered = true;
        std.debug.assert(self.registry != null);
        std.debug.assert(!self.session_id.isZero());
    }

    pub fn detach(self: *MetricsRegistration) bool {
        if (!self.registered) return false;
        const registry = self.registry orelse unreachable;
        std.debug.assert(!self.session_id.isZero());
        const removed = registry.unregister(self.session_id);
        self.registry = null;
        self.session_id = core.StableId.zero;
        self.registered = false;
        return removed;
    }

    pub fn deinit(self: *MetricsRegistration) void {
        if (self.registered) {
            const removed = self.detach();
            std.debug.assert(removed);
        }
        self.* = .{};
    }
};

/// A bounded, deterministic list of active protocol-session metric callbacks.
/// Sources are refreshed in StableId order so scrape output is reproducible.
pub const ProtocolMetricsRegistry = struct {
    allocator: std.mem.Allocator,
    max_sources: usize,
    sources: std.ArrayListUnmanaged(MetricsSource) = .empty,

    pub fn init(allocator: std.mem.Allocator, max_sources: usize) ProtocolMetricsRegistry {
        return .{
            .allocator = allocator,
            .max_sources = max_sources,
        };
    }

    pub fn deinit(self: *ProtocolMetricsRegistry) void {
        self.sources.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn count(self: *const ProtocolMetricsRegistry) usize {
        return self.sources.items.len;
    }

    pub fn register(self: *ProtocolMetricsRegistry, source: MetricsSource) RegisterError!void {
        if (source.session_id.isZero()) return error.InvalidMetricsSource;
        if (self.sourceIndex(source.session_id) != null) return error.MetricsSourceDuplicate;
        if (self.sources.items.len >= self.max_sources) return error.OutOfCapacity;

        var index: usize = 0;
        while (index < self.sources.items.len) : (index += 1) {
            const order = self.sources.items[index].session_id.order(source.session_id);
            if (order == .gt) break;
        }
        try self.sources.insert(self.allocator, index, source);
        std.debug.assert(self.sources.items.len <= self.max_sources);
    }

    pub fn unregister(self: *ProtocolMetricsRegistry, session_id: core.StableId) bool {
        const index = self.sourceIndex(session_id) orelse return false;
        _ = self.sources.orderedRemove(index);
        return true;
    }

    /// Refreshes every registered source and returns the number visited. A
    /// failing source stops the scrape instead of exposing a partial snapshot.
    pub fn refreshAll(
        self: *ProtocolMetricsRegistry,
        metrics: *observability.MetricRegistry,
    ) RefreshError!usize {
        for (self.sources.items) |source| {
            try source.refresh(source.context, metrics);
        }
        return self.sources.items.len;
    }

    fn sourceIndex(self: *const ProtocolMetricsRegistry, session_id: core.StableId) ?usize {
        for (self.sources.items, 0..) |source, index| {
            if (source.session_id.eql(session_id)) return index;
        }
        return null;
    }
};

const TestSource = struct {
    calls: u64 = 0,
    fail_refresh: bool = false,
    metric_name: []const u8,

    fn refresh(context: *anyopaque, metrics: *observability.MetricRegistry) RefreshError!void {
        const self: *TestSource = @ptrCast(@alignCast(context));
        if (self.fail_refresh) return error.MetricsUnavailable;
        self.calls += 1;
        try metrics.setCounter(
            self.metric_name,
            "Test protocol metric refreshes.",
            self.calls,
        );
    }

    fn source(self: *TestSource, session_id: core.StableId) MetricsSource {
        return .{
            .session_id = session_id,
            .context = self,
            .refresh = refresh,
        };
    }
};

test "protocol metrics registry refreshes sources in StableId order" {
    const allocator = std.testing.allocator;
    var registry = ProtocolMetricsRegistry.init(allocator, 2);
    defer registry.deinit();
    var first: TestSource = .{ .metric_name = "test_first_total" };
    var second: TestSource = .{ .metric_name = "test_second_total" };
    const first_id = core.StableId{ .high = 1, .low = 1 };
    const second_id = core.StableId{ .high = 2, .low = 2 };

    try registry.register(second.source(second_id));
    try registry.register(first.source(first_id));
    try std.testing.expectEqual(@as(usize, 2), registry.count());
    try std.testing.expect(registry.sources.items[0].session_id.eql(first_id));
    try std.testing.expect(registry.sources.items[1].session_id.eql(second_id));

    var metrics = observability.MetricRegistry.init(allocator);
    defer metrics.deinit();
    try std.testing.expectEqual(@as(usize, 2), try registry.refreshAll(&metrics));
    try std.testing.expectEqual(@as(f64, 1), metrics.value("test_first_total").?);
    try std.testing.expectEqual(@as(f64, 1), metrics.value("test_second_total").?);
    try std.testing.expectEqual(@as(usize, 2), try registry.refreshAll(&metrics));
    try std.testing.expect(registry.unregister(second_id));
    try std.testing.expectEqual(@as(usize, 1), try registry.refreshAll(&metrics));
    try std.testing.expectEqual(@as(f64, 3), metrics.value("test_first_total").?);
}

test "protocol metrics registry enforces ownership and bounds" {
    const allocator = std.testing.allocator;
    var registry = ProtocolMetricsRegistry.init(allocator, 1);
    defer registry.deinit();
    var source_context: TestSource = .{ .metric_name = "bounded_total" };
    const first_id = core.StableId{ .high = 1, .low = 1 };
    const second_id = core.StableId{ .high = 2, .low = 2 };

    try std.testing.expectError(
        error.InvalidMetricsSource,
        registry.register(source_context.source(core.StableId.zero)),
    );
    try registry.register(source_context.source(first_id));
    try std.testing.expectError(
        error.MetricsSourceDuplicate,
        registry.register(source_context.source(first_id)),
    );
    try std.testing.expectError(
        error.OutOfCapacity,
        registry.register(source_context.source(second_id)),
    );
    try std.testing.expect(registry.unregister(first_id));
    try std.testing.expect(!registry.unregister(first_id));
}

test "protocol metrics registry fails closed when a source cannot refresh" {
    const allocator = std.testing.allocator;
    var registry = ProtocolMetricsRegistry.init(allocator, 1);
    defer registry.deinit();
    var source_context: TestSource = .{
        .fail_refresh = true,
        .metric_name = "failing_total",
    };
    try registry.register(source_context.source(.{ .high = 1, .low = 1 }));
    var metrics = observability.MetricRegistry.init(allocator);
    defer metrics.deinit();

    try std.testing.expectError(error.MetricsUnavailable, registry.refreshAll(&metrics));
    try std.testing.expect(metrics.value("failing_total") == null);
}

test "metrics registration owns registration and automatic removal" {
    const allocator = std.testing.allocator;
    var registry = ProtocolMetricsRegistry.init(allocator, 1);
    defer registry.deinit();
    var source_context: TestSource = .{ .metric_name = "registered_total" };
    const session_id = core.StableId{ .high = 3, .low = 3 };
    const source = source_context.source(session_id);
    var registration: MetricsRegistration = .{};
    defer registration.deinit();

    try registration.attach(&registry, source);
    try std.testing.expectEqual(@as(usize, 1), registry.count());
    try std.testing.expectError(
        error.MetricsAlreadyRegistered,
        registration.attach(&registry, source),
    );
    try std.testing.expect(registration.detach());
    try std.testing.expectEqual(@as(usize, 0), registry.count());
    try std.testing.expect(!registration.detach());
}

test "metrics registration deinit removes a still-active source" {
    const allocator = std.testing.allocator;
    var registry = ProtocolMetricsRegistry.init(allocator, 1);
    defer registry.deinit();
    var source_context: TestSource = .{ .metric_name = "deinit_total" };
    var registration: MetricsRegistration = .{};

    try registration.attach(
        &registry,
        source_context.source(.{ .high = 4, .low = 4 }),
    );
    try std.testing.expectEqual(@as(usize, 1), registry.count());
    registration.deinit();
    try std.testing.expectEqual(@as(usize, 0), registry.count());
    registration.deinit();
}
