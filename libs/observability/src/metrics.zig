const std = @import("std");
const core = @import("rivulet-core");

pub const metric_prefix_max_bytes = 128;

pub const MetricPrefixError = error{InvalidMetricPrefix};

pub const MetricNameError = MetricPrefixError || error{
    InvalidStableId,
    BufferTooSmall,
};

pub const PublicationError = std.mem.Allocator.Error || MetricNameError || error{
    InvalidMetricName,
    MetricsUnavailable,
};

pub const MetricKind = enum(u8) {
    counter,
    gauge,
};

pub const Metric = struct {
    name: []u8,
    help: []u8,
    kind: MetricKind,
    value: f64 = 0,
};

pub fn validateMetricName(name: []const u8) error{InvalidMetricName}!void {
    if (name.len == 0) return error.InvalidMetricName;
    for (name, 0..) |byte, index| {
        const allowed = switch (byte) {
            'a'...'z', 'A'...'Z', '0'...'9', ':', '_' => true,
            else => false,
        };
        if (!allowed or (index == 0 and byte >= '0' and byte <= '9')) {
            return error.InvalidMetricName;
        }
    }
}

pub fn validateMetricPrefix(metric_prefix: []const u8) MetricPrefixError!void {
    if (metric_prefix.len == 0 or metric_prefix.len > metric_prefix_max_bytes) {
        return error.InvalidMetricPrefix;
    }
    validateMetricName(metric_prefix) catch return error.InvalidMetricPrefix;
}

/// Formats a stable, collision-resistant metric prefix for one resource ID.
/// The caller owns `buffer`; no allocator or global registry is involved.
pub fn stableIdMetricPrefix(
    buffer: []u8,
    prefix: []const u8,
    id: core.StableId,
) MetricNameError![]const u8 {
    if (id.isZero()) return error.InvalidStableId;
    try validateMetricPrefix(prefix);
    const formatted = std.fmt.bufPrint(buffer, "{s}_{x:0>16}_{x:0>16}", .{
        prefix,
        id.high,
        id.low,
    }) catch return error.BufferTooSmall;
    try validateMetricPrefix(formatted);
    return formatted;
}

/// A small, deterministic text-metrics registry. Values are serialized in the
/// Prometheus text exposition subset: HELP, TYPE and one sample per metric.
pub const MetricRegistry = struct {
    allocator: std.mem.Allocator,
    metrics: std.ArrayListUnmanaged(Metric) = .empty,
    snapshots: u64 = 0,

    pub fn init(allocator: std.mem.Allocator) MetricRegistry {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *MetricRegistry) void {
        for (self.metrics.items) |metric| {
            self.allocator.free(metric.name);
            self.allocator.free(metric.help);
        }
        self.metrics.deinit(self.allocator);
        self.* = undefined;
    }

    fn find(self: *MetricRegistry, name: []const u8) ?*Metric {
        for (self.metrics.items) |*metric| {
            if (std.mem.eql(u8, metric.name, name)) return metric;
        }
        return null;
    }

    pub const SetterError = std.mem.Allocator.Error || error{InvalidMetricName};

    fn declare(self: *MetricRegistry, name: []const u8, help: []const u8, kind: MetricKind) (std.mem.Allocator.Error || error{InvalidMetricName})!*Metric {
        try validateMetricName(name);
        if (find(self, name)) |existing| {
            if (existing.kind != kind) return error.InvalidMetricName;
            return existing;
        }
        const owned_name = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(owned_name);
        const owned_help = try self.allocator.dupe(u8, help);
        errdefer self.allocator.free(owned_help);
        try self.metrics.append(self.allocator, .{
            .name = owned_name,
            .help = owned_help,
            .kind = kind,
        });
        return &self.metrics.items[self.metrics.items.len - 1];
    }

    pub fn setCounter(self: *MetricRegistry, name: []const u8, help: []const u8, new_value: u64) SetterError!void {
        const metric = try self.declare(name, help, .counter);
        metric.value = @floatFromInt(new_value);
    }

    pub fn addCounter(self: *MetricRegistry, name: []const u8, help: []const u8, delta: f64) SetterError!void {
        const metric = try self.declare(name, help, .counter);
        metric.value += delta;
    }

    pub fn setGauge(self: *MetricRegistry, name: []const u8, help: []const u8, new_value: f64) SetterError!void {
        const metric = try self.declare(name, help, .gauge);
        metric.value = new_value;
    }

    pub fn copyFrom(self: *MetricRegistry, source: *const MetricRegistry) SetterError!void {
        for (source.metrics.items) |metric| {
            const copied = try self.declare(metric.name, metric.help, metric.kind);
            copied.value = metric.value;
        }
    }

    pub fn value(self: *MetricRegistry, name: []const u8) ?f64 {
        const metric = self.find(name) orelse return null;
        return metric.value;
    }

    pub fn renderPrometheus(self: *MetricRegistry, allocator: std.mem.Allocator) (std.mem.Allocator.Error || error{WriteFailed})![]u8 {
        var output: std.Io.Writer.Allocating = .init(allocator);
        errdefer output.deinit();
        const writer = &output.writer;

        for (self.metrics.items) |metric| {
            try writer.print("# HELP {s} {s}\n", .{ metric.name, metric.help });
            try writer.print("# TYPE {s} {s}\n", .{ metric.name, @tagName(metric.kind) });
            try writer.print("{s} {d}\n", .{ metric.name, metric.value });
        }
        self.snapshots += 1;
        return output.toOwnedSlice();
    }
};

test "metric values remain addressable and render in stable order" {
    var registry = MetricRegistry.init(std.testing.allocator);
    defer registry.deinit();

    try registry.setCounter("rivulet_requests_total", "Control API requests.", 1);
    try registry.addCounter("rivulet_requests_total", "Control API requests.", 2);
    try registry.setGauge("rivulet_streams", "Active logical streams.", 7);

    try std.testing.expectEqual(@as(f64, 3), registry.value("rivulet_requests_total").?);
    try std.testing.expectEqual(@as(f64, 7), registry.value("rivulet_streams").?);
    try std.testing.expectError(
        error.InvalidMetricName,
        registry.setCounter("0invalid", "Invalid metric name.", 1),
    );

    const text = try registry.renderPrometheus(std.testing.allocator);
    defer std.testing.allocator.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "# TYPE rivulet_requests_total counter") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "rivulet_streams 7\n") != null);
    try std.testing.expect(std.mem.lastIndexOf(u8, text, "rivulet_streams 7\n").? > std.mem.lastIndexOf(u8, text, "rivulet_requests_total 3\n").?);
}

test "stable IDs produce bounded Prometheus-safe metric prefixes" {
    const id = core.StableId{
        .high = 0x0123456789abcdef,
        .low = 0xfedcba9876543210,
    };
    var buffer: [128]u8 = undefined;
    const prefix = try stableIdMetricPrefix(&buffer, "srt_session", id);
    try std.testing.expectEqualStrings(
        "srt_session_0123456789abcdef_fedcba9876543210",
        prefix,
    );
    try validateMetricPrefix(prefix);

    var short_buffer: [8]u8 = undefined;
    try std.testing.expectError(
        error.BufferTooSmall,
        stableIdMetricPrefix(&short_buffer, "srt", id),
    );
    try std.testing.expectError(
        error.InvalidStableId,
        stableIdMetricPrefix(&buffer, "srt", core.StableId.zero),
    );
    try std.testing.expectError(
        error.InvalidMetricPrefix,
        stableIdMetricPrefix(&buffer, "0invalid", id),
    );
}
