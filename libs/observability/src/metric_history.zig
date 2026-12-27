const std = @import("std");
const metrics = @import("metrics.zig");

pub const snapshot_magic = [_]u8{ 'R', 'V', 'M', 'S' };
pub const history_magic = [_]u8{ 'R', 'V', 'M', 'H' };
pub const format_version: u8 = 1;
pub const snapshot_header_bytes = 28;
pub const snapshot_footer_bytes = 4;
pub const snapshot_metric_overhead_bytes = 13;
pub const history_header_bytes = 12;
pub const history_record_header_bytes = 4;
pub const history_footer_bytes = 4;
pub const max_metric_name_bytes = 512;
pub const max_metric_help_bytes = 1024;
pub const max_metrics_per_snapshot = 4_096;
pub const max_snapshots = 65_536;
pub const max_snapshot_bytes = 16 * 1024 * 1024;

pub const Error = std.mem.Allocator.Error || error{
    InvalidConfig,
    TooManyMetrics,
    TooManySnapshots,
    SnapshotTooLarge,
    MetricNameTooLong,
    MetricHelpTooLong,
    InvalidMetricValue,
    InvalidSnapshot,
    UnsupportedVersion,
    Truncated,
    TrailingData,
    ChecksumMismatch,
    SequenceOrder,
    SequenceExhausted,
};

pub const SnapshotLimits = struct {
    maximum_metrics: usize = 1_024,
    maximum_encoded_bytes: usize = 1_048_576,

    pub fn validate(self: *const SnapshotLimits) Error!void {
        if (self.maximum_metrics == 0 or
            self.maximum_metrics > max_metrics_per_snapshot)
        {
            return error.InvalidConfig;
        }
        if (self.maximum_encoded_bytes < snapshot_header_bytes + snapshot_footer_bytes or
            self.maximum_encoded_bytes > max_snapshot_bytes)
        {
            return error.InvalidConfig;
        }
    }
};

pub const CaptureOptions = struct {
    sequence: u64,
    captured_at_ns: u64,
    limits: SnapshotLimits,
};

pub const HistoryConfig = struct {
    maximum_snapshots: usize = 64,
    snapshot_limits: SnapshotLimits = .{},

    pub fn validate(self: *const HistoryConfig) Error!void {
        if (self.maximum_snapshots == 0 or self.maximum_snapshots > max_snapshots) {
            return error.InvalidConfig;
        }
        try self.snapshot_limits.validate();
    }
};

pub const Clock = struct {
    context: *anyopaque,
    now_ns: *const fn (context: *anyopaque) u64,

    pub fn read(self: *const Clock) u64 {
        return self.now_ns(self.context);
    }
};

/// An owned, immutable metrics snapshot suitable for history and persistence.
pub const MetricSnapshot = struct {
    sequence: u64,
    captured_at_ns: u64,
    metrics: []metrics.Metric,
    encoded_size: usize,

    pub fn capture(
        allocator: std.mem.Allocator,
        registry: *const metrics.MetricRegistry,
        options: CaptureOptions,
    ) Error!MetricSnapshot {
        try options.limits.validate();
        const source = registry.metrics.items;
        if (source.len > options.limits.maximum_metrics) return error.TooManyMetrics;
        const owned = try allocator.alloc(metrics.Metric, source.len);
        var written: usize = 0;
        errdefer {
            for (owned[0..written]) |metric| {
                allocator.free(metric.name);
                allocator.free(metric.help);
            }
            allocator.free(owned);
        }

        for (source, 0..) |metric, index| {
            try validateMetric(metric, source[0..index]);
            const name = try allocator.dupe(u8, metric.name);
            const help = allocator.dupe(u8, metric.help) catch |err| {
                allocator.free(name);
                return err;
            };
            owned[written] = .{
                .name = name,
                .help = help,
                .kind = metric.kind,
                .value = metric.value,
            };
            written += 1;
        }
        const snapshot: MetricSnapshot = .{
            .sequence = options.sequence,
            .captured_at_ns = options.captured_at_ns,
            .metrics = owned,
            .encoded_size = 0,
        };
        const encoded_size = try snapshot.computeEncodedSize();
        if (encoded_size > options.limits.maximum_encoded_bytes) {
            return error.SnapshotTooLarge;
        }
        return .{
            .sequence = snapshot.sequence,
            .captured_at_ns = snapshot.captured_at_ns,
            .metrics = snapshot.metrics,
            .encoded_size = encoded_size,
        };
    }

    pub fn deinit(self: *MetricSnapshot, allocator: std.mem.Allocator) void {
        for (self.metrics) |metric| {
            allocator.free(metric.name);
            allocator.free(metric.help);
        }
        allocator.free(self.metrics);
        self.* = undefined;
    }

    pub fn encode(self: *const MetricSnapshot, allocator: std.mem.Allocator) Error![]u8 {
        const expected_size = try self.computeEncodedSize();
        if (self.encoded_size != expected_size) return error.InvalidSnapshot;
        var output: std.ArrayListUnmanaged(u8) = .empty;
        errdefer output.deinit(allocator);
        try output.ensureTotalCapacity(allocator, expected_size);
        try output.appendSlice(allocator, &snapshot_magic);
        try output.append(allocator, format_version);
        try output.appendNTimes(allocator, 0, 3);
        try appendU64(&output, allocator, self.sequence);
        try appendU64(&output, allocator, self.captured_at_ns);
        try appendU32(&output, allocator, @intCast(self.metrics.len));
        for (self.metrics) |metric| {
            try output.append(allocator, @backingInt(metric.kind));
            try appendU16(&output, allocator, @intCast(metric.name.len));
            try appendU16(&output, allocator, @intCast(metric.help.len));
            try appendU64(&output, allocator, @bitCast(metric.value));
            try output.appendSlice(allocator, metric.name);
            try output.appendSlice(allocator, metric.help);
        }
        std.debug.assert(output.items.len == expected_size - snapshot_footer_bytes);
        try appendU32(&output, allocator, std.hash.Crc32.hash(output.items));
        std.debug.assert(output.items.len == expected_size);
        return output.toOwnedSlice(allocator);
    }

    pub fn decode(
        allocator: std.mem.Allocator,
        input: []const u8,
        limits: SnapshotLimits,
    ) Error!MetricSnapshot {
        try limits.validate();
        if (input.len < snapshot_header_bytes + snapshot_footer_bytes) {
            return error.Truncated;
        }
        if (input.len > limits.maximum_encoded_bytes) return error.SnapshotTooLarge;
        if (!std.mem.eql(u8, input[0..4], &snapshot_magic)) return error.InvalidSnapshot;
        if (input[4] != format_version) return error.UnsupportedVersion;
        if (input[5] != 0 or input[6] != 0 or input[7] != 0) return error.InvalidSnapshot;
        const stored_checksum = readU32(input[input.len - snapshot_footer_bytes ..][0..4]);
        if (std.hash.Crc32.hash(input[0 .. input.len - snapshot_footer_bytes]) !=
            stored_checksum)
        {
            return error.ChecksumMismatch;
        }
        const sequence = readU64(input[8..16]);
        const captured_at_ns = readU64(input[16..24]);
        const metric_count = readU32(input[24..28]);
        const metric_count_usize: usize = metric_count;
        if (metric_count_usize > limits.maximum_metrics) return error.TooManyMetrics;

        const owned = try allocator.alloc(metrics.Metric, metric_count_usize);
        var written: usize = 0;
        errdefer {
            for (owned[0..written]) |metric| {
                allocator.free(metric.name);
                allocator.free(metric.help);
            }
            allocator.free(owned);
        }
        const body_end = input.len - snapshot_footer_bytes;
        var cursor: usize = snapshot_header_bytes;
        for (0..metric_count_usize) |_| {
            if (cursor + snapshot_metric_overhead_bytes > body_end) {
                return error.Truncated;
            }
            const kind = std.enums.fromInt(metrics.MetricKind, input[cursor]) orelse
                return error.InvalidSnapshot;
            cursor += 1;
            const name_length: usize = readU16(input[cursor..][0..2]);
            cursor += 2;
            const help_length: usize = readU16(input[cursor..][0..2]);
            cursor += 2;
            const value: f64 = @bitCast(readU64(input[cursor..][0..8]));
            cursor += 8;
            if (name_length == 0 or name_length > max_metric_name_bytes) {
                return error.MetricNameTooLong;
            }
            if (help_length > max_metric_help_bytes) return error.MetricHelpTooLong;
            if (name_length > body_end -| cursor) return error.Truncated;
            const name = input[cursor..][0..name_length];
            cursor += name_length;
            if (help_length > body_end -| cursor) return error.Truncated;
            const help = input[cursor..][0..help_length];
            cursor += help_length;
            metrics.validateMetricName(name) catch return error.InvalidSnapshot;
            if (!std.math.isFinite(value)) return error.InvalidMetricValue;
            for (owned[0..written]) |metric| {
                if (std.mem.eql(u8, metric.name, name)) return error.InvalidSnapshot;
            }
            const owned_name = try allocator.dupe(u8, name);
            const owned_help = allocator.dupe(u8, help) catch |err| {
                allocator.free(owned_name);
                return err;
            };
            owned[written] = .{
                .name = owned_name,
                .help = owned_help,
                .kind = kind,
                .value = value,
            };
            written += 1;
        }
        if (cursor != body_end) return error.TrailingData;
        return .{
            .sequence = sequence,
            .captured_at_ns = captured_at_ns,
            .metrics = owned,
            .encoded_size = input.len,
        };
    }

    fn computeEncodedSize(self: *const MetricSnapshot) Error!usize {
        if (self.metrics.len > max_metrics_per_snapshot) return error.TooManyMetrics;
        var size: usize = snapshot_header_bytes + snapshot_footer_bytes;
        for (self.metrics) |metric| {
            if (metric.name.len == 0 or metric.name.len > max_metric_name_bytes) {
                return error.MetricNameTooLong;
            }
            if (metric.help.len > max_metric_help_bytes) return error.MetricHelpTooLong;
            if (!std.math.isFinite(metric.value)) return error.InvalidMetricValue;
            metrics.validateMetricName(metric.name) catch return error.InvalidSnapshot;
            size = std.math.add(
                usize,
                size,
                snapshot_metric_overhead_bytes + metric.name.len + metric.help.len,
            ) catch return error.SnapshotTooLarge;
        }
        return size;
    }
};

/// A bounded in-memory history. On overflow, the oldest snapshot is removed
/// before the new one is appended so capacity, bytes and ordering stay aligned.
pub const MetricHistory = struct {
    allocator: std.mem.Allocator,
    config: HistoryConfig,
    snapshots: std.ArrayListUnmanaged(MetricSnapshot) = .empty,
    encoded_bytes: usize = 0,
    next_sequence: u64 = 1,

    pub fn init(allocator: std.mem.Allocator, config: HistoryConfig) Error!MetricHistory {
        try config.validate();
        return .{
            .allocator = allocator,
            .config = config,
        };
    }

    pub fn deinit(self: *MetricHistory) void {
        for (self.snapshots.items) |*snapshot| snapshot.deinit(self.allocator);
        self.snapshots.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn count(self: *const MetricHistory) usize {
        return self.snapshots.items.len;
    }

    pub fn byteSize(self: *const MetricHistory) usize {
        return self.encoded_bytes;
    }

    pub fn latest(self: *const MetricHistory) ?*const MetricSnapshot {
        if (self.snapshots.items.len == 0) return null;
        return &self.snapshots.items[self.snapshots.items.len - 1];
    }

    pub fn capture(
        self: *MetricHistory,
        registry: *const metrics.MetricRegistry,
        captured_at_ns: u64,
    ) Error!u64 {
        if (self.next_sequence == std.math.maxInt(u64)) return error.SequenceExhausted;
        var snapshot = try MetricSnapshot.capture(self.allocator, registry, .{
            .sequence = self.next_sequence,
            .captured_at_ns = captured_at_ns,
            .limits = self.config.snapshot_limits,
        });
        errdefer snapshot.deinit(self.allocator);

        if (self.snapshots.items.len < self.config.maximum_snapshots) {
            try self.snapshots.ensureUnusedCapacity(self.allocator, 1);
        }
        while (self.snapshots.items.len >= self.config.maximum_snapshots) {
            var removed = self.snapshots.orderedRemove(0);
            self.encoded_bytes -= removed.encoded_size;
            removed.deinit(self.allocator);
        }
        self.snapshots.appendAssumeCapacity(snapshot);
        self.encoded_bytes += snapshot.encoded_size;
        const sequence = self.next_sequence;
        self.next_sequence += 1;
        return sequence;
    }

    pub fn encodeAll(self: *const MetricHistory, allocator: std.mem.Allocator) Error![]u8 {
        if (self.snapshots.items.len > max_snapshots) return error.TooManySnapshots;
        var total_size: usize = history_header_bytes + history_footer_bytes;
        for (self.snapshots.items) |snapshot| {
            total_size = std.math.add(
                usize,
                total_size,
                history_record_header_bytes + snapshot.encoded_size,
            ) catch return error.SnapshotTooLarge;
        }
        var output: std.ArrayListUnmanaged(u8) = .empty;
        errdefer output.deinit(allocator);
        try output.ensureTotalCapacity(allocator, total_size);
        try output.appendSlice(allocator, &history_magic);
        try output.append(allocator, format_version);
        try output.appendNTimes(allocator, 0, 3);
        try appendU32(&output, allocator, @intCast(self.snapshots.items.len));
        for (self.snapshots.items) |*snapshot| {
            const encoded = try snapshot.encode(allocator);
            defer allocator.free(encoded);
            try appendU32(&output, allocator, @intCast(encoded.len));
            try output.appendSlice(allocator, encoded);
        }
        std.debug.assert(output.items.len == total_size - history_footer_bytes);
        try appendU32(&output, allocator, std.hash.Crc32.hash(output.items));
        std.debug.assert(output.items.len == total_size);
        return output.toOwnedSlice(allocator);
    }

    pub fn decodeAll(
        allocator: std.mem.Allocator,
        input: []const u8,
        config: HistoryConfig,
    ) Error!MetricHistory {
        try config.validate();
        if (input.len < history_header_bytes + history_footer_bytes) {
            return error.Truncated;
        }
        if (!std.mem.eql(u8, input[0..4], &history_magic)) return error.InvalidSnapshot;
        if (input[4] != format_version) return error.UnsupportedVersion;
        if (input[5] != 0 or input[6] != 0 or input[7] != 0) return error.InvalidSnapshot;
        const snapshot_count: usize = readU32(input[8..12]);
        if (snapshot_count > config.maximum_snapshots) return error.TooManySnapshots;
        const payload_end = input.len - history_footer_bytes;
        const stored_checksum = readU32(input[payload_end..][0..4]);
        if (std.hash.Crc32.hash(input[0..payload_end]) != stored_checksum) {
            return error.ChecksumMismatch;
        }

        var history = try init(allocator, config);
        errdefer history.deinit();
        try history.snapshots.ensureTotalCapacity(allocator, snapshot_count);
        var cursor: usize = history_header_bytes;
        var previous_sequence: u64 = 0;
        for (0..snapshot_count) |_| {
            if (cursor + history_record_header_bytes > payload_end) {
                return error.Truncated;
            }
            const record_length: usize = readU32(input[cursor..][0..4]);
            cursor += history_record_header_bytes;
            if (record_length > config.snapshot_limits.maximum_encoded_bytes) {
                return error.SnapshotTooLarge;
            }
            if (record_length > payload_end -| cursor) return error.Truncated;
            var snapshot = try MetricSnapshot.decode(
                allocator,
                input[cursor..][0..record_length],
                config.snapshot_limits,
            );
            cursor += record_length;
            if (snapshot.sequence <= previous_sequence) {
                snapshot.deinit(allocator);
                return error.SequenceOrder;
            }
            previous_sequence = snapshot.sequence;
            history.snapshots.appendAssumeCapacity(snapshot);
            history.encoded_bytes += snapshot.encoded_size;
        }
        if (cursor != payload_end) return error.TrailingData;
        history.next_sequence = previous_sequence +% 1;
        if (history.next_sequence == 0) return error.SequenceExhausted;
        return history;
    }
};

fn validateMetric(metric: metrics.Metric, prior: []const metrics.Metric) Error!void {
    if (metric.name.len == 0 or metric.name.len > max_metric_name_bytes) {
        return error.MetricNameTooLong;
    }
    if (metric.help.len > max_metric_help_bytes) return error.MetricHelpTooLong;
    if (!std.math.isFinite(metric.value)) return error.InvalidMetricValue;
    metrics.validateMetricName(metric.name) catch return error.InvalidSnapshot;
    for (prior) |existing| {
        if (std.mem.eql(u8, existing.name, metric.name)) return error.InvalidSnapshot;
    }
}

fn appendU16(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    value: u16,
) std.mem.Allocator.Error!void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .little);
    try output.appendSlice(allocator, &bytes);
}

fn appendU32(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    value: u32,
) std.mem.Allocator.Error!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .little);
    try output.appendSlice(allocator, &bytes);
}

fn appendU64(
    output: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    value: u64,
) std.mem.Allocator.Error!void {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .little);
    try output.appendSlice(allocator, &bytes);
}

fn readU16(input: *const [2]u8) u16 {
    return std.mem.readInt(u16, input, .little);
}

fn readU32(input: *const [4]u8) u32 {
    return std.mem.readInt(u32, input, .little);
}

fn readU64(input: *const [8]u8) u64 {
    return std.mem.readInt(u64, input, .little);
}

test "metric snapshots round-trip through deterministic encoding" {
    var registry = metrics.MetricRegistry.init(std.testing.allocator);
    defer registry.deinit();
    try registry.setCounter("rivulet_packets_total", "Packets.", 7);
    try registry.setGauge("rivulet_sessions", "Sessions.", 3);

    var snapshot = try MetricSnapshot.capture(std.testing.allocator, &registry, .{
        .sequence = 9,
        .captured_at_ns = 123,
        .limits = .{},
    });
    defer snapshot.deinit(std.testing.allocator);
    const encoded = try snapshot.encode(std.testing.allocator);
    defer std.testing.allocator.free(encoded);

    var decoded = try MetricSnapshot.decode(std.testing.allocator, encoded, .{});
    defer decoded.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u64, 9), decoded.sequence);
    try std.testing.expectEqual(@as(u64, 123), decoded.captured_at_ns);
    try std.testing.expectEqual(@as(usize, 2), decoded.metrics.len);
    try std.testing.expectEqualStrings("rivulet_packets_total", decoded.metrics[0].name);
    try std.testing.expectEqual(@as(f64, 7), decoded.metrics[0].value);
    try std.testing.expectEqual(metrics.MetricKind.gauge, decoded.metrics[1].kind);
}

test "snapshot decoder rejects corruption and truncation" {
    var registry = metrics.MetricRegistry.init(std.testing.allocator);
    defer registry.deinit();
    try registry.setGauge("rivulet_sessions", "Sessions.", 3);
    var snapshot = try MetricSnapshot.capture(std.testing.allocator, &registry, .{
        .sequence = 1,
        .captured_at_ns = 2,
        .limits = .{},
    });
    defer snapshot.deinit(std.testing.allocator);
    const encoded = try snapshot.encode(std.testing.allocator);
    defer std.testing.allocator.free(encoded);

    const corrupted = try std.testing.allocator.dupe(u8, encoded);
    defer std.testing.allocator.free(corrupted);
    corrupted[snapshot_header_bytes] ^= 1;
    try std.testing.expectError(
        error.ChecksumMismatch,
        MetricSnapshot.decode(std.testing.allocator, corrupted, .{}),
    );
    try std.testing.expectError(
        error.Truncated,
        MetricSnapshot.decode(std.testing.allocator, encoded[0..16], .{}),
    );
}

test "metric history evicts oldest snapshots and persists all records" {
    var registry = metrics.MetricRegistry.init(std.testing.allocator);
    defer registry.deinit();
    try registry.setGauge("rivulet_sessions", "Sessions.", 1);
    var history = try MetricHistory.init(std.testing.allocator, .{
        .maximum_snapshots = 2,
        .snapshot_limits = .{},
    });
    defer history.deinit();

    _ = try history.capture(&registry, 10);
    _ = try history.capture(&registry, 20);
    _ = try history.capture(&registry, 30);
    try std.testing.expectEqual(@as(usize, 2), history.count());
    try std.testing.expectEqual(@as(u64, 2), history.snapshots.items[0].sequence);
    try std.testing.expectEqual(@as(u64, 3), history.snapshots.items[1].sequence);

    const encoded = try history.encodeAll(std.testing.allocator);
    defer std.testing.allocator.free(encoded);
    var decoded = try MetricHistory.decodeAll(std.testing.allocator, encoded, .{
        .maximum_snapshots = 2,
        .snapshot_limits = .{},
    });
    defer decoded.deinit();
    try std.testing.expectEqual(@as(usize, 2), decoded.count());
    try std.testing.expectEqual(@as(u64, 2), decoded.snapshots.items[0].sequence);
    try std.testing.expectEqual(@as(u64, 3), decoded.snapshots.items[1].sequence);
    try std.testing.expectEqual(@as(u64, 4), decoded.next_sequence);
}

test "snapshot decoder handles every truncation and byte mutation" {
    var registry = metrics.MetricRegistry.init(std.testing.allocator);
    defer registry.deinit();
    try registry.setCounter("rivulet_mutation_total", "Mutation packets.", 5);
    var snapshot = try MetricSnapshot.capture(std.testing.allocator, &registry, .{
        .sequence = 1,
        .captured_at_ns = 2,
        .limits = .{},
    });
    defer snapshot.deinit(std.testing.allocator);
    const encoded = try snapshot.encode(std.testing.allocator);
    defer std.testing.allocator.free(encoded);

    for (0..encoded.len) |length| {
        if (MetricSnapshot.decode(std.testing.allocator, encoded[0..length], .{})) |value| {
            var decoded = value;
            decoded.deinit(std.testing.allocator);
        } else |_| {}
    }
    for (encoded, 0..) |_, index| {
        const mutated = try std.testing.allocator.dupe(u8, encoded);
        defer std.testing.allocator.free(mutated);
        mutated[index] ^= 0x80;
        if (MetricSnapshot.decode(std.testing.allocator, mutated, .{})) |value| {
            var decoded = value;
            decoded.deinit(std.testing.allocator);
        } else |_| {}
    }
}
