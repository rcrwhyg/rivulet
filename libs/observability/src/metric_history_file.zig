const std = @import("std");
const history_mod = @import("metric_history.zig");

pub const Config = struct {
    primary_path: []const u8,
    backup_path: ?[]const u8 = null,
    backup_generations: usize = 1,
    maximum_file_bytes: usize = 64 * 1024 * 1024,

    pub fn validate(self: *const Config) error{InvalidConfig}!void {
        if (self.primary_path.len == 0) return error.InvalidConfig;
        if (self.maximum_file_bytes < history_mod.history_header_bytes +
            history_mod.history_footer_bytes)
        {
            return error.InvalidConfig;
        }
        if (self.backup_generations > 16) return error.InvalidConfig;
        if (self.backup_path) |backup_path| {
            if (backup_path.len == 0) return error.InvalidConfig;
            if (std.mem.eql(u8, self.primary_path, backup_path)) {
                return error.InvalidConfig;
            }
        }
    }
};

/// Filesystem adapter for the sans-I/O metric history codec. The primary file
/// is replaced atomically after the encoded bytes are flushed to disk. The
/// caller-owned directory handle and Io must outlive this store.
pub const MetricHistoryFileStore = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    dir: std.Io.Dir,
    primary_path: []u8,
    backup_path: ?[]u8,
    backup_generations: usize,
    maximum_file_bytes: usize,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        dir: std.Io.Dir,
        config: Config,
    ) (std.mem.Allocator.Error || error{InvalidConfig})!MetricHistoryFileStore {
        try config.validate();
        const primary_path = try allocator.dupe(u8, config.primary_path);
        errdefer allocator.free(primary_path);
        const backup_path = if (config.backup_path) |path|
            try allocator.dupe(u8, path)
        else
            null;
        return .{
            .allocator = allocator,
            .io = io,
            .dir = dir,
            .primary_path = primary_path,
            .backup_path = backup_path,
            .backup_generations = config.backup_generations,
            .maximum_file_bytes = config.maximum_file_bytes,
        };
    }

    pub fn deinit(self: *MetricHistoryFileStore) void {
        self.allocator.free(self.primary_path);
        if (self.backup_path) |backup_path| self.allocator.free(backup_path);
        self.* = undefined;
    }

    pub fn save(self: *MetricHistoryFileStore, history: *const history_mod.MetricHistory) !void {
        const encoded = try history.encodeAll(self.allocator);
        defer self.allocator.free(encoded);
        if (encoded.len > self.maximum_file_bytes) return error.HistoryFileTooLarge;

        try self.rotateBackup();
        try self.writeAtomic(self.primary_path, encoded);
    }

    pub fn load(
        self: *MetricHistoryFileStore,
        config: history_mod.HistoryConfig,
    ) !history_mod.MetricHistory {
        return self.loadPath(self.primary_path, config);
    }

    pub const LoadOutcome = struct {
        history: history_mod.MetricHistory,
        source_generation: u7,
    };

    pub fn loadWithFallback(
        self: *MetricHistoryFileStore,
        config: history_mod.HistoryConfig,
    ) !LoadOutcome {
        var saw_corrupt_file = false;
        if (self.load(config)) |history| {
            return .{ .history = history, .source_generation = 0 };
        } else |err| switch (err) {
            error.OutOfMemory => return err,
            error.InvalidConfig => return err,
            error.FileNotFound => {},
            else => {
                if (!isRecoverableHistoryError(err)) return err;
                saw_corrupt_file = true;
            },
        }

        if (self.backup_path == null or self.backup_generations == 0) {
            if (saw_corrupt_file) return error.NoValidMetricHistory;
            return error.NoValidMetricHistory;
        }
        var generation: u7 = 1;
        while (generation <= self.backup_generations) : (generation += 1) {
            const path = try self.generationPath(generation);
            defer self.allocator.free(path);
            if (self.loadPath(path, config)) |history| {
                return .{
                    .history = history,
                    .source_generation = generation,
                };
            } else |err| switch (err) {
                error.OutOfMemory => return err,
                error.InvalidConfig => return err,
                error.FileNotFound => continue,
                else => {
                    if (!isRecoverableHistoryError(err)) return err;
                    saw_corrupt_file = true;
                },
            }
        }
        if (saw_corrupt_file) return error.NoValidMetricHistory;
        return error.NoValidMetricHistory;
    }

    fn loadPath(
        self: *MetricHistoryFileStore,
        path: []const u8,
        config: history_mod.HistoryConfig,
    ) !history_mod.MetricHistory {
        const encoded = try self.dir.readFileAlloc(
            self.io,
            path,
            self.allocator,
            .limited(self.maximum_file_bytes),
        );
        defer self.allocator.free(encoded);
        return history_mod.MetricHistory.decodeAll(self.allocator, encoded, config);
    }

    fn rotateBackup(self: *MetricHistoryFileStore) !void {
        if (self.backup_generations == 0) return;
        if (self.backup_path == null) return;
        try self.deleteExpiredGenerations();
        var generation = self.backup_generations;
        while (generation > 1) : (generation -= 1) {
            const source_path = try self.generationPath(generation - 1);
            defer self.allocator.free(source_path);
            const destination_path = try self.generationPath(generation);
            defer self.allocator.free(destination_path);
            if (std.mem.eql(u8, source_path, destination_path)) {
                return error.InvalidConfig;
            }
            std.Io.Dir.rename(
                self.dir,
                source_path,
                self.dir,
                destination_path,
                self.io,
            ) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
        }
        const backup_path = try self.generationPath(1);
        defer self.allocator.free(backup_path);
        std.Io.Dir.copyFile(
            self.dir,
            self.primary_path,
            self.dir,
            backup_path,
            self.io,
            .{
                .make_path = true,
                .replace = true,
            },
        ) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
    }

    fn deleteExpiredGenerations(self: *MetricHistoryFileStore) !void {
        var generation = self.backup_generations + 1;
        while (generation <= 16) : (generation += 1) {
            const path = try self.generationPath(generation);
            defer self.allocator.free(path);
            self.dir.deleteFile(self.io, path) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
        }
    }

    fn generationPath(self: *MetricHistoryFileStore, generation: usize) ![]u8 {
        const backup_path = self.backup_path orelse return error.InvalidConfig;
        if (generation == 0) return error.InvalidConfig;
        if (generation == 1) return self.allocator.dupe(u8, backup_path);
        return std.fmt.allocPrint(self.allocator, "{s}.{d}", .{
            backup_path,
            generation,
        });
    }

    fn writeAtomic(self: *MetricHistoryFileStore, path: []const u8, bytes: []const u8) !void {
        var atomic_file = try self.dir.createFileAtomic(self.io, path, .{
            .make_path = true,
            .replace = true,
        });
        defer atomic_file.deinit(self.io);
        try atomic_file.file.writeStreamingAll(self.io, bytes);
        try atomic_file.file.sync(self.io);
        try atomic_file.replace(self.io);
    }
};

fn isRecoverableHistoryError(err: anyerror) bool {
    return switch (err) {
        error.Truncated,
        error.TrailingData,
        error.ChecksumMismatch,
        error.UnsupportedVersion,
        error.InvalidSnapshot,
        error.SequenceOrder,
        error.SequenceExhausted,
        error.InvalidMetricValue,
        error.MetricNameTooLong,
        error.MetricHelpTooLong,
        error.TooManyMetrics,
        error.SnapshotTooLarge,
        error.TooManySnapshots,
        error.StreamTooLong,
        => true,
        else => false,
    };
}

pub const SaveConfig = struct {
    interval_ns: u64 = 30 * std.time.ns_per_s,
    retry_interval_ns: u64 = 5 * std.time.ns_per_s,
    save_on_start: bool = false,

    pub fn validate(self: *const SaveConfig) error{InvalidConfig}!void {
        if (self.interval_ns == 0 or self.retry_interval_ns == 0) {
            return error.InvalidConfig;
        }
        if (self.retry_interval_ns > self.interval_ns) return error.InvalidConfig;
    }
};

pub const SaveOutcome = enum {
    not_due,
    saved,
};

/// Adapter-owned periodic save policy. The caller supplies the monotonic clock
/// and invokes `poll`; the scheduler never owns a thread or event-loop handle.
pub const SaveScheduler = struct {
    store: *MetricHistoryFileStore,
    config: SaveConfig,
    next_deadline_ns: u64,
    successful_saves: u64 = 0,
    failed_saves: u64 = 0,
    last_saved_ns: ?u64 = null,

    pub fn init(
        store: *MetricHistoryFileStore,
        now_ns: u64,
        config: SaveConfig,
    ) error{InvalidConfig}!SaveScheduler {
        try config.validate();
        return .{
            .store = store,
            .config = config,
            .next_deadline_ns = if (config.save_on_start)
                now_ns
            else
                saturatingAdd(now_ns, config.interval_ns),
        };
    }

    pub fn nextDeadlineNs(self: *const SaveScheduler) u64 {
        return self.next_deadline_ns;
    }

    pub fn poll(
        self: *SaveScheduler,
        history: *const history_mod.MetricHistory,
        now_ns: u64,
    ) !SaveOutcome {
        if (now_ns < self.next_deadline_ns) return .not_due;
        self.store.save(history) catch |err| {
            self.failed_saves += 1;
            self.next_deadline_ns = saturatingAdd(now_ns, self.config.retry_interval_ns);
            return err;
        };
        self.successful_saves += 1;
        self.last_saved_ns = now_ns;
        self.next_deadline_ns = saturatingAdd(now_ns, self.config.interval_ns);
        return .saved;
    }
};

fn saturatingAdd(lhs: u64, rhs: u64) u64 {
    return std.math.add(u64, lhs, rhs) catch std.math.maxInt(u64);
}

test "metric history file store atomically persists and rotates history" {
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try MetricHistoryFileStore.init(
        allocator,
        std.testing.io,
        temporary.dir,
        .{
            .primary_path = "metrics.rvmh",
            .backup_path = "metrics.rvmh.bak",
            .maximum_file_bytes = 1024 * 1024,
        },
    );
    defer store.deinit();

    var registry = @import("metrics.zig").MetricRegistry.init(allocator);
    defer registry.deinit();
    try registry.setGauge("rivulet_sessions", "Sessions.", 1);
    var first_history = try history_mod.MetricHistory.init(allocator, .{});
    defer first_history.deinit();
    _ = try first_history.capture(&registry, 10);
    try store.save(&first_history);

    try registry.setGauge("rivulet_sessions", "Sessions.", 2);
    var second_history = try history_mod.MetricHistory.init(allocator, .{});
    defer second_history.deinit();
    _ = try second_history.capture(&registry, 20);
    try store.save(&second_history);

    var loaded = try store.load(.{});
    defer loaded.deinit();
    try std.testing.expectEqual(@as(usize, 1), loaded.count());
    try std.testing.expectEqual(@as(f64, 2), loaded.latest().?.metrics[0].value);

    const backup = try temporary.dir.readFileAlloc(
        std.testing.io,
        "metrics.rvmh.bak",
        allocator,
        .limited(1024 * 1024),
    );
    defer allocator.free(backup);
    var backup_history = try history_mod.MetricHistory.decodeAll(allocator, backup, .{});
    defer backup_history.deinit();
    try std.testing.expectEqual(@as(f64, 1), backup_history.latest().?.metrics[0].value);
}

test "metric history file store rejects invalid paths" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try std.testing.expectError(
        error.InvalidConfig,
        MetricHistoryFileStore.init(
            std.testing.allocator,
            std.testing.io,
            temporary.dir,
            .{
                .primary_path = "same.rvmh",
                .backup_path = "same.rvmh",
            },
        ),
    );
    try std.testing.expectError(
        error.InvalidConfig,
        MetricHistoryFileStore.init(
            std.testing.allocator,
            std.testing.io,
            temporary.dir,
            .{
                .primary_path = "metrics.rvmh",
                .backup_path = "metrics.rvmh.bak",
                .backup_generations = 17,
            },
        ),
    );
}

test "metric history file store retains multiple backup generations" {
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try MetricHistoryFileStore.init(
        allocator,
        std.testing.io,
        temporary.dir,
        .{
            .primary_path = "metrics.rvmh",
            .backup_path = "metrics.rvmh.bak",
            .backup_generations = 2,
            .maximum_file_bytes = 1024 * 1024,
        },
    );
    defer store.deinit();
    var registry = @import("metrics.zig").MetricRegistry.init(allocator);
    defer registry.deinit();

    var value: u64 = 1;
    while (value <= 3) : (value += 1) {
        try registry.setGauge("rivulet_sessions", "Sessions.", @floatFromInt(value));
        var history = try history_mod.MetricHistory.init(allocator, .{});
        defer history.deinit();
        _ = try history.capture(&registry, value);
        try store.save(&history);
    }

    try expectStoredValue(allocator, temporary.dir, "metrics.rvmh", 3);
    try expectStoredValue(allocator, temporary.dir, "metrics.rvmh.bak", 2);
    try expectStoredValue(allocator, temporary.dir, "metrics.rvmh.bak.2", 1);
    try std.testing.expectError(
        error.FileNotFound,
        temporary.dir.openFile(std.testing.io, "metrics.rvmh.bak.3", .{}),
    );
}

test "metric history file store restores the newest valid generation" {
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try MetricHistoryFileStore.init(
        allocator,
        std.testing.io,
        temporary.dir,
        .{
            .primary_path = "restore.rvmh",
            .backup_path = "restore.rvmh.bak",
            .backup_generations = 2,
            .maximum_file_bytes = 1024 * 1024,
        },
    );
    defer store.deinit();
    var registry = @import("metrics.zig").MetricRegistry.init(allocator);
    defer registry.deinit();

    var value: u64 = 1;
    while (value <= 3) : (value += 1) {
        try registry.setGauge("rivulet_sessions", "Sessions.", @floatFromInt(value));
        var history = try history_mod.MetricHistory.init(allocator, .{});
        defer history.deinit();
        _ = try history.capture(&registry, value);
        try store.save(&history);
    }
    try temporary.dir.writeFile(std.testing.io, .{
        .sub_path = "restore.rvmh",
        .data = "corrupt",
    });
    try temporary.dir.writeFile(std.testing.io, .{
        .sub_path = "restore.rvmh.bak",
        .data = "corrupt",
    });

    var restored = try store.loadWithFallback(.{});
    defer restored.history.deinit();
    try std.testing.expectEqual(@as(u7, 2), restored.source_generation);
    try std.testing.expectEqual(
        @as(f64, 1),
        restored.history.latest().?.metrics[0].value,
    );
}

test "metric history file store reports when no valid generation exists" {
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try MetricHistoryFileStore.init(
        allocator,
        std.testing.io,
        temporary.dir,
        .{ .primary_path = "missing.rvmh" },
    );
    defer store.deinit();

    try std.testing.expectError(
        error.NoValidMetricHistory,
        store.loadWithFallback(.{}),
    );
}

fn expectStoredValue(
    allocator: std.mem.Allocator,
    dir: std.Io.Dir,
    path: []const u8,
    expected: f64,
) !void {
    const encoded = try dir.readFileAlloc(
        std.testing.io,
        path,
        allocator,
        .limited(1024 * 1024),
    );
    defer allocator.free(encoded);
    var history = try history_mod.MetricHistory.decodeAll(allocator, encoded, .{});
    defer history.deinit();
    try std.testing.expectEqual(expected, history.latest().?.metrics[0].value);
}

test "metric history save scheduler persists on interval" {
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var store = try MetricHistoryFileStore.init(
        allocator,
        std.testing.io,
        temporary.dir,
        .{ .primary_path = "scheduled.rvmh" },
    );
    defer store.deinit();
    var registry = @import("metrics.zig").MetricRegistry.init(allocator);
    defer registry.deinit();
    try registry.setGauge("rivulet_sessions", "Sessions.", 4);
    var history = try history_mod.MetricHistory.init(allocator, .{});
    defer history.deinit();
    _ = try history.capture(&registry, 10);
    var scheduler = try SaveScheduler.init(&store, 0, .{
        .interval_ns = 100,
        .retry_interval_ns = 20,
    });

    try std.testing.expectEqual(
        SaveOutcome.not_due,
        try scheduler.poll(&history, 99),
    );
    try std.testing.expectEqual(SaveOutcome.saved, try scheduler.poll(&history, 100));
    try std.testing.expectEqual(@as(u64, 200), scheduler.nextDeadlineNs());
    try std.testing.expectEqual(@as(u64, 1), scheduler.successful_saves);
    try std.testing.expectEqual(@as(?u64, 100), scheduler.last_saved_ns);
    try expectStoredValue(allocator, temporary.dir, "scheduled.rvmh", 4);

    try std.testing.expectEqual(SaveOutcome.saved, try scheduler.poll(&history, 200));
    try std.testing.expectEqual(@as(u64, 2), scheduler.successful_saves);
}

test "metric history save scheduler retries after persistence failure" {
    const allocator = std.testing.allocator;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.writeFile(std.testing.io, .{
        .sub_path = "blocked",
        .data = "not a directory",
    });
    var store = try MetricHistoryFileStore.init(
        allocator,
        std.testing.io,
        temporary.dir,
        .{ .primary_path = "blocked/scheduled.rvmh" },
    );
    defer store.deinit();
    var registry = @import("metrics.zig").MetricRegistry.init(allocator);
    defer registry.deinit();
    try registry.setGauge("rivulet_sessions", "Sessions.", 1);
    var history = try history_mod.MetricHistory.init(allocator, .{});
    defer history.deinit();
    _ = try history.capture(&registry, 1);
    var scheduler = try SaveScheduler.init(&store, 0, .{
        .interval_ns = 100,
        .retry_interval_ns = 25,
        .save_on_start = true,
    });

    try std.testing.expectError(error.NotDir, scheduler.poll(&history, 0));
    try std.testing.expectEqual(@as(u64, 25), scheduler.nextDeadlineNs());
    try std.testing.expectEqual(@as(u64, 1), scheduler.failed_saves);
    try std.testing.expectEqual(@as(?u64, null), scheduler.last_saved_ns);
}
