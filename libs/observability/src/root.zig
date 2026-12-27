const std = @import("std");
const core = @import("rivulet-core");

pub const version = "0.2.0-phase2";
pub const EventEnvelope = @import("events.zig").EventEnvelope;
pub const EventBus = @import("events.zig").EventBus;
pub const EventSubject = @import("events.zig").EventSubject;
pub const EventType = @import("events.zig").EventType;
pub const Metric = @import("metrics.zig").Metric;
pub const MetricSnapshot = @import("metric_history.zig").MetricSnapshot;
pub const MetricSnapshotCaptureOptions = @import("metric_history.zig").CaptureOptions;
pub const MetricHistory = @import("metric_history.zig").MetricHistory;
pub const MetricHistoryClock = @import("metric_history.zig").Clock;
pub const MetricHistoryFileConfig = @import("metric_history_file.zig").Config;
pub const MetricHistoryFileStore = @import("metric_history_file.zig").MetricHistoryFileStore;
pub const MetricHistoryLoadOutcome =
    @import("metric_history_file.zig").MetricHistoryFileStore.LoadOutcome;
pub const MetricHistorySaveConfig = @import("metric_history_file.zig").SaveConfig;
pub const MetricHistorySaveOutcome = @import("metric_history_file.zig").SaveOutcome;
pub const MetricHistorySaveScheduler = @import("metric_history_file.zig").SaveScheduler;
pub const MetricHistoryConfig = @import("metric_history.zig").HistoryConfig;
pub const MetricHistoryError = @import("metric_history.zig").Error;
pub const MetricSnapshotLimits = @import("metric_history.zig").SnapshotLimits;
pub const MetricKind = @import("metrics.zig").MetricKind;
pub const MetricNameError = @import("metrics.zig").MetricNameError;
pub const MetricPrefixError = @import("metrics.zig").MetricPrefixError;
pub const MetricRegistry = @import("metrics.zig").MetricRegistry;
pub const PublicationError = @import("metrics.zig").PublicationError;
pub const metric_prefix_max_bytes = @import("metrics.zig").metric_prefix_max_bytes;
pub const stableIdMetricPrefix = @import("metrics.zig").stableIdMetricPrefix;
pub const validateMetricName = @import("metrics.zig").validateMetricName;
pub const validateMetricPrefix = @import("metrics.zig").validateMetricPrefix;
pub const Subscriber = @import("events.zig").Subscriber;
pub const AuditLog = @import("audit.zig").AuditLog;
pub const AuditOperation = @import("audit.zig").AuditOperation;
pub const AuditRecord = @import("audit.zig").AuditRecord;
pub const AuditResult = @import("audit.zig").AuditResult;
pub const writeSseEvent = @import("events.zig").writeSseEvent;

comptime {
    _ = EventEnvelope;
    _ = EventBus;
    _ = EventSubject;
    _ = EventType;
    _ = Metric;
    _ = MetricSnapshot;
    _ = MetricSnapshotCaptureOptions;
    _ = MetricHistory;
    _ = MetricHistoryClock;
    _ = MetricHistoryFileConfig;
    _ = MetricHistoryFileStore;
    _ = MetricHistoryLoadOutcome;
    _ = MetricHistorySaveConfig;
    _ = MetricHistorySaveOutcome;
    _ = MetricHistorySaveScheduler;
    _ = MetricHistoryConfig;
    _ = MetricHistoryError;
    _ = MetricSnapshotLimits;
    _ = MetricKind;
    _ = MetricNameError;
    _ = MetricPrefixError;
    _ = MetricRegistry;
    _ = PublicationError;
    _ = metric_prefix_max_bytes;
    _ = stableIdMetricPrefix;
    _ = validateMetricName;
    _ = validateMetricPrefix;
    _ = Subscriber;
    _ = AuditLog;
    _ = AuditOperation;
    _ = AuditRecord;
    _ = AuditResult;
    _ = writeSseEvent;
}

test "observability module exposes the phase version" {
    try std.testing.expectEqualStrings("0.2.0-phase2", version);
}
