const std = @import("std");
const events_mod = @import("events.zig");

pub const AuditOperation = enum(u8) {
    stream_create,
    stream_update,
    stream_delete,
    session_open,
    session_close,
    shutdown_request,
    policy_denied,
    authorization_failed,

    pub fn label(self: AuditOperation) []const u8 {
        return @tagName(self);
    }
};

pub const AuditResult = enum(u8) {
    success,
    denied,
    failed,
};

/// A bounded, ordered structured audit trail. Records are copyable so callers
/// can retain a snapshot without borrowing registry-controlled resources.
pub const AuditRecord = struct {
    sequence: u64,
    operation: AuditOperation,
    result: AuditResult,
    request_id: u64,
    at_ns: u64,
    subject: events_mod.EventSubject,
    detail: [256]u8 = @splat(0),
    detail_len: u16 = 0,

    pub fn detailSlice(self: *const AuditRecord) []const u8 {
        return self.detail[0..self.detail_len];
    }
};

pub const AuditLog = struct {
    allocator: std.mem.Allocator,
    capacity: usize,
    records: std.ArrayListUnmanaged(AuditRecord) = .empty,
    next_sequence: u64 = 1,
    dropped: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) AuditLog {
        std.debug.assert(capacity != 0);
        return .{ .allocator = allocator, .capacity = capacity };
    }

    pub fn deinit(self: *AuditLog) void {
        self.records.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn record(
        self: *AuditLog,
        operation: AuditOperation,
        result: AuditResult,
        subject: events_mod.EventSubject,
        detail: []const u8,
        request_id: u64,
        at_ns: u64,
    ) error{ OutOfMemory, NameTooLong, OutOfCapacity }!u64 {
        if (detail.len > 256) return error.NameTooLong;
        if (self.records.items.len >= self.capacity) return error.OutOfCapacity;
        const sequence = self.next_sequence;
        self.next_sequence += 1;
        var audit: AuditRecord = .{
            .sequence = sequence,
            .operation = operation,
            .result = result,
            .request_id = request_id,
            .at_ns = at_ns,
            .subject = subject,
        };
        @memcpy(audit.detail[0..detail.len], detail);
        audit.detail_len = @intCast(detail.len);
        try self.records.append(self.allocator, audit);
        return sequence;
    }

    pub fn len(self: *const AuditLog) usize {
        return self.records.items.len;
    }

    pub fn latestSequence(self: *const AuditLog) u64 {
        return if (self.records.items.len == 0) self.next_sequence - 1 else self.records.items[self.records.items.len - 1].sequence;
    }

    pub fn renderPrometheus(self: *AuditLog, allocator: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        return std.fmt.allocPrint(
            allocator,
            "# HELP rivulet_audit_records_total Audited control-plane operations.\n# TYPE rivulet_audit_records_total counter\nrivulet_audit_records_total {d}\n# HELP rivulet_audit_dropped_total Audit records rejected after reaching capacity.\n# TYPE rivulet_audit_dropped_total counter\nrivulet_audit_dropped_total {d}\n",
            .{ self.records.items.len, self.dropped },
        );
    }
};

const Collector = struct {
    count: usize = 0,
};

test "audit records preserve operation order and reject beyond capacity" {
    var log = AuditLog.init(std.testing.allocator, 2);
    defer log.deinit();
    const subject = try events_mod.EventSubject.init("tenant", "live", "camera");

    _ = try log.record(.stream_create, .success, subject, "accepted", 1, 10);
    _ = try log.record(.stream_update, .success, subject, "live", 2, 20);
    try std.testing.expectError(error.OutOfCapacity, log.record(.stream_delete, .success, subject, "delete", 3, 30));
    try std.testing.expectEqual(@as(usize, 2), log.len());
    try std.testing.expectEqual(@as(u64, 1), log.records.items[0].sequence);
    try std.testing.expectEqual(@as(u64, 2), log.records.items[1].sequence);
    try std.testing.expectEqualStrings("live", log.records.items[1].detailSlice());
    try std.testing.expectEqual(@as(u64, 2), log.latestSequence());

    const metrics = try log.renderPrometheus(std.testing.allocator);
    defer std.testing.allocator.free(metrics);
    try std.testing.expect(std.mem.indexOf(u8, metrics, "rivulet_audit_records_total 2\n") != null);
    _ = Collector;
}
