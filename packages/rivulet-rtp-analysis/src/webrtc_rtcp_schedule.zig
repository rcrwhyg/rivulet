const std = @import("std");

pub const ntp_unix_epoch_offset_seconds: u64 = 2_208_988_800;

pub const Error = error{
    InvalidInterval,
    NotStarted,
};

pub const NtpTimestamp = struct {
    seconds: u32,
    fraction: u32,

    pub fn fromUnixNanoseconds(unix_ns: u64) NtpTimestamp {
        const unix_seconds = unix_ns / std.time.ns_per_s;
        const nanoseconds = unix_ns % std.time.ns_per_s;
        const ntp_seconds = unix_seconds + ntp_unix_epoch_offset_seconds;
        const fraction = (@as(u64, nanoseconds) << 32) / std.time.ns_per_s;
        return .{
            .seconds = @truncate(ntp_seconds),
            .fraction = @truncate(fraction),
        };
    }

    pub fn toUnixNanoseconds(self: NtpTimestamp) u64 {
        const unix_seconds = @as(u64, self.seconds) - ntp_unix_epoch_offset_seconds;
        const nanoseconds = (@as(u64, self.fraction) * std.time.ns_per_s) >> 32;
        return unix_seconds * std.time.ns_per_s + nanoseconds;
    }
};

pub const Config = struct {
    sender_report_interval_us: u32 = 1_000_000,
    receiver_report_interval_us: u32 = 1_000_000,
    feedback_interval_us: u32 = 100_000,

    pub fn validate(self: *const Config) Error!void {
        if (self.sender_report_interval_us == 0 or
            self.sender_report_interval_us > 3_600_000_000) return error.InvalidInterval;
        if (self.receiver_report_interval_us == 0 or
            self.receiver_report_interval_us > 3_600_000_000) return error.InvalidInterval;
        if (self.feedback_interval_us == 0 or
            self.feedback_interval_us > 3_600_000_000) return error.InvalidInterval;
    }
};

pub const Due = packed struct(u3) {
    sender_report: bool = false,
    receiver_report: bool = false,
    feedback: bool = false,

    pub fn any(self: Due) bool {
        return self.sender_report or self.receiver_report or self.feedback;
    }
};

pub const Scheduler = struct {
    config: Config,
    started: bool = false,
    last_sender_us: u64 = 0,
    last_receiver_us: u64 = 0,
    last_feedback_us: u64 = 0,
    sender_reports: u64 = 0,
    receiver_reports: u64 = 0,
    feedback_reports: u64 = 0,

    pub fn init(config: Config) Error!Scheduler {
        try config.validate();
        return .{ .config = config };
    }

    pub fn start(self: *Scheduler, now_us: u64) void {
        self.started = true;
        self.last_sender_us = now_us;
        self.last_receiver_us = now_us;
        self.last_feedback_us = now_us;
    }

    /// Reports due work and advances report deadlines. The adapter remains
    /// responsible for generating, protecting and transmitting the reports.
    pub fn poll(self: *Scheduler, now_us: u64) Due {
        if (!self.started) return .{};
        var due: Due = .{};
        if (now_us -| self.last_sender_us >= self.config.sender_report_interval_us) {
            due.sender_report = true;
            self.last_sender_us = now_us;
            self.sender_reports += 1;
        }
        if (now_us -| self.last_receiver_us >= self.config.receiver_report_interval_us) {
            due.receiver_report = true;
            self.last_receiver_us = now_us;
            self.receiver_reports += 1;
        }
        if (now_us -| self.last_feedback_us >= self.config.feedback_interval_us) {
            due.feedback = true;
            self.last_feedback_us = now_us;
            self.feedback_reports += 1;
        }
        return due;
    }

    pub fn nextSenderDeadline(self: *const Scheduler) ?u64 {
        if (!self.started) return null;
        return self.last_sender_us + self.config.sender_report_interval_us;
    }

    pub fn nextReceiverDeadline(self: *const Scheduler) ?u64 {
        if (!self.started) return null;
        return self.last_receiver_us + self.config.receiver_report_interval_us;
    }

    pub fn nextFeedbackDeadline(self: *const Scheduler) ?u64 {
        if (!self.started) return null;
        return self.last_feedback_us + self.config.feedback_interval_us;
    }
};

test "RTCP scheduler reports independent SR and RR deadlines" {
    var scheduler = try Scheduler.init(.{
        .sender_report_interval_us = 100,
        .receiver_report_interval_us = 250,
        .feedback_interval_us = 175,
    });
    try std.testing.expect(!scheduler.poll(50).any());
    scheduler.start(1_000);
    try std.testing.expectEqual(@as(?u64, 1_100), scheduler.nextSenderDeadline());
    try std.testing.expectEqual(@as(?u64, 1_175), scheduler.nextFeedbackDeadline());
    try std.testing.expect(!scheduler.poll(1_099).any());
    const first = scheduler.poll(1_100);
    try std.testing.expect(first.sender_report);
    try std.testing.expect(!first.receiver_report);
    try std.testing.expect(!first.feedback);
    const second = scheduler.poll(1_250);
    try std.testing.expect(second.sender_report);
    try std.testing.expect(second.receiver_report);
    try std.testing.expect(second.feedback);
    try std.testing.expectEqual(@as(u64, 2), scheduler.sender_reports);
    try std.testing.expectEqual(@as(u64, 1), scheduler.receiver_reports);
    try std.testing.expectEqual(@as(u64, 1), scheduler.feedback_reports);
}

test "NTP timestamp conversion preserves Unix nanoseconds within precision" {
    const unix_ns: u64 = 1_700_000_000 * std.time.ns_per_s + 500_000_000;
    const ntp = NtpTimestamp.fromUnixNanoseconds(unix_ns);
    const round_trip = ntp.toUnixNanoseconds();
    const difference = if (round_trip >= unix_ns) round_trip - unix_ns else unix_ns - round_trip;
    try std.testing.expect(difference <= 1);
}
