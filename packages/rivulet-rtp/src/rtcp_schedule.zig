const std = @import("std");

pub const ntp_unix_epoch_offset_seconds: u64 = 2_208_988_800;
pub const ntp_era_seconds: u64 = 1 << 32;
pub const minimum_interval_us: u64 = 5_000_000;
pub const initial_minimum_interval_us: u64 = 2_500_000;
pub const sender_bandwidth_percent: u64 = 25;
pub const compensation_scaled: u64 = 1_218_282;
pub const compensation_scale: u64 = 1_000_000;

pub const Error = error{
    InvalidInterval,
    InvalidConfig,
    NotStarted,
};

pub const NtpTimestamp = struct {
    seconds: u32,
    fraction: u32,

    /// Converts Unix nanoseconds to a 32-bit wire NTP timestamp plus the
    /// explicit NTP era required to reconstruct Unix time.
    pub fn fromUnixNanoseconds(unix_ns: u64) NtpEraTimestamp {
        const unix_seconds = unix_ns / std.time.ns_per_s;
        const nanoseconds = unix_ns % std.time.ns_per_s;
        const ntp_seconds =
            unix_seconds + ntp_unix_epoch_offset_seconds;
        const fraction = (@as(u64, nanoseconds) << 32) / std.time.ns_per_s;
        return .{
            .era = @intCast(ntp_seconds >> 32),
            .timestamp = .{
                .seconds = @truncate(ntp_seconds),
                .fraction = @truncate(fraction),
            },
        };
    }

    /// Converts this 32-bit NTP timestamp in `era` to Unix nanoseconds.
    /// Era 0 covers 1900-2036; era 1 begins at the 2036 NTP rollover.
    /// Returns null before the Unix epoch or when the result exceeds u64.
    pub fn toUnixNanoseconds(self: NtpTimestamp, era: u32) ?u64 {
        const absolute_seconds: u128 =
            @as(u128, era) * @as(u128, ntp_era_seconds) +
            @as(u128, self.seconds);
        if (absolute_seconds < @as(u128, ntp_unix_epoch_offset_seconds)) {
            return null;
        }
        const unix_seconds =
            absolute_seconds - @as(u128, ntp_unix_epoch_offset_seconds);
        const fraction_ns =
            (@as(u64, self.fraction) * std.time.ns_per_s) >> 32;
        const limit =
            (std.math.maxInt(u64) - fraction_ns) / std.time.ns_per_s;
        if (unix_seconds > @as(u128, limit)) return null;
        const unix_seconds_u64: u64 = @intCast(unix_seconds);
        return unix_seconds_u64 * std.time.ns_per_s + fraction_ns;
    }
};

/// Era-aware wrapper returned by `NtpTimestamp.fromUnixNanoseconds`. RTCP SR
/// packets carry only `timestamp`; callers must retain `era` separately when
/// converting wire timestamps back to Unix time.
pub const NtpEraTimestamp = struct {
    era: u32,
    timestamp: NtpTimestamp,

    pub fn toUnixNanoseconds(self: NtpEraTimestamp) ?u64 {
        return self.timestamp.toUnixNanoseconds(self.era);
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

pub const IntervalInput = struct {
    members: u32,
    senders: u32,
    rtcp_bandwidth_octets_per_second: u64,
    we_sent: bool,
    average_rtcp_size_octets: u32,
    initial: bool,
    random: u32,
};

/// Deterministic RFC 3550 section 6.2/Appendix A.7 RTCP interval calculation
/// using caller-injected random bits in place of a platform RNG. This helper
/// is used by `Rfc3550Scheduler` and remains available for custom adapters.
pub fn computeIntervalUs(input: IntervalInput) Error!u64 {
    if (input.members == 0 or input.senders > input.members or
        input.rtcp_bandwidth_octets_per_second == 0 or
        input.average_rtcp_size_octets == 0 or
        (input.we_sent and input.senders == 0))
    {
        return error.InvalidInterval;
    }

    var bandwidth_hundredths: u128 =
        @as(u128, input.rtcp_bandwidth_octets_per_second) * 100;
    var effective_members: u64 = input.members;
    if (@as(u64, input.senders) * 4 <= input.members) {
        if (input.we_sent) {
            bandwidth_hundredths =
                bandwidth_hundredths * sender_bandwidth_percent / 100;
            effective_members = input.senders;
        } else {
            bandwidth_hundredths =
                bandwidth_hundredths * (100 - sender_bandwidth_percent) / 100;
            effective_members = input.members - input.senders;
        }
    }
    if (bandwidth_hundredths == 0 or effective_members == 0) {
        return error.InvalidInterval;
    }

    var base_interval_us: u128 =
        (@as(u128, input.average_rtcp_size_octets) *
            @as(u128, effective_members) *
            compensation_scale * 100) / bandwidth_hundredths;
    const minimum: u128 = if (input.initial)
        initial_minimum_interval_us
    else
        minimum_interval_us;
    if (base_interval_us < minimum) base_interval_us = minimum;

    const random_factor_numerator: u128 =
        (@as(u128, 1) << 31) + @as(u128, input.random);
    var interval_us = (base_interval_us * random_factor_numerator) >> 32;
    interval_us = (interval_us * compensation_scale) / compensation_scaled;
    return @intCast(@min(interval_us, std.math.maxInt(u64)));
}

/// Fixed-cadence RTCP deadline scheduler. For RFC 3550 randomized reporting use
/// `Rfc3550Scheduler`; `computeIntervalUs` remains available for custom
/// adapters.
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

pub const Rfc3550Config = struct {
    members: u32 = 1,
    senders: u32 = 0,
    rtcp_bandwidth_octets_per_second: u64 = 1_000,
    we_sent: bool = false,
    average_rtcp_size_octets: u32 = 100,
    /// Independent AVPF feedback cadence. This timer does not consume regular
    /// report random bits and is not scaled by RFC 3550 membership changes.
    feedback_interval_us: u32 = 100_000,

    pub fn validate(self: *const Rfc3550Config) Error!void {
        if (!validMembership(self.members, self.senders, self.we_sent) or
            self.rtcp_bandwidth_octets_per_second == 0 or
            self.average_rtcp_size_octets == 0 or
            self.feedback_interval_us == 0 or
            self.feedback_interval_us > 3_600_000_000)
        {
            return error.InvalidConfig;
        }
    }
};

fn validMembership(members: u32, senders: u32, we_sent: bool) bool {
    return members != 0 and senders <= members and (!we_sent or senders != 0);
}

pub const Rfc3550Snapshot = struct {
    started: bool,
    initial: bool,
    members: u32,
    senders: u32,
    we_sent: bool,
    average_rtcp_size_octets: u32,
    next_report_deadline_us: ?u64,
    last_report_us: ?u64,
    next_feedback_deadline_us: ?u64,
    sender_reports: u64,
    receiver_reports: u64,
    feedback_reports: u64,
    report_reconsiderations: u64,
    reverse_reconsiderations: u64,
};

/// RFC 3550 section 6.3/Appendix A.7 RTCP report scheduler with a separate
/// AVPF feedback timer. The caller injects monotonic time and `std.Random`.
/// Regular reports use randomized intervals, timer reconsideration, reverse
/// reconsideration on membership decrease, and the initial-report minimum.
/// BYE backoff and membership-table timeouts are outside this scheduler.
pub const Rfc3550Scheduler = struct {
    config: Rfc3550Config,
    started: bool = false,
    initial: bool = true,
    members: u32 = 0,
    senders: u32 = 0,
    we_sent: bool = false,
    pmembers: u32 = 0,
    average_rtcp_size_x16: u64 = 0,
    tp_us: u64 = 0,
    next_report_us: u64 = 0,
    last_report_us: ?u64 = null,
    last_feedback_us: u64 = 0,
    sender_reports: u64 = 0,
    receiver_reports: u64 = 0,
    feedback_reports: u64 = 0,
    report_reconsiderations: u64 = 0,
    reverse_reconsiderations: u64 = 0,

    pub fn init(config: Rfc3550Config) Error!Rfc3550Scheduler {
        try config.validate();
        return .{
            .config = config,
            .members = config.members,
            .senders = config.senders,
            .we_sent = config.we_sent,
            .pmembers = config.members,
            .average_rtcp_size_x16 = @as(u64, config.average_rtcp_size_octets) * 16,
        };
    }

    /// Starts a new scheduling epoch. `random` supplies the initial interval.
    pub fn start(
        self: *Rfc3550Scheduler,
        now_us: u64,
        random: std.Random,
    ) Error!void {
        self.started = true;
        self.initial = true;
        self.pmembers = self.members;
        self.tp_us = now_us;
        self.last_report_us = null;
        self.last_feedback_us = now_us;
        self.sender_reports = 0;
        self.receiver_reports = 0;
        self.feedback_reports = 0;
        self.report_reconsiderations = 0;
        self.reverse_reconsiderations = 0;
        const initial_interval = try self.interval(true, random.int(u32));
        self.next_report_us = now_us +| initial_interval;
    }

    /// Advances both timers. Regular reports and AVPF feedback are reported
    /// independently. `sent_report_size_octets` updates the RTCP size average
    /// when a regular report is emitted; zero leaves the average unchanged.
    pub fn poll(
        self: *Rfc3550Scheduler,
        now_us: u64,
        sent_report_size_octets: u32,
        random: std.Random,
    ) Error!Due {
        if (!self.started) return .{};
        var due: Due = .{};

        const feedback_deadline =
            self.last_feedback_us +| self.config.feedback_interval_us;
        if (now_us >= feedback_deadline) {
            due.feedback = true;
            self.last_feedback_us = now_us;
            self.feedback_reports +|= 1;
        }

        if (now_us >= self.next_report_us) {
            const reconsidered = try self.interval(
                self.initial,
                random.int(u32),
            );
            const candidate = self.tp_us +| reconsidered;
            if (candidate <= now_us) {
                if (self.we_sent) {
                    due.sender_report = true;
                    self.sender_reports +|= 1;
                } else {
                    due.receiver_report = true;
                    self.receiver_reports +|= 1;
                }
                self.tp_us = now_us;
                self.last_report_us = now_us;
                self.initial = false;
                self.updateAverageRtcpSize(sent_report_size_octets);
                const next_interval = try self.interval(false, random.int(u32));
                self.next_report_us = now_us +| next_interval;
            } else {
                self.next_report_us = candidate;
                self.report_reconsiderations +|= 1;
            }
            self.pmembers = self.members;
        }
        return due;
    }

    /// Updates membership and sender state. A decrease in `members` applies
    /// the RFC 3550 reverse-reconsideration formula to the report deadline;
    /// increases wait for the next timer expiry.
    pub fn updateMembership(
        self: *Rfc3550Scheduler,
        now_us: u64,
        members: u32,
        senders: u32,
        we_sent: bool,
    ) Error!void {
        if (!validMembership(members, senders, we_sent)) {
            return error.InvalidConfig;
        }
        self.members = members;
        self.senders = senders;
        self.we_sent = we_sent;
        if (!self.started) {
            self.pmembers = members;
            return;
        }
        if (members >= self.pmembers) return;

        const previous = self.pmembers;
        if (self.next_report_us > now_us) {
            const remaining = self.next_report_us - now_us;
            self.next_report_us =
                now_us + scaleDown(remaining, members, previous);
        } else {
            self.next_report_us = now_us;
        }
        if (now_us > self.tp_us) {
            const elapsed = now_us - self.tp_us;
            self.tp_us = now_us - scaleDown(elapsed, members, previous);
        }
        self.pmembers = members;
        self.reverse_reconsiderations +|= 1;
    }

    /// Applies the RFC 3550 average-RTCP-size update for a received RTCP
    /// packet or a sent packet not accounted for by `poll`.
    pub fn noteRtcpPacketSize(
        self: *Rfc3550Scheduler,
        packet_size_octets: u32,
    ) void {
        self.updateAverageRtcpSize(packet_size_octets);
    }

    pub fn averageRtcpSizeOctets(
        self: *const Rfc3550Scheduler,
    ) u32 {
        const rounded = (self.average_rtcp_size_x16 + 8) / 16;
        return @intCast(@min(rounded, std.math.maxInt(u32)));
    }

    pub fn nextReportDeadline(
        self: *const Rfc3550Scheduler,
    ) ?u64 {
        return if (self.started) self.next_report_us else null;
    }

    pub fn nextFeedbackDeadline(
        self: *const Rfc3550Scheduler,
    ) ?u64 {
        if (!self.started) return null;
        return self.last_feedback_us +| self.config.feedback_interval_us;
    }

    pub fn snapshot(self: *const Rfc3550Scheduler) Rfc3550Snapshot {
        return .{
            .started = self.started,
            .initial = self.initial,
            .members = self.members,
            .senders = self.senders,
            .we_sent = self.we_sent,
            .average_rtcp_size_octets = self.averageRtcpSizeOctets(),
            .next_report_deadline_us = self.nextReportDeadline(),
            .last_report_us = self.last_report_us,
            .next_feedback_deadline_us = self.nextFeedbackDeadline(),
            .sender_reports = self.sender_reports,
            .receiver_reports = self.receiver_reports,
            .feedback_reports = self.feedback_reports,
            .report_reconsiderations = self.report_reconsiderations,
            .reverse_reconsiderations = self.reverse_reconsiderations,
        };
    }

    fn interval(
        self: *const Rfc3550Scheduler,
        initial: bool,
        random: u32,
    ) Error!u64 {
        return computeIntervalUs(.{
            .members = self.members,
            .senders = self.senders,
            .rtcp_bandwidth_octets_per_second = self.config.rtcp_bandwidth_octets_per_second,
            .we_sent = self.we_sent,
            .average_rtcp_size_octets = self.averageRtcpSizeOctets(),
            .initial = initial,
            .random = random,
        });
    }

    fn updateAverageRtcpSize(
        self: *Rfc3550Scheduler,
        packet_size_octets: u32,
    ) void {
        if (packet_size_octets == 0) return;
        const current = self.average_rtcp_size_x16;
        const decayed = (current * 15 + 8) / 16;
        const updated = decayed + packet_size_octets;
        self.average_rtcp_size_x16 = @min(
            updated,
            @as(u64, std.math.maxInt(u32)) * 16,
        );
    }
};

fn scaleDown(amount: u64, numerator: u32, denominator: u32) u64 {
    return @intCast(
        (@as(u128, amount) * @as(u128, numerator)) / @as(u128, denominator),
    );
}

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
    const converted = NtpTimestamp.fromUnixNanoseconds(unix_ns);
    try std.testing.expectEqual(@as(u32, 0), converted.era);
    const round_trip = converted.toUnixNanoseconds().?;
    const difference = if (round_trip >= unix_ns) round_trip - unix_ns else unix_ns - round_trip;
    try std.testing.expect(difference <= 1);
}

test "NTP timestamp conversion handles epoch and era boundaries" {
    const epoch = NtpTimestamp.fromUnixNanoseconds(0);
    try std.testing.expectEqual(@as(u32, 0), epoch.era);
    try std.testing.expectEqual(
        @as(u32, @intCast(ntp_unix_epoch_offset_seconds)),
        epoch.timestamp.seconds,
    );
    try std.testing.expectEqual(@as(u32, 0), epoch.timestamp.fraction);
    try std.testing.expectEqual(@as(?u64, 0), epoch.toUnixNanoseconds());

    try std.testing.expect(
        (NtpTimestamp{ .seconds = 0, .fraction = 0 }).toUnixNanoseconds(0) == null,
    );
    try std.testing.expect(
        (NtpTimestamp{
            .seconds = @intCast(ntp_unix_epoch_offset_seconds - 1),
            .fraction = std.math.maxInt(u32),
        }).toUnixNanoseconds(0) == null,
    );

    const era1_start_unix_seconds: u64 =
        ntp_era_seconds - ntp_unix_epoch_offset_seconds;
    const just_before_wrap_ns: u64 =
        (era1_start_unix_seconds - 1) * std.time.ns_per_s + 999_999_999;
    const before_wrap = NtpTimestamp.fromUnixNanoseconds(just_before_wrap_ns);
    try std.testing.expectEqual(@as(u32, 0), before_wrap.era);
    try std.testing.expectEqual(@as(u32, 0xffff_ffff), before_wrap.timestamp.seconds);
    const before_round_trip = before_wrap.toUnixNanoseconds().?;
    const before_difference = if (before_round_trip >= just_before_wrap_ns)
        before_round_trip - just_before_wrap_ns
    else
        just_before_wrap_ns - before_round_trip;
    try std.testing.expect(before_difference <= 1);

    const era1_start_ns = era1_start_unix_seconds * std.time.ns_per_s;
    const after_wrap = NtpTimestamp.fromUnixNanoseconds(era1_start_ns);
    try std.testing.expectEqual(@as(u32, 1), after_wrap.era);
    try std.testing.expectEqual(@as(u32, 0), after_wrap.timestamp.seconds);
    try std.testing.expectEqual(@as(u32, 0), after_wrap.timestamp.fraction);
    try std.testing.expectEqual(@as(?u64, era1_start_ns), after_wrap.toUnixNanoseconds());
    try std.testing.expectEqual(
        @as(?u64, era1_start_ns),
        (NtpTimestamp{ .seconds = 0, .fraction = 0 }).toUnixNanoseconds(1),
    );

    const max_converted = NtpTimestamp.fromUnixNanoseconds(std.math.maxInt(u64));
    const max_round_trip = max_converted.toUnixNanoseconds().?;
    try std.testing.expect(std.math.maxInt(u64) - max_round_trip <= 1);
    try std.testing.expect(
        (NtpTimestamp{
            .seconds = std.math.maxInt(u32),
            .fraction = std.math.maxInt(u32),
        }).toUnixNanoseconds(std.math.maxInt(u32)) == null,
    );
}

test "RTCP interval honors bandwidth split, minimum and injected random" {
    const base: IntervalInput = .{
        .members = 10,
        .senders = 1,
        .rtcp_bandwidth_octets_per_second = 1_000,
        .we_sent = false,
        .average_rtcp_size_octets = 100,
        .initial = false,
        .random = 0,
    };
    try std.testing.expectEqual(@as(u64, 2_052_070), try computeIntervalUs(base));
    var high_random = base;
    high_random.random = std.math.maxInt(u32);
    try std.testing.expectEqual(@as(u64, 6_156_209), try computeIntervalUs(high_random));
    var initial = base;
    initial.initial = true;
    try std.testing.expectEqual(@as(u64, 1_026_035), try computeIntervalUs(initial));

    const sender = IntervalInput{
        .members = 10,
        .senders = 1,
        .rtcp_bandwidth_octets_per_second = 1_000,
        .we_sent = true,
        .average_rtcp_size_octets = 1_000,
        .initial = false,
        .random = 0,
    };
    var receiver = sender;
    receiver.we_sent = false;
    try std.testing.expectEqual(@as(u64, 2_052_070), try computeIntervalUs(sender));
    try std.testing.expectEqual(@as(u64, 4_924_968), try computeIntervalUs(receiver));

    var full_bandwidth = sender;
    full_bandwidth.members = 5;
    full_bandwidth.senders = 2;
    full_bandwidth.rtcp_bandwidth_octets_per_second = 100;
    try std.testing.expectEqual(@as(u64, 20_520_700), try computeIntervalUs(full_bandwidth));

    const no_minimum = IntervalInput{
        .members = 2,
        .senders = 1,
        .rtcp_bandwidth_octets_per_second = 10,
        .we_sent = false,
        .average_rtcp_size_octets = 1_000,
        .initial = false,
        .random = 0,
    };
    try std.testing.expectEqual(@as(u64, 82_082_801), try computeIntervalUs(no_minimum));
    var no_minimum_high = no_minimum;
    no_minimum_high.random = std.math.maxInt(u32);
    try std.testing.expectEqual(@as(u64, 246_248_404), try computeIntervalUs(no_minimum_high));

    try std.testing.expectError(
        error.InvalidInterval,
        computeIntervalUs(.{
            .members = 0,
            .senders = 0,
            .rtcp_bandwidth_octets_per_second = 1,
            .we_sent = false,
            .average_rtcp_size_octets = 1,
            .initial = false,
            .random = 0,
        }),
    );
    try std.testing.expectError(
        error.InvalidInterval,
        computeIntervalUs(.{
            .members = 2,
            .senders = 0,
            .rtcp_bandwidth_octets_per_second = 1,
            .we_sent = true,
            .average_rtcp_size_octets = 1,
            .initial = false,
            .random = 0,
        }),
    );
}

const TestRandom = struct {
    values: []const u32,
    index: usize = 0,

    fn fill(self: *TestRandom, buf: []u8) void {
        const value = if (self.index < self.values.len)
            self.values[self.index]
        else
            0;
        self.index += 1;
        for (buf, 0..) |*byte, i| {
            const shift: u5 = @intCast((i % 4) * 8);
            byte.* = @truncate(value >> shift);
        }
    }

    fn random(self: *TestRandom) std.Random {
        return std.Random.init(self, fill);
    }
};

test "RFC 3550 scheduler randomizes reports and switches initial state" {
    var test_random = TestRandom{ .values = &.{ 0, 0, 0 } };
    const random = test_random.random();
    var scheduler = try Rfc3550Scheduler.init(.{
        .members = 1,
        .senders = 0,
        .rtcp_bandwidth_octets_per_second = 1_000,
        .we_sent = false,
        .average_rtcp_size_octets = 1_000,
        .feedback_interval_us = 10_000_000,
    });

    try std.testing.expect(!(try scheduler.poll(1_000, 0, random)).any());
    try std.testing.expectEqual(@as(usize, 0), test_random.index);

    const start_us: u64 = 5_000_000;
    try scheduler.start(start_us, random);
    const initial_interval = try computeIntervalUs(.{
        .members = 1,
        .senders = 0,
        .rtcp_bandwidth_octets_per_second = 1_000,
        .we_sent = false,
        .average_rtcp_size_octets = 1_000,
        .initial = true,
        .random = 0,
    });
    const first_deadline = start_us + initial_interval;
    try std.testing.expectEqual(
        @as(?u64, first_deadline),
        scheduler.nextReportDeadline(),
    );
    try std.testing.expectEqual(@as(usize, 1), test_random.index);

    try std.testing.expect(!(try scheduler.poll(
        first_deadline - 1,
        200,
        random,
    )).any());
    try std.testing.expectEqual(@as(usize, 1), test_random.index);

    const due = try scheduler.poll(first_deadline, 200, random);
    try std.testing.expect(due.receiver_report);
    try std.testing.expect(!due.sender_report);
    try std.testing.expect(!due.feedback);

    const next_interval = try computeIntervalUs(.{
        .members = 1,
        .senders = 0,
        .rtcp_bandwidth_octets_per_second = 1_000,
        .we_sent = false,
        .average_rtcp_size_octets = 950,
        .initial = false,
        .random = 0,
    });
    const snapshot = scheduler.snapshot();
    try std.testing.expectEqual(@as(usize, 3), test_random.index);
    try std.testing.expect(!snapshot.initial);
    try std.testing.expectEqual(@as(u32, 950), snapshot.average_rtcp_size_octets);
    try std.testing.expectEqual(@as(u64, 1), snapshot.receiver_reports);
    try std.testing.expectEqual(@as(u64, 0), snapshot.sender_reports);
    try std.testing.expectEqual(
        @as(?u64, first_deadline + next_interval),
        snapshot.next_report_deadline_us,
    );
}

test "RFC 3550 scheduler reconsiders timers and scales down on member decrease" {
    var test_random = TestRandom{ .values = &.{ 0, std.math.maxInt(u32) } };
    const random = test_random.random();
    var scheduler = try Rfc3550Scheduler.init(.{
        .members = 10,
        .senders = 1,
        .rtcp_bandwidth_octets_per_second = 1_000,
        .we_sent = false,
        .average_rtcp_size_octets = 100,
        .feedback_interval_us = 10_000_000,
    });

    try scheduler.start(0, random);
    const initial_deadline = scheduler.nextReportDeadline().?;
    const reconsidered_interval = try computeIntervalUs(.{
        .members = 10,
        .senders = 1,
        .rtcp_bandwidth_octets_per_second = 1_000,
        .we_sent = false,
        .average_rtcp_size_octets = 100,
        .initial = true,
        .random = std.math.maxInt(u32),
    });
    try std.testing.expect(reconsidered_interval > initial_deadline);

    const due = try scheduler.poll(initial_deadline, 100, random);
    try std.testing.expect(!due.any());
    var snapshot = scheduler.snapshot();
    try std.testing.expectEqual(@as(u64, 1), snapshot.report_reconsiderations);
    try std.testing.expectEqual(@as(u64, 0), snapshot.receiver_reports);
    try std.testing.expectEqual(
        @as(?u64, reconsidered_interval),
        snapshot.next_report_deadline_us,
    );

    const now_us: u64 = 1_500_000;
    try scheduler.updateMembership(now_us, 5, 1, true);
    const remaining = reconsidered_interval - now_us;
    const expected_deadline = now_us + remaining / 2;
    snapshot = scheduler.snapshot();
    try std.testing.expectEqual(@as(u32, 5), snapshot.members);
    try std.testing.expectEqual(@as(u32, 1), snapshot.senders);
    try std.testing.expect(snapshot.we_sent);
    try std.testing.expectEqual(@as(u64, 1), snapshot.reverse_reconsiderations);
    try std.testing.expectEqual(
        @as(?u64, expected_deadline),
        snapshot.next_report_deadline_us,
    );
    try std.testing.expectEqual(
        @as(?u64, 10_000_000),
        snapshot.next_feedback_deadline_us,
    );
}

test "RFC 3550 scheduler reports SR and tracks received RTCP size" {
    var test_random = TestRandom{ .values = &.{ 0, 0, 0 } };
    const random = test_random.random();
    var scheduler = try Rfc3550Scheduler.init(.{
        .members = 4,
        .senders = 2,
        .rtcp_bandwidth_octets_per_second = 1_000,
        .we_sent = true,
        .average_rtcp_size_octets = 1_000,
        .feedback_interval_us = 10_000_000,
    });
    try scheduler.start(0, random);
    const deadline = scheduler.nextReportDeadline().?;
    const due = try scheduler.poll(deadline, 0, random);
    try std.testing.expect(due.sender_report);
    try std.testing.expect(!due.receiver_report);

    scheduler.noteRtcpPacketSize(500);
    try std.testing.expectEqual(@as(u32, 969), scheduler.averageRtcpSizeOctets());
    try std.testing.expectEqual(
        @as(u64, 1),
        scheduler.snapshot().sender_reports,
    );
}

test "RFC 3550 scheduler keeps AVPF feedback timing separate" {
    var test_random = TestRandom{ .values = &.{ 0, 0 } };
    const random = test_random.random();
    var scheduler = try Rfc3550Scheduler.init(.{
        .members = 10,
        .senders = 1,
        .rtcp_bandwidth_octets_per_second = 1_000,
        .we_sent = false,
        .average_rtcp_size_octets = 100,
        .feedback_interval_us = 100_000,
    });
    try scheduler.start(1_000_000, random);
    const report_deadline = scheduler.nextReportDeadline().?;
    try std.testing.expectEqual(
        @as(?u64, 1_100_000),
        scheduler.nextFeedbackDeadline(),
    );

    const first = try scheduler.poll(1_100_000, 0, random);
    try std.testing.expect(first.feedback);
    try std.testing.expect(!first.sender_report);
    try std.testing.expect(!first.receiver_report);
    try std.testing.expectEqual(@as(usize, 1), test_random.index);
    try std.testing.expectEqual(
        @as(?u64, report_deadline),
        scheduler.nextReportDeadline(),
    );
    try std.testing.expectEqual(
        @as(?u64, 1_200_000),
        scheduler.nextFeedbackDeadline(),
    );

    const second = try scheduler.poll(1_200_000, 0, random);
    try std.testing.expect(second.feedback);
    try std.testing.expectEqual(@as(usize, 1), test_random.index);
}

test "RFC 3550 scheduler validates configuration and membership" {
    try std.testing.expectError(
        error.InvalidConfig,
        Rfc3550Scheduler.init(.{ .members = 0 }),
    );
    try std.testing.expectError(
        error.InvalidConfig,
        Rfc3550Scheduler.init(.{ .members = 1, .senders = 2 }),
    );
    try std.testing.expectError(
        error.InvalidConfig,
        Rfc3550Scheduler.init(.{ .members = 1, .we_sent = true }),
    );
    try std.testing.expectError(
        error.InvalidConfig,
        Rfc3550Scheduler.init(.{ .rtcp_bandwidth_octets_per_second = 0 }),
    );
    try std.testing.expectError(
        error.InvalidConfig,
        Rfc3550Scheduler.init(.{ .average_rtcp_size_octets = 0 }),
    );
    try std.testing.expectError(
        error.InvalidConfig,
        Rfc3550Scheduler.init(.{ .feedback_interval_us = 0 }),
    );

    var scheduler = try Rfc3550Scheduler.init(.{});
    try std.testing.expectError(
        error.InvalidConfig,
        scheduler.updateMembership(0, 0, 0, false),
    );
    try std.testing.expectError(
        error.InvalidConfig,
        scheduler.updateMembership(0, 1, 0, true),
    );
}
