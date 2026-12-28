//! Sans-I/O RTP/RTCP session analysis: sequence/timestamp unwrapping, bounded
//! per-SSRC statistics, RTP/RTCP correlation, events and snapshots.

const std = @import("std");
const rtp = @import("root.zig");
const rtcp_mod = @import("rtcp.zig");
const feedback = @import("rtcp_feedback.zig");
const schedule = @import("rtcp_schedule.zig");

pub const Error = error{
    InvalidClockRate,
    InvalidConfig,
};

pub const max_streams: usize = 32;
pub const max_cname_bytes: usize = 64;
pub const reorder_window: usize = 128;
pub const default_max_dropout: u16 = 3_000;
pub const default_max_misorder: u16 = 100;
pub const default_min_sequential: u8 = 2;
pub const default_max_timestamp_step: u32 = 0x4000_0000;
pub const default_timestamp_skew_tolerance_us: u64 = 2_000_000;

pub const AdmissionMode = enum {
    rfc3550,
    permissive,
};

pub const SequenceConfig = struct {
    max_dropout: u16 = default_max_dropout,
    max_misorder: u16 = default_max_misorder,
    min_sequential: u8 = default_min_sequential,
    admission: AdmissionMode = .rfc3550,

    pub fn validate(self: *const SequenceConfig) Error!void {
        if (self.max_dropout == 0 or self.max_dropout >= 0x8000) {
            return error.InvalidConfig;
        }
        if (@as(usize, self.max_misorder) >= reorder_window) {
            return error.InvalidConfig;
        }
        if (self.min_sequential == 0) {
            return error.InvalidConfig;
        }
    }
};

pub const TimestampConfig = struct {
    max_forward_step: u32 = default_max_timestamp_step,
    max_backward_step: u32 = default_max_timestamp_step,
};

pub const SessionConfig = struct {
    sequence: SequenceConfig = .{},
    timestamp: TimestampConfig = .{},
    /// Maximum difference between the RTP timestamp delta and the delta
    /// implied by arrival time before SessionAnalyzer marks a discontinuity.
    timestamp_skew_tolerance_us: u64 = default_timestamp_skew_tolerance_us,

    pub fn validate(self: *const SessionConfig) Error!void {
        try self.sequence.validate();
    }
};

const ReorderWindow = struct {
    words: [2]u64 = .{ 0, 0 },

    fn clear(self: *ReorderWindow) void {
        self.words = .{ 0, 0 };
    }

    fn shiftLeft(self: *ReorderWindow, amount: usize) void {
        if (amount == 0) return;
        if (amount >= reorder_window) {
            self.clear();
            return;
        }
        if (amount < 64) {
            const shift: u6 = @intCast(amount);
            self.words[1] = (self.words[1] << shift) |
                (self.words[0] >> @intCast(64 - amount));
            self.words[0] <<= shift;
        } else {
            self.words[1] = self.words[0] << @intCast(amount - 64);
            self.words[0] = 0;
        }
    }

    fn get(self: *const ReorderWindow, offset: usize) bool {
        if (offset >= reorder_window) return false;
        const word = offset / 64;
        const bit: u6 = @intCast(offset % 64);
        return (self.words[word] & (@as(u64, 1) << bit)) != 0;
    }

    fn set(self: *ReorderWindow, offset: usize) void {
        if (offset >= reorder_window) return;
        const word = offset / 64;
        const bit: u6 = @intCast(offset % 64);
        self.words[word] |= @as(u64, 1) << bit;
    }
};

pub const SequenceStatus = enum {
    probation,
    initialized,
    accepted,
    gap,
    reordered,
    duplicate,
    discontinuity,
    rejected_jump,
};

pub const SequenceObservation = struct {
    status: SequenceStatus,
    sequence: u16,
    admitted: bool,
    extended_sequence: ?u64,
    gap_packets: u32,
    lost_packets: u64,
};

/// Epoch fields (`base`, `highest`, `expected`, `unique`, `lost`) reset on an
/// admitted discontinuity; lifetime counters remain cumulative. `admitted`
/// reports whether the source has passed probation and accepts packets.
pub const SequenceSnapshot = struct {
    initialized: bool,
    admitted: bool,
    probation_remaining: u8,
    bad_sequence_pending: bool,
    base_extended: u64,
    highest_extended: u64,
    expected_packets: u64,
    unique_packets: u64,
    lost_packets: u64,
    observed_packets: u64,
    admitted_packets: u64,
    rejected_packets: u64,
    probation_packets: u64,
    unconfirmed_jump_packets: u64,
    duplicate_packets: u64,
    reordered_packets: u64,
    discontinuity_count: u64,
};

/// Per-stream RTP sequence tracker and receiver admission gate. The default
/// `.rfc3550` mode implements RFC 3550 Appendix A.1 probation, `bad_seq`
/// storage, and two-consecutive-packet re-synchronization. `.permissive`
/// preserves analysis-only immediate re-synchronization for legacy callers.
pub const SequenceUnwrapper = struct {
    config: SequenceConfig = .{},
    initialized: bool = false,
    admitted: bool = false,
    probation_remaining: u8 = 0,
    probation_sequence: u16 = 0,
    bad_sequence_pending: bool = false,
    bad_sequence: u16 = 0,
    base_extended: u64 = 0,
    highest_extended: u64 = 0,
    received_unique: u64 = 0,
    observed_packets: u64 = 0,
    admitted_packets: u64 = 0,
    rejected_packets: u64 = 0,
    probation_packets: u64 = 0,
    unconfirmed_jump_packets: u64 = 0,
    duplicates: u64 = 0,
    reordered: u64 = 0,
    discontinuities: u64 = 0,
    window: ReorderWindow = .{},

    pub fn init(config: SequenceConfig) Error!SequenceUnwrapper {
        try config.validate();
        return .{ .config = config };
    }

    pub fn observe(self: *SequenceUnwrapper, sequence: u16) SequenceObservation {
        self.observed_packets +|= 1;
        return switch (self.config.admission) {
            .rfc3550 => self.observeRfc3550(sequence),
            .permissive => self.observePermissive(sequence),
        };
    }

    fn observePermissive(
        self: *SequenceUnwrapper,
        sequence: u16,
    ) SequenceObservation {
        if (!self.initialized) {
            self.initialized = true;
            self.admitted = true;
            self.base_extended = sequence;
            self.highest_extended = sequence;
            self.received_unique = 1;
            self.window.clear();
            self.window.set(0);
            self.admitted_packets +|= 1;
            return .{
                .status = .initialized,
                .sequence = sequence,
                .admitted = true,
                .extended_sequence = sequence,
                .gap_packets = 0,
                .lost_packets = self.lostPackets(),
            };
        }

        const highest_mod: u16 = @truncate(self.highest_extended);
        const forward: u16 = sequence -% highest_mod;
        if (forward == 0) {
            self.duplicates +|= 1;
            self.admitted_packets +|= 1;
            return .{
                .status = .duplicate,
                .sequence = sequence,
                .admitted = true,
                .extended_sequence = self.highest_extended,
                .gap_packets = 0,
                .lost_packets = self.lostPackets(),
            };
        }

        if (forward < 0x8000) {
            if (forward > self.config.max_dropout) {
                self.base_extended = self.highest_extended + @as(u64, forward);
                self.highest_extended = self.base_extended;
                self.received_unique = 1;
                self.window.clear();
                self.window.set(0);
                self.discontinuities +|= 1;
                self.admitted_packets +|= 1;
                return .{
                    .status = .discontinuity,
                    .sequence = sequence,
                    .admitted = true,
                    .extended_sequence = self.base_extended,
                    .gap_packets = @as(u32, forward) - 1,
                    .lost_packets = self.lostPackets(),
                };
            }

            self.window.shiftLeft(forward);
            self.window.set(0);
            self.highest_extended += @as(u64, forward);
            self.received_unique +|= 1;
            self.admitted_packets +|= 1;
            return .{
                .status = if (forward == 1) .accepted else .gap,
                .sequence = sequence,
                .admitted = true,
                .extended_sequence = self.highest_extended,
                .gap_packets = if (forward > 1) @as(u32, forward) - 1 else 0,
                .lost_packets = self.lostPackets(),
            };
        }

        const backward: u16 = 0 -% forward;
        const epoch_span = self.highest_extended - self.base_extended;
        if (backward <= self.config.max_misorder and
            @as(u64, backward) <= epoch_span)
        {
            const offset: usize = backward;
            const extended = self.highest_extended -| @as(u64, backward);
            if (self.window.get(offset)) {
                self.duplicates +|= 1;
                self.admitted_packets +|= 1;
                return .{
                    .status = .duplicate,
                    .sequence = sequence,
                    .admitted = true,
                    .extended_sequence = extended,
                    .gap_packets = 0,
                    .lost_packets = self.lostPackets(),
                };
            }
            self.window.set(offset);
            self.received_unique +|= 1;
            self.reordered +|= 1;
            self.admitted_packets +|= 1;
            return .{
                .status = .reordered,
                .sequence = sequence,
                .admitted = true,
                .extended_sequence = extended,
                .gap_packets = 0,
                .lost_packets = self.lostPackets(),
            };
        }

        const forward_distance: u64 = 0x1_0000 - @as(u64, backward);
        self.base_extended = self.highest_extended + forward_distance;
        self.highest_extended = self.base_extended;
        self.received_unique = 1;
        self.window.clear();
        self.window.set(0);
        self.discontinuities +|= 1;
        self.admitted_packets +|= 1;
        return .{
            .status = .discontinuity,
            .sequence = sequence,
            .admitted = true,
            .extended_sequence = self.base_extended,
            .gap_packets = 0,
            .lost_packets = self.lostPackets(),
        };
    }

    fn observeRfc3550(
        self: *SequenceUnwrapper,
        sequence: u16,
    ) SequenceObservation {
        if (!self.initialized) {
            self.initialized = true;
            self.probation_sequence = sequence;
            if (self.config.min_sequential == 1) {
                return self.admitInitial(sequence);
            }
            self.probation_remaining = self.config.min_sequential - 1;
            return self.rejectProbation(sequence);
        }

        if (!self.admitted) {
            if (sequence == self.probation_sequence +% 1) {
                self.probation_remaining -= 1;
                self.probation_sequence = sequence;
                if (self.probation_remaining == 0) {
                    return self.admitInitial(sequence);
                }
            } else {
                self.probation_remaining = self.config.min_sequential - 1;
                self.probation_sequence = sequence;
            }
            return self.rejectProbation(sequence);
        }

        const highest_mod: u16 = @truncate(self.highest_extended);
        const udelta: u16 = sequence -% highest_mod;

        // RFC 3550 Appendix A.1: udelta < MAX_DROPOUT is an admissible gap.
        if (udelta < self.config.max_dropout) {
            if (udelta == 0) {
                self.duplicates +|= 1;
                self.admitted_packets +|= 1;
                return .{
                    .status = .duplicate,
                    .sequence = sequence,
                    .admitted = true,
                    .extended_sequence = self.highest_extended,
                    .gap_packets = 0,
                    .lost_packets = self.lostPackets(),
                };
            }
            const advance: usize = udelta;
            self.window.shiftLeft(advance);
            self.window.set(0);
            self.highest_extended += @as(u64, advance);
            self.received_unique +|= 1;
            self.admitted_packets +|= 1;
            return .{
                .status = if (advance == 1) .accepted else .gap,
                .sequence = sequence,
                .admitted = true,
                .extended_sequence = self.highest_extended,
                .gap_packets = if (advance > 1)
                    @as(u32, @intCast(advance - 1))
                else
                    0,
                .lost_packets = self.lostPackets(),
            };
        }

        // RFC 3550 Appendix A.1: large jump candidates require two
        // consecutive packets before the new sequence epoch is admitted.
        const misorder_limit: u32 =
            0x1_0000 - @as(u32, self.config.max_misorder);
        if (@as(u32, udelta) <= misorder_limit) {
            if (self.bad_sequence_pending and sequence == self.bad_sequence) {
                self.bad_sequence_pending = false;
                self.base_extended = self.highest_extended + @as(u64, udelta);
                self.highest_extended = self.base_extended;
                self.received_unique = 1;
                self.window.clear();
                self.window.set(0);
                self.discontinuities +|= 1;
                self.admitted_packets +|= 1;
                return .{
                    .status = .discontinuity,
                    .sequence = sequence,
                    .admitted = true,
                    .extended_sequence = self.base_extended,
                    .gap_packets = 0,
                    .lost_packets = self.lostPackets(),
                };
            }
            self.bad_sequence_pending = true;
            self.bad_sequence = sequence +% 1;
            self.unconfirmed_jump_packets +|= 1;
            self.rejected_packets +|= 1;
            return .{
                .status = .rejected_jump,
                .sequence = sequence,
                .admitted = false,
                .extended_sequence = null,
                .gap_packets = 0,
                .lost_packets = self.lostPackets(),
            };
        }

        const backward: u16 = 0 -% udelta;
        const epoch_span = self.highest_extended - self.base_extended;
        self.admitted_packets +|= 1;
        if (@as(u64, backward) <= epoch_span) {
            const offset: usize = backward;
            const extended = self.highest_extended - @as(u64, backward);
            if (self.window.get(offset)) {
                self.duplicates +|= 1;
                return .{
                    .status = .duplicate,
                    .sequence = sequence,
                    .admitted = true,
                    .extended_sequence = extended,
                    .gap_packets = 0,
                    .lost_packets = self.lostPackets(),
                };
            }
            self.window.set(offset);
            self.received_unique +|= 1;
            self.reordered +|= 1;
            return .{
                .status = .reordered,
                .sequence = sequence,
                .admitted = true,
                .extended_sequence = extended,
                .gap_packets = 0,
                .lost_packets = self.lostPackets(),
            };
        }
        self.duplicates +|= 1;
        return .{
            .status = .duplicate,
            .sequence = sequence,
            .admitted = true,
            .extended_sequence = null,
            .gap_packets = 0,
            .lost_packets = self.lostPackets(),
        };
    }

    fn admitInitial(
        self: *SequenceUnwrapper,
        sequence: u16,
    ) SequenceObservation {
        self.admitted = true;
        self.probation_remaining = 0;
        self.bad_sequence_pending = false;
        self.base_extended = sequence;
        self.highest_extended = sequence;
        self.received_unique = 1;
        self.window.clear();
        self.window.set(0);
        self.admitted_packets +|= 1;
        return .{
            .status = .initialized,
            .sequence = sequence,
            .admitted = true,
            .extended_sequence = sequence,
            .gap_packets = 0,
            .lost_packets = self.lostPackets(),
        };
    }

    fn rejectProbation(
        self: *SequenceUnwrapper,
        sequence: u16,
    ) SequenceObservation {
        self.probation_packets +|= 1;
        self.rejected_packets +|= 1;
        return .{
            .status = .probation,
            .sequence = sequence,
            .admitted = false,
            .extended_sequence = null,
            .gap_packets = 0,
            .lost_packets = self.lostPackets(),
        };
    }

    pub fn expectedPackets(self: *const SequenceUnwrapper) u64 {
        if (!self.admitted) return 0;
        return self.highest_extended - self.base_extended + 1;
    }

    pub fn lostPackets(self: *const SequenceUnwrapper) u64 {
        const expected = self.expectedPackets();
        return if (expected > self.received_unique) expected - self.received_unique else 0;
    }

    pub fn snapshot(self: *const SequenceUnwrapper) SequenceSnapshot {
        return .{
            .initialized = self.initialized,
            .admitted = self.admitted,
            .probation_remaining = self.probation_remaining,
            .bad_sequence_pending = self.bad_sequence_pending,
            .base_extended = self.base_extended,
            .highest_extended = self.highest_extended,
            .expected_packets = self.expectedPackets(),
            .unique_packets = self.received_unique,
            .lost_packets = self.lostPackets(),
            .observed_packets = self.observed_packets,
            .admitted_packets = self.admitted_packets,
            .rejected_packets = self.rejected_packets,
            .probation_packets = self.probation_packets,
            .unconfirmed_jump_packets = self.unconfirmed_jump_packets,
            .duplicate_packets = self.duplicates,
            .reordered_packets = self.reordered,
            .discontinuity_count = self.discontinuities,
        };
    }
};

pub const TimestampStatus = enum {
    initialized,
    in_order,
    reordered,
    discontinuity,
};

pub const TimestampObservation = struct {
    raw: u32,
    extended: i64,
    delta: i32,
    status: TimestampStatus,
};

/// Epoch fields (`base_raw`, `base_extended`, `last_*`, `highest_extended`)
/// reset on a discontinuity; `discontinuity_count` is a lifetime counter.
pub const TimestampSnapshot = struct {
    initialized: bool,
    base_raw: u32,
    base_extended: i64,
    last_raw: u32,
    last_extended: i64,
    highest_extended: i64,
    discontinuity_count: u64,
};

pub const TimestampUnwrapper = struct {
    config: TimestampConfig = .{},
    initialized: bool = false,
    base_raw: u32 = 0,
    base_extended: i64 = 0,
    last_raw: u32 = 0,
    last_extended: i64 = 0,
    highest_extended: i64 = 0,
    discontinuities: u64 = 0,

    pub fn init(config: TimestampConfig) TimestampUnwrapper {
        return .{ .config = config };
    }

    pub fn observe(self: *TimestampUnwrapper, raw: u32) TimestampObservation {
        return self.observeWithDiscontinuity(raw, false);
    }

    fn observeWithDiscontinuity(
        self: *TimestampUnwrapper,
        raw: u32,
        force_discontinuity: bool,
    ) TimestampObservation {
        if (!self.initialized) {
            self.initialized = true;
            self.base_raw = raw;
            self.base_extended = raw;
            self.last_raw = raw;
            self.last_extended = self.base_extended;
            self.highest_extended = self.base_extended;
            return .{
                .raw = raw,
                .extended = self.last_extended,
                .delta = 0,
                .status = .initialized,
            };
        }

        const delta_unsigned = raw -% self.last_raw;
        const delta_signed: i32 = @bitCast(delta_unsigned);
        const delta_wide: i64 = delta_signed;
        const magnitude: u32 = @intCast(if (delta_wide < 0) -delta_wide else delta_wide);
        const status: TimestampStatus = if (delta_signed >= 0)
            (if (magnitude <= self.config.max_forward_step)
                .in_order
            else
                .discontinuity)
        else
            (if (magnitude <= self.config.max_backward_step)
                .reordered
            else
                .discontinuity);
        if (force_discontinuity or status == .discontinuity) {
            self.discontinuities +|= 1;
            self.base_raw = raw;
            self.base_extended = self.highest_extended + 1;
            self.last_raw = raw;
            self.last_extended = self.base_extended;
            self.highest_extended = self.base_extended;
            return .{
                .raw = raw,
                .extended = self.base_extended,
                .delta = delta_signed,
                .status = .discontinuity,
            };
        }
        self.last_raw = raw;
        self.last_extended += delta_wide;
        if (self.last_extended > self.highest_extended) {
            self.highest_extended = self.last_extended;
        }
        return .{
            .raw = raw,
            .extended = self.last_extended,
            .delta = delta_signed,
            .status = status,
        };
    }

    pub fn snapshot(self: *const TimestampUnwrapper) TimestampSnapshot {
        return .{
            .initialized = self.initialized,
            .base_raw = self.base_raw,
            .base_extended = self.base_extended,
            .last_raw = self.last_raw,
            .last_extended = self.last_extended,
            .highest_extended = self.highest_extended,
            .discontinuity_count = self.discontinuities,
        };
    }
};

pub const RtpArrival = struct {
    monotonic_us: u64,
    clock_rate: u32,
};

pub const RtcpArrival = struct {
    monotonic_us: u64,
    /// Optional Unix wall clock at arrival. RTT samples are produced only
    /// when this value is present.
    unix_ns: ?u64 = null,
};

pub const SenderReportInfo = struct {
    ntp: schedule.NtpTimestamp,
    middle32: u32,
    rtp_timestamp: u32,
    packet_count: u32,
    octet_count: u32,
    arrival_monotonic_us: u64,
    arrival_unix_ns: ?u64,
};

pub const ReceptionReportInfo = struct {
    reporter_ssrc: u32,
    source_ssrc: u32,
    fraction_lost: u8,
    cumulative_lost: i32,
    extended_highest_sequence: u32,
    jitter: u32,
    last_sender_report: u32,
    delay_since_last_sender_report: u32,
    arrival_monotonic_us: u64,
    arrival_ntp_middle32: ?u32,
    round_trip_ticks: ?u32,
};

pub const RtpEventKind = enum {
    probation,
    new_stream,
    accepted,
    gap,
    reordered,
    duplicate,
    discontinuity,
    rejected_jump,
    table_full,
};

/// Structured per-packet analysis event suitable for NDJSON mapping.
/// `admitted` is false for probation or `bad_seq` rejections; rejected events
/// report identity/sequence metadata but do not advance media or timing stats.
pub const RtpEvent = struct {
    kind: RtpEventKind,
    stream_index: ?usize = null,
    admitted: bool = false,
    ssrc: u32,
    sequence: u16,
    extended_sequence: ?u64 = null,
    gap_packets: u32 = 0,
    lost_packets: u64 = 0,
    timestamp: u32,
    extended_timestamp: ?i64 = null,
    timestamp_delta: i32 = 0,
    timestamp_status: ?TimestampStatus = null,
    arrival_interval_us: ?u64 = null,
    arrival_clock_regressed: bool = false,
    jitter: u32 = 0,
    new_csrcs: u32 = 0,
    csrc_table_full: bool = false,
};

/// Structured per-RTCP-compound analysis event suitable for NDJSON mapping.
pub const RtcpEvent = struct {
    sender_reports: u32 = 0,
    receiver_reports: u32 = 0,
    reports_read: u32 = 0,
    sdes_chunks: u32 = 0,
    cname_updates: u32 = 0,
    bye_sources: u32 = 0,
    feedback_packets: u32 = 0,
    feedback_targets: u32 = 0,
    application_packets: u32 = 0,
    unknown_packets: u32 = 0,
    rtt_samples: u32 = 0,
    table_full: bool = false,
    arrival_ntp_middle32: ?u32 = null,
};

pub const SenderReportEvent = struct {
    sender_ssrc: u32,
    report_count: u32,
    ntp: schedule.NtpTimestamp,
    rtp_timestamp: u32,
    packet_count: u32,
    octet_count: u32,
};

pub const ReceiverReportEvent = struct {
    sender_ssrc: u32,
    report_count: u32,
};

pub const SourceDescriptionEvent = struct {
    source_ssrc: u32,
    item_count: u32,
    cname_len: u8,
    cname: [max_cname_bytes]u8,
    cname_truncated: bool,
};

pub const ByeEvent = struct {
    source_ssrc: u32,
};

pub const ApplicationEvent = struct {
    source_ssrc: u32,
    name: [4]u8,
    payload_len: usize,
};

pub const FeedbackKind = enum {
    nack,
    pli,
    fir,
    remb,
    unknown,
};

pub const FeedbackEvent = struct {
    sender_ssrc: u32,
    media_ssrc: u32,
    packet_type: u8,
    fmt: u5,
    kind: FeedbackKind,
};

pub const FeedbackTargetEvent = struct {
    sender_ssrc: u32,
    target_ssrc: u32,
    packet_type: u8,
    fmt: u5,
    kind: FeedbackKind,
    bitrate: u32,
};

pub const UnknownRtcpEvent = struct {
    packet_type: u8,
    size: usize,
};

/// Detailed per-packet/per-report RTCP event with value-only payloads for
/// deterministic JSON/NDJSON emission and replay.
pub const RtcpDetailEvent = union(enum) {
    sender_report: SenderReportEvent,
    receiver_report: ReceiverReportEvent,
    report_block: ReceptionReportInfo,
    source_description: SourceDescriptionEvent,
    bye: ByeEvent,
    application: ApplicationEvent,
    feedback: FeedbackEvent,
    feedback_target: FeedbackTargetEvent,
    unknown: UnknownRtcpEvent,
};

/// Detailed event emission result. `total` counts all generated events,
/// `written` is bounded by the output slice length, and `overflow` is true
/// when the slice could not hold every event. The aggregate is always complete.
pub const RtcpDetailResult = struct {
    aggregate: RtcpEvent,
    written: usize,
    total: usize,
    overflow: bool,
};

pub const SessionSnapshot = struct {
    stream_count: usize,
    /// Total RTP packets presented to the analyzer, including rejected ones.
    rtp_packets: u64,
    /// Packets admitted by the per-stream sequence gate.
    admitted_rtp_packets: u64,
    /// Packets rejected by probation or unconfirmed sequence jumps.
    rejected_rtp_packets: u64,
    rtcp_packets: u64,
    sender_reports: u64,
    receiver_reports: u64,
    reports_read: u64,
    sdes_chunks: u64,
    feedback_packets: u64,
    feedback_targets: u64,
    rtt_samples: u64,
    table_full_drops: u64,
    recycled_streams: u64,
};

pub const StreamSnapshot = struct {
    ssrc: u32,
    has_rtp: bool,
    has_sender_report: bool,
    has_receiver_report: bool,
    has_cname: bool,
    seen_as_csrc: bool,
    has_feedback: bool,
    /// Slot-reuse hint set by BYE; not a timed retirement flag.
    bye_seen: bool,
    payload_type: u7,
    payload_type_changes: u32,
    clock_rate: u32,
    clock_rate_changes: u32,
    sequence: SequenceSnapshot,
    timestamp: TimestampSnapshot,
    /// Packets observed for this SSRC, including rejected ones.
    observed_packets: u64,
    admitted_packets: u64,
    rejected_packets: u64,
    /// Admitted packet bytes only.
    payload_bytes: u64,
    wire_bytes: u64,
    jitter: u32,
    last_arrival_us: ?u64,
    min_arrival_interval_us: ?u64,
    max_arrival_interval_us: ?u64,
    mean_arrival_interval_us: ?u64,
    arrival_interval_count: u64,
    arrival_clock_regressions: u64,
    last_csrc_count: u4,
    last_csrcs: [15]u32,
    csrc_observations: u32,
    sender_reports: u32,
    receiver_reports: u32,
    reports_received: u32,
    last_sender_report: ?SenderReportInfo,
    last_reception_report: ?ReceptionReportInfo,
    rtt_samples: u32,
    min_rtt_ticks: ?u32,
    max_rtt_ticks: ?u32,
    cname: [max_cname_bytes]u8,
    cname_len: u8,
    cname_truncated: bool,
    feedback_packets: u32,
    feedback_targets: u32,
};

const StreamEntry = struct {
    ssrc: u32,
    has_rtp: bool = false,
    has_sender_report: bool = false,
    has_receiver_report: bool = false,
    has_cname: bool = false,
    seen_as_csrc: bool = false,
    has_feedback: bool = false,
    bye_seen: bool = false,
    sequence: SequenceUnwrapper = .{},
    timestamp: TimestampUnwrapper = .{},
    clock_rate: u32 = 0,
    clock_rate_changes: u32 = 0,
    payload_type: u7 = 0,
    has_payload_type: bool = false,
    payload_type_changes: u32 = 0,
    observed_packets: u64 = 0,
    admitted_packets: u64 = 0,
    rejected_packets: u64 = 0,
    payload_bytes: u64 = 0,
    wire_bytes: u64 = 0,
    previous_transit: ?u32 = null,
    jitter: u32 = 0,
    last_arrival_us: ?u64 = null,
    min_arrival_interval_us: ?u64 = null,
    max_arrival_interval_us: ?u64 = null,
    sum_arrival_interval_us: u128 = 0,
    arrival_interval_count: u64 = 0,
    arrival_clock_regressions: u64 = 0,
    last_csrc_count: u4 = 0,
    last_csrcs: [15]u32 = @splat(0),
    csrc_observations: u32 = 0,
    sender_reports: u32 = 0,
    receiver_reports: u32 = 0,
    reports_received: u32 = 0,
    last_sender_report: ?SenderReportInfo = null,
    last_reception_report: ?ReceptionReportInfo = null,
    rtt_samples: u32 = 0,
    min_rtt_ticks: ?u32 = null,
    max_rtt_ticks: ?u32 = null,
    cname: [max_cname_bytes]u8 = @splat(0),
    cname_len: u8 = 0,
    cname_truncated: bool = false,
    feedback_packets: u32 = 0,
    feedback_targets: u32 = 0,

    fn init(ssrc: u32, config: SessionConfig) StreamEntry {
        return .{
            .ssrc = ssrc,
            .sequence = .{ .config = config.sequence },
            .timestamp = TimestampUnwrapper.init(config.timestamp),
        };
    }
};

const DetailCollector = struct {
    output: ?[]RtcpDetailEvent = null,
    written: usize = 0,
    total: usize = 0,
    overflow: bool = false,

    fn emit(self: *DetailCollector, event: RtcpDetailEvent) void {
        self.total += 1;
        if (self.output) |slice| {
            if (self.written < slice.len) {
                slice[self.written] = event;
                self.written += 1;
            } else {
                self.overflow = true;
            }
        }
    }
};

/// Fixed-capacity, allocation-free RTP/RTCP session analyzer. Time is injected
/// by the caller; events and snapshots are returned by value. RTP admission
/// defaults to strict RFC 3550 Appendix A.1 probation and `bad_seq`
/// confirmation. The stream table holds at most `max_streams` SSRC/CSRC
/// entries and reuses BYE-marked slots when full.
pub const SessionAnalyzer = struct {
    config: SessionConfig = .{},
    streams: [max_streams]?StreamEntry = @splat(null),
    stream_count: usize = 0,
    rtp_packets: u64 = 0,
    admitted_rtp_packets: u64 = 0,
    rejected_rtp_packets: u64 = 0,
    rtcp_packets: u64 = 0,
    sender_reports: u64 = 0,
    receiver_reports: u64 = 0,
    reports_read: u64 = 0,
    sdes_chunks: u64 = 0,
    feedback_packets: u64 = 0,
    feedback_targets: u64 = 0,
    rtt_samples: u64 = 0,
    table_full_drops: u64 = 0,
    recycled_streams: u64 = 0,

    pub fn init() SessionAnalyzer {
        return .{};
    }

    pub fn initWithConfig(config: SessionConfig) Error!SessionAnalyzer {
        try config.validate();
        return .{ .config = config };
    }

    pub fn reset(self: *SessionAnalyzer) void {
        const config = self.config;
        self.* = .{ .config = config };
    }

    pub fn observeRtp(
        self: *SessionAnalyzer,
        packet: *const rtp.Packet,
        arrival: RtpArrival,
    ) Error!RtpEvent {
        if (arrival.clock_rate == 0) return error.InvalidClockRate;
        self.rtp_packets +|= 1;

        const index = self.ensureStream(packet.ssrc) orelse {
            return .{
                .kind = .table_full,
                .ssrc = packet.ssrc,
                .sequence = packet.sequence,
                .timestamp = packet.timestamp,
                .csrc_table_full = packet.csrcCount() != 0,
            };
        };
        const entry = &self.streams[index].?;

        entry.has_rtp = true;
        entry.observed_packets +|= 1;
        const sequence_obs = entry.sequence.observe(packet.sequence);
        const kind = rtpEventKind(sequence_obs.status);
        if (!sequence_obs.admitted) {
            entry.rejected_packets +|= 1;
            self.rejected_rtp_packets +|= 1;
            return .{
                .kind = kind,
                .stream_index = index,
                .admitted = false,
                .ssrc = packet.ssrc,
                .sequence = packet.sequence,
                .extended_sequence = null,
                .gap_packets = sequence_obs.gap_packets,
                .lost_packets = sequence_obs.lost_packets,
                .timestamp = packet.timestamp,
                .extended_timestamp = null,
                .timestamp_delta = 0,
                .timestamp_status = null,
                .arrival_interval_us = null,
                .arrival_clock_regressed = false,
                .jitter = entry.jitter,
                .new_csrcs = 0,
                .csrc_table_full = false,
            };
        }

        entry.admitted_packets +|= 1;
        self.admitted_rtp_packets +|= 1;
        entry.payload_bytes +|= packet.payload.len;
        entry.wire_bytes +|= packet.raw.len;
        if (!entry.has_payload_type) {
            entry.has_payload_type = true;
            entry.payload_type = packet.payload_type;
        } else if (entry.payload_type != packet.payload_type) {
            entry.payload_type_changes +|= 1;
            entry.payload_type = packet.payload_type;
        }
        var clock_rate_changed = false;
        if (entry.clock_rate == 0) {
            entry.clock_rate = arrival.clock_rate;
        } else if (entry.clock_rate != arrival.clock_rate) {
            clock_rate_changed = true;
            entry.clock_rate_changes +|= 1;
            entry.clock_rate = arrival.clock_rate;
            entry.previous_transit = null;
            entry.jitter = 0;
        }

        const previous_arrival_us = entry.last_arrival_us;
        const timestamp_was_initialized = entry.timestamp.initialized;
        var arrival_interval: ?u64 = null;
        var arrival_regressed = false;
        if (previous_arrival_us) |previous| {
            if (arrival.monotonic_us >= previous) {
                const interval = arrival.monotonic_us - previous;
                arrival_interval = interval;
                entry.last_arrival_us = arrival.monotonic_us;
                entry.arrival_interval_count +|= 1;
                entry.sum_arrival_interval_us +|= interval;
                if (entry.min_arrival_interval_us) |current| {
                    if (interval < current) entry.min_arrival_interval_us = interval;
                } else {
                    entry.min_arrival_interval_us = interval;
                }
                if (entry.max_arrival_interval_us) |current| {
                    if (interval > current) entry.max_arrival_interval_us = interval;
                } else {
                    entry.max_arrival_interval_us = interval;
                }
            } else {
                arrival_regressed = true;
                entry.arrival_clock_regressions +|= 1;
            }
        } else {
            entry.last_arrival_us = arrival.monotonic_us;
        }

        var force_timestamp_discontinuity = clock_rate_changed;
        // A legal reordered packet can be delayed by more than the skew
        // tolerance while its RTP timestamp is intentionally older than the
        // highest timestamp already observed. Do not reinterpret that as a
        // clock discontinuity.
        const skip_timestamp_skew = sequence_obs.status == .duplicate or
            sequence_obs.status == .reordered;
        if (!force_timestamp_discontinuity and timestamp_was_initialized and
            !arrival_regressed and !skip_timestamp_skew)
        {
            if (previous_arrival_us) |previous| {
                if (arrival.monotonic_us >= previous) {
                    const raw_delta_u32 = packet.timestamp -% entry.timestamp.last_raw;
                    const raw_delta: i32 = @bitCast(raw_delta_u32);
                    const arrival_delta_us = arrival.monotonic_us - previous;
                    const expected_ticks = (@as(u128, arrival_delta_us) *
                        @as(u128, arrival.clock_rate)) / std.time.us_per_s;
                    const tolerance_ticks = (@as(u128, self.config.timestamp_skew_tolerance_us) *
                        @as(u128, arrival.clock_rate)) / std.time.us_per_s;
                    const skew = @as(i128, raw_delta) - @as(i128, @intCast(expected_ticks));
                    const abs_skew: u128 = if (skew < 0)
                        @intCast(-skew)
                    else
                        @intCast(skew);
                    if (abs_skew > tolerance_ticks) {
                        force_timestamp_discontinuity = true;
                    }
                }
            }
        }

        const timestamp_obs = entry.timestamp.observeWithDiscontinuity(
            packet.timestamp,
            force_timestamp_discontinuity,
        );

        const arrival_ticks_wide = (@as(u128, arrival.monotonic_us) *
            @as(u128, arrival.clock_rate)) / std.time.us_per_s;
        const arrival_ticks: u32 = @truncate(arrival_ticks_wide);
        if (sequence_obs.status != .duplicate and !arrival_regressed) {
            const transit = arrival_ticks -% packet.timestamp;
            if (sequence_obs.status == .discontinuity or
                timestamp_obs.status == .discontinuity)
            {
                entry.previous_transit = transit;
            } else {
                if (entry.previous_transit) |previous| {
                    const difference_u32 = transit -% previous;
                    const difference_i32: i32 = @bitCast(difference_u32);
                    const difference_wide: i64 = difference_i32;
                    const magnitude: u64 = @intCast(
                        if (difference_wide < 0) -difference_wide else difference_wide,
                    );
                    const current: i64 = @intCast(entry.jitter);
                    const delta: i64 = @as(i64, @intCast(magnitude)) - current;
                    const updated = current + @divTrunc(delta, 16);
                    entry.jitter = @intCast(@max(0, updated));
                }
                entry.previous_transit = transit;
            }
        }

        entry.last_csrc_count = packet.csrc_count;
        entry.last_csrcs = packet.csrc;
        entry.csrc_observations +|= @intCast(packet.csrcCount());
        var new_csrcs: u32 = 0;
        var csrc_table_full = false;
        for (packet.csrcValues()) |csrc| {
            const csrc_index = self.ensureStream(csrc) orelse {
                csrc_table_full = true;
                continue;
            };
            const csrc_entry = &self.streams[csrc_index].?;
            if (!csrc_entry.seen_as_csrc) {
                csrc_entry.seen_as_csrc = true;
                new_csrcs +|= 1;
            }
        }

        return .{
            .kind = kind,
            .stream_index = index,
            .admitted = true,
            .ssrc = packet.ssrc,
            .sequence = packet.sequence,
            .extended_sequence = sequence_obs.extended_sequence,
            .gap_packets = sequence_obs.gap_packets,
            .lost_packets = sequence_obs.lost_packets,
            .timestamp = packet.timestamp,
            .extended_timestamp = timestamp_obs.extended,
            .timestamp_delta = timestamp_obs.delta,
            .timestamp_status = timestamp_obs.status,
            .arrival_interval_us = arrival_interval,
            .arrival_clock_regressed = arrival_regressed,
            .jitter = entry.jitter,
            .new_csrcs = new_csrcs,
            .csrc_table_full = csrc_table_full,
        };
    }

    /// Updates the analyzer and returns compound-level aggregate counters.
    /// Use `observeRtcpDetailed` when per-packet or per-report events are needed.
    pub fn observeRtcp(
        self: *SessionAnalyzer,
        compound: *const rtcp_mod.Compound,
        arrival: RtcpArrival,
    ) RtcpEvent {
        var collector = DetailCollector{};
        return self.observeRtcpInternal(compound, arrival, &collector);
    }

    /// Updates the analyzer and writes per-packet, report-block, SDES-chunk,
    /// BYE-source, feedback and feedback-target events into `output`. The
    /// aggregate result is complete even when `overflow` is true.
    pub fn observeRtcpDetailed(
        self: *SessionAnalyzer,
        compound: *const rtcp_mod.Compound,
        arrival: RtcpArrival,
        output: []RtcpDetailEvent,
    ) RtcpDetailResult {
        var collector = DetailCollector{ .output = output };
        const aggregate = self.observeRtcpInternal(compound, arrival, &collector);
        return .{
            .aggregate = aggregate,
            .written = collector.written,
            .total = collector.total,
            .overflow = collector.overflow,
        };
    }

    fn observeRtcpInternal(
        self: *SessionAnalyzer,
        compound: *const rtcp_mod.Compound,
        arrival: RtcpArrival,
        collector: *DetailCollector,
    ) RtcpEvent {
        const arrival_middle32: ?u32 = if (arrival.unix_ns) |unix_ns|
            ntpMiddle32FromUnixNanoseconds(unix_ns)
        else
            null;
        var event: RtcpEvent = .{ .arrival_ntp_middle32 = arrival_middle32 };
        self.rtcp_packets +|= compound.packets.len;

        for (compound.packets) |packet| {
            switch (packet) {
                .sender_report => |report| {
                    event.sender_reports +|= 1;
                    const ntp: schedule.NtpTimestamp = .{
                        .seconds = report.ntp_msb,
                        .fraction = report.ntp_lsb,
                    };
                    if (self.ensureStream(report.sender_ssrc)) |index| {
                        const entry = &self.streams[index].?;
                        entry.has_sender_report = true;
                        entry.sender_reports +|= 1;
                        entry.last_sender_report = .{
                            .ntp = ntp,
                            .middle32 = ntpMiddle32(ntp),
                            .rtp_timestamp = report.rtp_timestamp,
                            .packet_count = report.packet_count,
                            .octet_count = report.octet_count,
                            .arrival_monotonic_us = arrival.monotonic_us,
                            .arrival_unix_ns = arrival.unix_ns,
                        };
                    } else {
                        event.table_full = true;
                    }
                    collector.emit(.{ .sender_report = .{
                        .sender_ssrc = report.sender_ssrc,
                        .report_count = @intCast(report.reports.len),
                        .ntp = ntp,
                        .rtp_timestamp = report.rtp_timestamp,
                        .packet_count = report.packet_count,
                        .octet_count = report.octet_count,
                    } });
                    self.recordReceptionReports(
                        report.sender_ssrc,
                        report.reports,
                        arrival,
                        arrival_middle32,
                        &event,
                        collector,
                    );
                },
                .receiver_report => |report| {
                    event.receiver_reports +|= 1;
                    if (self.ensureStream(report.sender_ssrc)) |index| {
                        const entry = &self.streams[index].?;
                        entry.has_receiver_report = true;
                        entry.receiver_reports +|= 1;
                    } else {
                        event.table_full = true;
                    }
                    collector.emit(.{ .receiver_report = .{
                        .sender_ssrc = report.sender_ssrc,
                        .report_count = @intCast(report.reports.len),
                    } });
                    self.recordReceptionReports(
                        report.sender_ssrc,
                        report.reports,
                        arrival,
                        arrival_middle32,
                        &event,
                        collector,
                    );
                },
                .source_description => |description| {
                    for (description.chunks) |chunk| {
                        event.sdes_chunks +|= 1;
                        var cname: [max_cname_bytes]u8 = @splat(0);
                        var cname_len: u8 = 0;
                        var cname_truncated = false;
                        var cname_found = false;
                        for (chunk.items) |item| {
                            if (item.type != 1) continue;
                            copyCnameTo(
                                &cname,
                                &cname_len,
                                &cname_truncated,
                                item.text,
                            );
                            cname_found = true;
                            event.cname_updates +|= 1;
                        }
                        if (self.ensureStream(chunk.source_ssrc)) |index| {
                            const entry = &self.streams[index].?;
                            if (cname_found) {
                                entry.cname = cname;
                                entry.cname_len = cname_len;
                                entry.cname_truncated = cname_truncated;
                                entry.has_cname = true;
                            }
                        } else {
                            event.table_full = true;
                        }
                        collector.emit(.{ .source_description = .{
                            .source_ssrc = chunk.source_ssrc,
                            .item_count = @intCast(chunk.items.len),
                            .cname_len = cname_len,
                            .cname = cname,
                            .cname_truncated = cname_truncated,
                        } });
                    }
                },
                .bye => |bye| {
                    for (bye.sources) |source| {
                        event.bye_sources +|= 1;
                        if (self.ensureStream(source)) |index| {
                            self.streams[index].?.bye_seen = true;
                        } else {
                            event.table_full = true;
                        }
                        collector.emit(.{ .bye = .{ .source_ssrc = source } });
                    }
                },
                .application => |application| {
                    event.application_packets +|= 1;
                    collector.emit(.{ .application = .{
                        .source_ssrc = application.source_ssrc,
                        .name = application.name,
                        .payload_len = application.payload.len,
                    } });
                },
                .unknown => |unknown| {
                    if (unknown.packet_type == feedback.rtpfb or
                        unknown.packet_type == feedback.psfb)
                    {
                        if (feedback.parse(unknown.raw)) |summary| {
                            const header = feedbackHeader(summary);
                            const kind = feedbackKind(summary);
                            const participants = feedbackParticipants(summary);
                            event.feedback_packets +|= 1;
                            collector.emit(.{ .feedback = .{
                                .sender_ssrc = participants.sender,
                                .media_ssrc = participants.media,
                                .packet_type = header.packet_type,
                                .fmt = header.fmt,
                                .kind = kind,
                            } });
                            if (self.ensureStream(participants.sender)) |index| {
                                const entry = &self.streams[index].?;
                                entry.has_feedback = true;
                                entry.feedback_packets +|= 1;
                            } else {
                                event.table_full = true;
                            }
                            if (participants.media != 0) {
                                self.recordFeedbackTarget(
                                    participants.sender,
                                    participants.media,
                                    kind,
                                    0,
                                    header,
                                    &event,
                                    collector,
                                );
                            }
                            switch (summary) {
                                .fir => {
                                    if (unknown.raw.len >= 20 and
                                        (unknown.raw.len - 12) % 8 == 0)
                                    {
                                        const count = (unknown.raw.len - 12) / 8;
                                        for (0..count) |index| {
                                            const offset = 12 + index * 8;
                                            const target_ssrc = std.mem.readInt(
                                                u32,
                                                unknown.raw[offset..][0..4],
                                                .big,
                                            );
                                            self.recordFeedbackTarget(
                                                participants.sender,
                                                target_ssrc,
                                                .fir,
                                                0,
                                                header,
                                                &event,
                                                collector,
                                            );
                                        }
                                    }
                                },
                                .remb => |remb| {
                                    if (unknown.raw.len >= 20 and
                                        remb.ssrc_count != 0)
                                    {
                                        for (0..remb.ssrc_count) |index| {
                                            const offset = 20 + index * 4;
                                            if (unknown.raw.len < offset + 4) break;
                                            const target_ssrc = std.mem.readInt(
                                                u32,
                                                unknown.raw[offset..][0..4],
                                                .big,
                                            );
                                            self.recordFeedbackTarget(
                                                participants.sender,
                                                target_ssrc,
                                                .remb,
                                                remb.bitrate,
                                                header,
                                                &event,
                                                collector,
                                            );
                                        }
                                    }
                                },
                                else => {},
                            }
                        } else |_| {
                            event.unknown_packets +|= 1;
                            collector.emit(.{ .unknown = .{
                                .packet_type = unknown.packet_type,
                                .size = unknown.raw.len,
                            } });
                        }
                    } else {
                        event.unknown_packets +|= 1;
                        collector.emit(.{ .unknown = .{
                            .packet_type = unknown.packet_type,
                            .size = unknown.raw.len,
                        } });
                    }
                },
            }
        }

        self.sender_reports +|= event.sender_reports;
        self.receiver_reports +|= event.receiver_reports;
        self.reports_read +|= event.reports_read;
        self.sdes_chunks +|= event.sdes_chunks;
        self.feedback_packets +|= event.feedback_packets;
        self.feedback_targets +|= event.feedback_targets;
        self.rtt_samples +|= event.rtt_samples;
        return event;
    }

    pub fn findStream(self: *const SessionAnalyzer, ssrc: u32) ?usize {
        for (&self.streams, 0..) |*slot, index| {
            if (slot.*) |*entry| {
                if (entry.ssrc == ssrc) return index;
            }
        }
        return null;
    }

    pub fn streamSnapshot(self: *const SessionAnalyzer, index: usize) ?StreamSnapshot {
        if (index >= max_streams) return null;
        const entry = if (self.streams[index]) |*value| value else return null;
        const mean_interval: ?u64 = if (entry.arrival_interval_count == 0)
            null
        else blk: {
            const average = entry.sum_arrival_interval_us / entry.arrival_interval_count;
            break :blk if (average > std.math.maxInt(u64))
                std.math.maxInt(u64)
            else
                @intCast(average);
        };
        return .{
            .ssrc = entry.ssrc,
            .has_rtp = entry.has_rtp,
            .has_sender_report = entry.has_sender_report,
            .has_receiver_report = entry.has_receiver_report,
            .has_cname = entry.has_cname,
            .seen_as_csrc = entry.seen_as_csrc,
            .has_feedback = entry.has_feedback,
            .bye_seen = entry.bye_seen,
            .payload_type = entry.payload_type,
            .payload_type_changes = entry.payload_type_changes,
            .clock_rate = entry.clock_rate,
            .clock_rate_changes = entry.clock_rate_changes,
            .sequence = entry.sequence.snapshot(),
            .timestamp = entry.timestamp.snapshot(),
            .observed_packets = entry.observed_packets,
            .admitted_packets = entry.admitted_packets,
            .rejected_packets = entry.rejected_packets,
            .payload_bytes = entry.payload_bytes,
            .wire_bytes = entry.wire_bytes,
            .jitter = entry.jitter,
            .last_arrival_us = entry.last_arrival_us,
            .min_arrival_interval_us = entry.min_arrival_interval_us,
            .max_arrival_interval_us = entry.max_arrival_interval_us,
            .mean_arrival_interval_us = mean_interval,
            .arrival_interval_count = entry.arrival_interval_count,
            .arrival_clock_regressions = entry.arrival_clock_regressions,
            .last_csrc_count = entry.last_csrc_count,
            .last_csrcs = entry.last_csrcs,
            .csrc_observations = entry.csrc_observations,
            .sender_reports = entry.sender_reports,
            .receiver_reports = entry.receiver_reports,
            .reports_received = entry.reports_received,
            .last_sender_report = entry.last_sender_report,
            .last_reception_report = entry.last_reception_report,
            .rtt_samples = entry.rtt_samples,
            .min_rtt_ticks = entry.min_rtt_ticks,
            .max_rtt_ticks = entry.max_rtt_ticks,
            .cname = entry.cname,
            .cname_len = entry.cname_len,
            .cname_truncated = entry.cname_truncated,
            .feedback_packets = entry.feedback_packets,
            .feedback_targets = entry.feedback_targets,
        };
    }

    pub fn streamSnapshotBySsrc(
        self: *const SessionAnalyzer,
        ssrc: u32,
    ) ?StreamSnapshot {
        const index = self.findStream(ssrc) orelse return null;
        return self.streamSnapshot(index);
    }

    pub fn writeStreamSnapshots(
        self: *const SessionAnalyzer,
        output: []StreamSnapshot,
    ) usize {
        var written: usize = 0;
        for (0..max_streams) |index| {
            if (written >= output.len) break;
            if (self.streams[index] == null) continue;
            output[written] = self.streamSnapshot(index).?;
            written += 1;
        }
        return written;
    }

    /// Removes one stream entry and frees its table slot. Call before feeding
    /// a new incarnation of the same SSRC.
    pub fn removeStream(self: *SessionAnalyzer, ssrc: u32) bool {
        for (&self.streams) |*slot| {
            if (slot.*) |*entry| {
                if (entry.ssrc != ssrc) continue;
                self.stream_count -= 1;
                slot.* = null;
                return true;
            }
        }
        return false;
    }

    pub fn sessionSnapshot(self: *const SessionAnalyzer) SessionSnapshot {
        return .{
            .stream_count = self.stream_count,
            .rtp_packets = self.rtp_packets,
            .admitted_rtp_packets = self.admitted_rtp_packets,
            .rejected_rtp_packets = self.rejected_rtp_packets,
            .rtcp_packets = self.rtcp_packets,
            .sender_reports = self.sender_reports,
            .receiver_reports = self.receiver_reports,
            .reports_read = self.reports_read,
            .sdes_chunks = self.sdes_chunks,
            .feedback_packets = self.feedback_packets,
            .feedback_targets = self.feedback_targets,
            .rtt_samples = self.rtt_samples,
            .table_full_drops = self.table_full_drops,
            .recycled_streams = self.recycled_streams,
        };
    }

    fn ensureStream(self: *SessionAnalyzer, ssrc: u32) ?usize {
        for (&self.streams, 0..) |*slot, index| {
            if (slot.*) |*entry| {
                if (entry.ssrc == ssrc) return index;
            }
        }
        for (&self.streams, 0..) |*slot, index| {
            if (slot.* == null) {
                slot.* = StreamEntry.init(ssrc, self.config);
                self.stream_count += 1;
                return index;
            }
        }
        // Reuse BYE-marked entries only after every empty slot is consumed.
        for (&self.streams, 0..) |*slot, index| {
            if (slot.*) |*entry| {
                if (!entry.bye_seen) continue;
                slot.* = StreamEntry.init(ssrc, self.config);
                self.recycled_streams +|= 1;
                return index;
            }
        }
        self.table_full_drops +|= 1;
        return null;
    }

    fn recordFeedbackTarget(
        self: *SessionAnalyzer,
        sender_ssrc: u32,
        target_ssrc: u32,
        kind: FeedbackKind,
        bitrate: u32,
        header: feedback.Header,
        event: *RtcpEvent,
        collector: *DetailCollector,
    ) void {
        if (target_ssrc == 0) return;
        if (self.ensureStream(target_ssrc)) |index| {
            const entry = &self.streams[index].?;
            entry.has_feedback = true;
            entry.feedback_targets +|= 1;
        } else {
            event.table_full = true;
        }
        event.feedback_targets +|= 1;
        collector.emit(.{ .feedback_target = .{
            .sender_ssrc = sender_ssrc,
            .target_ssrc = target_ssrc,
            .packet_type = header.packet_type,
            .fmt = header.fmt,
            .kind = kind,
            .bitrate = bitrate,
        } });
    }

    fn recordReceptionReports(
        self: *SessionAnalyzer,
        reporter_ssrc: u32,
        reports: []const rtcp_mod.Report,
        arrival: RtcpArrival,
        arrival_middle32: ?u32,
        event: *RtcpEvent,
        collector: *DetailCollector,
    ) void {
        for (reports) |report| {
            event.reports_read +|= 1;
            const info: ReceptionReportInfo = .{
                .reporter_ssrc = reporter_ssrc,
                .source_ssrc = report.source_ssrc,
                .fraction_lost = report.fraction_lost,
                .cumulative_lost = cumulativeLostSigned(report.total_lost),
                .extended_highest_sequence = report.highest_sequence,
                .jitter = report.jitter,
                .last_sender_report = report.last_sender_report,
                .delay_since_last_sender_report = report.delay_since_sender_report,
                .arrival_monotonic_us = arrival.monotonic_us,
                .arrival_ntp_middle32 = arrival_middle32,
                .round_trip_ticks = if (arrival_middle32) |middle|
                    rttTicksFromReport(
                        middle,
                        report.last_sender_report,
                        report.delay_since_sender_report,
                    )
                else
                    null,
            };
            const index = self.ensureStream(report.source_ssrc);
            if (info.round_trip_ticks) |ticks| {
                event.rtt_samples +|= 1;
                if (index) |stream_index| {
                    const entry = &self.streams[stream_index].?;
                    entry.rtt_samples +|= 1;
                    if (entry.min_rtt_ticks) |current| {
                        if (ticks < current) entry.min_rtt_ticks = ticks;
                    } else {
                        entry.min_rtt_ticks = ticks;
                    }
                    if (entry.max_rtt_ticks) |current| {
                        if (ticks > current) entry.max_rtt_ticks = ticks;
                    } else {
                        entry.max_rtt_ticks = ticks;
                    }
                }
            }
            if (index) |stream_index| {
                const entry = &self.streams[stream_index].?;
                entry.reports_received +|= 1;
                entry.last_reception_report = info;
            } else {
                event.table_full = true;
            }
            collector.emit(.{ .report_block = info });
        }
    }
};

fn copyCnameTo(
    output: *[max_cname_bytes]u8,
    length: *u8,
    truncated: *bool,
    text: []const u8,
) void {
    const copy_len = @min(text.len, max_cname_bytes);
    if (copy_len != 0) @memcpy(output[0..copy_len], text[0..copy_len]);
    if (copy_len < max_cname_bytes) @memset(output[copy_len..], 0);
    length.* = @intCast(copy_len);
    truncated.* = text.len > max_cname_bytes;
}

fn feedbackHeader(summary: feedback.Summary) feedback.Header {
    return switch (summary) {
        .nack => |value| value.header,
        .pli => |value| value.header,
        .remb => |value| value.header,
        .fir => |value| value.header,
        .unknown => |value| value.header,
    };
}

fn feedbackKind(summary: feedback.Summary) FeedbackKind {
    return switch (summary) {
        .nack => .nack,
        .pli => .pli,
        .remb => .remb,
        .fir => .fir,
        .unknown => .unknown,
    };
}

fn rtpEventKind(status: SequenceStatus) RtpEventKind {
    return switch (status) {
        .probation => .probation,
        .initialized => .new_stream,
        .accepted => .accepted,
        .gap => .gap,
        .reordered => .reordered,
        .duplicate => .duplicate,
        .discontinuity => .discontinuity,
        .rejected_jump => .rejected_jump,
    };
}

const FeedbackParticipants = struct {
    sender: u32,
    media: u32,
};

fn feedbackParticipants(summary: feedback.Summary) FeedbackParticipants {
    return switch (summary) {
        .nack => |value| .{
            .sender = value.sender_ssrc,
            .media = value.media_ssrc,
        },
        .pli => |value| .{
            .sender = value.sender_ssrc,
            .media = value.media_ssrc,
        },
        .remb => |value| .{
            .sender = value.sender_ssrc,
            .media = 0,
        },
        .fir => |value| .{
            .sender = value.sender_ssrc,
            .media = 0,
        },
        .unknown => |value| .{
            .sender = value.sender_ssrc,
            .media = value.media_ssrc,
        },
    };
}

pub fn cumulativeLostSigned(total_lost: u32) i32 {
    const masked = total_lost & 0x00ff_ffff;
    if ((masked & 0x0080_0000) != 0) {
        return @bitCast(masked | 0xff00_0000);
    }
    return @intCast(masked);
}

pub fn cumulativeLostBits(lost: i32) u32 {
    const clamped: i32 = if (lost < -8_388_608)
        -8_388_608
    else if (lost > 8_388_607)
        8_388_607
    else
        lost;
    const bits: u32 = @bitCast(clamped);
    return bits & 0x00ff_ffff;
}

pub fn fractionLostFromInterval(
    expected_interval: u64,
    received_interval: u64,
) u8 {
    if (expected_interval == 0 or received_interval >= expected_interval) return 0;
    const lost = expected_interval - received_interval;
    const fraction = (@as(u128, lost) * 256) / expected_interval;
    return @intCast(@min(fraction, 255));
}

pub fn ntpMiddle32(ntp: schedule.NtpTimestamp) u32 {
    return (@as(u32, ntp.seconds & 0xffff) << 16) | (ntp.fraction >> 16);
}

pub fn ntpMiddle32FromUnixNanoseconds(unix_ns: u64) u32 {
    return ntpMiddle32(
        schedule.NtpTimestamp.fromUnixNanoseconds(unix_ns).timestamp,
    );
}

/// Returns RTT in NTP middle-32 units (1/65536 second) or null when the report
/// lacks a usable LSR or produces a negative delay.
pub fn rttTicksFromReport(
    arrival_ntp_middle32: u32,
    last_sender_report: u32,
    delay_since_last_sender_report: u32,
) ?u32 {
    if (last_sender_report == 0) return null;
    const elapsed_unsigned = arrival_ntp_middle32 -% last_sender_report;
    const elapsed_signed: i32 = @bitCast(elapsed_unsigned);
    if (elapsed_signed < 0) return null;
    const elapsed: u32 = @intCast(elapsed_signed);
    if (elapsed < delay_since_last_sender_report) return null;
    return elapsed - delay_since_last_sender_report;
}

/// Maps an NTP instant through a sender-report anchor into the 32-bit RTP
/// timestamp space. Differences are interpreted modulo 2^64 fixed-point NTP
/// seconds and wrap modulo 2^32 RTP ticks.
pub fn rtpTimestampAtNtp(
    anchor_ntp: schedule.NtpTimestamp,
    anchor_rtp_timestamp: u32,
    target_ntp: schedule.NtpTimestamp,
    clock_rate: u32,
) ?u32 {
    if (clock_rate == 0) return null;
    const anchor_raw = (@as(u64, anchor_ntp.seconds) << 32) | anchor_ntp.fraction;
    const target_raw = (@as(u64, target_ntp.seconds) << 32) | target_ntp.fraction;
    const delta_unsigned = target_raw -% anchor_raw;
    const delta_signed: i64 = @bitCast(delta_unsigned);
    const tick_delta = @divTrunc(
        @as(i128, delta_signed) * @as(i128, clock_rate),
        @as(i128, 1) << 32,
    );
    const combined = @as(i128, anchor_rtp_timestamp) + tick_delta;
    const bits: u128 = @bitCast(combined);
    return @truncate(bits);
}

fn observeTestRtp(
    analyzer: *SessionAnalyzer,
    allocator: std.mem.Allocator,
    outbound: rtp.Outbound,
    arrival: RtpArrival,
) !RtpEvent {
    const wire = try rtp.encode(allocator, outbound);
    defer allocator.free(wire);
    const packet = try rtp.parse(wire);
    return analyzer.observeRtp(&packet, arrival);
}

fn permissiveAnalyzer() !SessionAnalyzer {
    return SessionAnalyzer.initWithConfig(.{
        .sequence = .{ .admission = .permissive },
    });
}

test "RTP sequence unwrap handles wrap, gaps, reordering and duplicates" {
    var sequence = try SequenceUnwrapper.init(.{ .admission = .permissive });
    const first = sequence.observe(65_534);
    try std.testing.expectEqual(SequenceStatus.initialized, first.status);
    try std.testing.expect(first.admitted);
    try std.testing.expectEqual(@as(?u64, 65_534), first.extended_sequence);

    const second = sequence.observe(65_535);
    try std.testing.expectEqual(SequenceStatus.accepted, second.status);
    try std.testing.expectEqual(@as(?u64, 65_535), second.extended_sequence);

    const wrapped = sequence.observe(0);
    try std.testing.expectEqual(SequenceStatus.accepted, wrapped.status);
    try std.testing.expectEqual(@as(?u64, 65_536), wrapped.extended_sequence);

    const gap = sequence.observe(2);
    try std.testing.expectEqual(SequenceStatus.gap, gap.status);
    try std.testing.expectEqual(@as(u32, 1), gap.gap_packets);
    try std.testing.expectEqual(@as(u64, 1), gap.lost_packets);

    const reordered = sequence.observe(1);
    try std.testing.expectEqual(SequenceStatus.reordered, reordered.status);
    try std.testing.expectEqual(@as(?u64, 65_537), reordered.extended_sequence);
    try std.testing.expectEqual(@as(u64, 0), reordered.lost_packets);

    const duplicate = sequence.observe(2);
    try std.testing.expectEqual(SequenceStatus.duplicate, duplicate.status);
    const snapshot = sequence.snapshot();
    try std.testing.expectEqual(@as(u64, 5), snapshot.expected_packets);
    try std.testing.expectEqual(@as(u64, 5), snapshot.unique_packets);
    try std.testing.expectEqual(@as(u64, 0), snapshot.lost_packets);
    try std.testing.expectEqual(@as(u64, 1), snapshot.duplicate_packets);
    try std.testing.expectEqual(@as(u64, 1), snapshot.reordered_packets);
    try std.testing.expectEqual(@as(u64, 6), snapshot.observed_packets);
    try std.testing.expectEqual(@as(u64, 6), snapshot.admitted_packets);
    try std.testing.expectEqual(@as(u64, 0), snapshot.rejected_packets);
    try std.testing.expectEqual(@as(u64, 0), snapshot.discontinuity_count);
}

test "RTP sequence unwrap resets epochs on discontinuities" {
    var sequence = try SequenceUnwrapper.init(.{
        .max_dropout = 10,
        .max_misorder = 4,
        .admission = .permissive,
    });
    _ = sequence.observe(100);
    _ = sequence.observe(101);
    const forward = sequence.observe(115);
    try std.testing.expectEqual(SequenceStatus.discontinuity, forward.status);
    try std.testing.expectEqual(@as(u32, 13), forward.gap_packets);
    try std.testing.expectEqual(@as(?u64, 115), forward.extended_sequence);
    try std.testing.expectEqual(@as(u64, 0), forward.lost_packets);

    _ = sequence.observe(116);
    _ = sequence.observe(118);
    const reordered = sequence.observe(117);
    try std.testing.expectEqual(SequenceStatus.reordered, reordered.status);
    try std.testing.expectEqual(@as(u64, 0), reordered.lost_packets);

    const backward = sequence.observe(100);
    try std.testing.expectEqual(SequenceStatus.discontinuity, backward.status);
    try std.testing.expectEqual(@as(?u64, 65_636), backward.extended_sequence);

    _ = sequence.observe(101);
    const snapshot = sequence.snapshot();
    try std.testing.expectEqual(@as(u64, 2), snapshot.discontinuity_count);
    try std.testing.expectEqual(@as(u64, 65_637), snapshot.highest_extended);
    try std.testing.expectEqual(@as(u64, 2), snapshot.expected_packets);
    try std.testing.expectEqual(@as(u64, 2), snapshot.unique_packets);
    try std.testing.expectEqual(@as(u64, 0), snapshot.lost_packets);
    try std.testing.expectEqual(@as(u64, 1), snapshot.reordered_packets);

    try std.testing.expectError(
        error.InvalidConfig,
        SequenceUnwrapper.init(.{ .max_dropout = 0 }),
    );
    try std.testing.expectError(
        error.InvalidConfig,
        SequenceUnwrapper.init(.{ .max_misorder = @intCast(reorder_window) }),
    );
    try std.testing.expectError(
        error.InvalidConfig,
        SequenceUnwrapper.init(.{ .min_sequential = 0 }),
    );
}

test "RTP sequence unwrap enforces RFC 3550 admission and bad_seq confirmation" {
    var sequence = try SequenceUnwrapper.init(.{
        .max_dropout = 10,
        .max_misorder = 4,
    });
    const probation = sequence.observe(65_534);
    try std.testing.expectEqual(SequenceStatus.probation, probation.status);
    try std.testing.expect(!probation.admitted);
    try std.testing.expect(probation.extended_sequence == null);

    const initialized = sequence.observe(65_535);
    try std.testing.expectEqual(SequenceStatus.initialized, initialized.status);
    try std.testing.expect(initialized.admitted);
    try std.testing.expectEqual(@as(?u64, 65_535), initialized.extended_sequence);

    const wrapped = sequence.observe(0);
    try std.testing.expectEqual(SequenceStatus.accepted, wrapped.status);
    try std.testing.expectEqual(@as(?u64, 65_536), wrapped.extended_sequence);

    const rejected = sequence.observe(10);
    try std.testing.expectEqual(SequenceStatus.rejected_jump, rejected.status);
    try std.testing.expect(!rejected.admitted);
    try std.testing.expect(rejected.extended_sequence == null);
    var snapshot = sequence.snapshot();
    try std.testing.expect(snapshot.bad_sequence_pending);
    try std.testing.expectEqual(@as(u64, 65_536), snapshot.highest_extended);
    try std.testing.expectEqual(@as(u64, 0), snapshot.discontinuity_count);
    try std.testing.expectEqual(@as(u64, 1), snapshot.unconfirmed_jump_packets);

    const confirmed = sequence.observe(11);
    try std.testing.expectEqual(SequenceStatus.discontinuity, confirmed.status);
    try std.testing.expect(confirmed.admitted);
    try std.testing.expectEqual(@as(?u64, 65_547), confirmed.extended_sequence);
    snapshot = sequence.snapshot();
    try std.testing.expect(!snapshot.bad_sequence_pending);
    try std.testing.expectEqual(@as(u64, 65_547), snapshot.base_extended);
    try std.testing.expectEqual(@as(u64, 65_547), snapshot.highest_extended);
    try std.testing.expectEqual(@as(u64, 1), snapshot.discontinuity_count);

    const gap = sequence.observe(13);
    try std.testing.expectEqual(SequenceStatus.gap, gap.status);
    try std.testing.expectEqual(@as(?u64, 65_549), gap.extended_sequence);
    const reordered = sequence.observe(12);
    try std.testing.expectEqual(SequenceStatus.reordered, reordered.status);
    try std.testing.expectEqual(@as(?u64, 65_548), reordered.extended_sequence);
    const old_epoch = sequence.observe(10);
    try std.testing.expectEqual(SequenceStatus.duplicate, old_epoch.status);
    try std.testing.expect(old_epoch.admitted);
    try std.testing.expect(old_epoch.extended_sequence == null);

    snapshot = sequence.snapshot();
    try std.testing.expectEqual(@as(u64, 8), snapshot.observed_packets);
    try std.testing.expectEqual(@as(u64, 6), snapshot.admitted_packets);
    try std.testing.expectEqual(@as(u64, 2), snapshot.rejected_packets);
    try std.testing.expectEqual(@as(u64, 1), snapshot.probation_packets);
    try std.testing.expectEqual(@as(u64, 3), snapshot.unique_packets);
    try std.testing.expectEqual(@as(u64, 0), snapshot.lost_packets);

    var immediate = try SequenceUnwrapper.init(.{ .min_sequential = 1 });
    const single = immediate.observe(7);
    try std.testing.expectEqual(SequenceStatus.initialized, single.status);
    try std.testing.expect(single.admitted);

    var triple = try SequenceUnwrapper.init(.{ .min_sequential = 3 });
    _ = triple.observe(10);
    _ = triple.observe(11);
    const triple_admitted = triple.observe(12);
    try std.testing.expectEqual(SequenceStatus.initialized, triple_admitted.status);
    try std.testing.expect(triple_admitted.admitted);
    try std.testing.expectEqual(
        @as(u64, 2),
        triple.snapshot().probation_packets,
    );
}

test "RFC 3550 bad_seq persists across valid old-epoch packets" {
    var sequence = try SequenceUnwrapper.init(.{
        .max_dropout = 10,
        .max_misorder = 4,
    });
    _ = sequence.observe(100);
    _ = sequence.observe(101);
    const jump = sequence.observe(5_000);
    try std.testing.expectEqual(SequenceStatus.rejected_jump, jump.status);
    try std.testing.expect(sequence.snapshot().bad_sequence_pending);

    const old_epoch = sequence.observe(102);
    try std.testing.expectEqual(SequenceStatus.accepted, old_epoch.status);
    try std.testing.expect(sequence.snapshot().bad_sequence_pending);

    const confirmed = sequence.observe(5_001);
    try std.testing.expectEqual(SequenceStatus.discontinuity, confirmed.status);
    try std.testing.expectEqual(@as(?u64, 5_001), confirmed.extended_sequence);
    try std.testing.expect(!sequence.snapshot().bad_sequence_pending);
}

test "RTP timestamp unwrap handles wrap, reordering and discontinuities" {
    var unwrapper = TimestampUnwrapper.init(.{
        .max_forward_step = 1_000,
        .max_backward_step = 100,
    });
    const first = unwrapper.observe(0xffff_fff0);
    try std.testing.expectEqual(TimestampStatus.initialized, first.status);
    try std.testing.expectEqual(@as(i64, 0xffff_fff0), first.extended);

    const wrapped = unwrapper.observe(0x0000_0010);
    try std.testing.expectEqual(TimestampStatus.in_order, wrapped.status);
    try std.testing.expectEqual(@as(i32, 32), wrapped.delta);
    try std.testing.expectEqual(@as(i64, 0x1_0000_0010), wrapped.extended);

    const reordered = unwrapper.observe(0x0000_0008);
    try std.testing.expectEqual(TimestampStatus.reordered, reordered.status);
    try std.testing.expectEqual(@as(i32, -8), reordered.delta);

    const resumed = unwrapper.observe(0x0000_0020);
    try std.testing.expectEqual(TimestampStatus.in_order, resumed.status);
    try std.testing.expectEqual(@as(i64, 0x1_0000_0020), resumed.extended);

    const jump = unwrapper.observe(0x0000_1000);
    try std.testing.expectEqual(TimestampStatus.discontinuity, jump.status);
    try std.testing.expectEqual(@as(i64, 0x1_0000_0021), jump.extended);
    const snapshot = unwrapper.snapshot();
    try std.testing.expectEqual(@as(u64, 1), snapshot.discontinuity_count);
    try std.testing.expectEqual(@as(u32, 0x0000_1000), snapshot.base_raw);
    try std.testing.expectEqual(@as(i64, 0x1_0000_0021), snapshot.base_extended);
    try std.testing.expectEqual(@as(i64, 0x1_0000_0021), snapshot.last_extended);
    try std.testing.expectEqual(@as(i64, 0x1_0000_0021), snapshot.highest_extended);
}

test "RTP timestamp unwrap handles backward wrap and backward discontinuity" {
    var unwrapper = TimestampUnwrapper.init(.{
        .max_forward_step = 100,
        .max_backward_step = 50,
    });
    _ = unwrapper.observe(0x0000_0010);
    const backward_wrap = unwrapper.observe(0xffff_fff0);
    try std.testing.expectEqual(TimestampStatus.reordered, backward_wrap.status);
    try std.testing.expectEqual(@as(i32, -32), backward_wrap.delta);
    try std.testing.expectEqual(@as(i64, -16), backward_wrap.extended);
    try std.testing.expectEqual(@as(i64, 16), unwrapper.snapshot().highest_extended);

    const resumed = unwrapper.observe(0x0000_0000);
    try std.testing.expectEqual(TimestampStatus.in_order, resumed.status);
    try std.testing.expectEqual(@as(i64, 16), unwrapper.snapshot().highest_extended);

    const backward_jump = unwrapper.observe(0xffff_f000);
    try std.testing.expectEqual(TimestampStatus.discontinuity, backward_jump.status);
    const snapshot = unwrapper.snapshot();
    try std.testing.expectEqual(@as(u32, 0xffff_f000), snapshot.base_raw);
    try std.testing.expectEqual(@as(i64, 17), snapshot.base_extended);
    try std.testing.expectEqual(@as(i64, 17), snapshot.last_extended);
    try std.testing.expectEqual(@as(i64, 17), snapshot.highest_extended);
    try std.testing.expectEqual(@as(u64, 1), snapshot.discontinuity_count);
}

test "Session analyzer tracks arrival intervals, jitter, payload and CSRCs" {
    const allocator = std.testing.allocator;
    var analyzer = try permissiveAnalyzer();
    const clock_rate = 90_000;
    const csrcs = [_]u32{ 0x1111_1111, 0x2222_2222 };

    const first = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 10,
        .timestamp = 9_000,
        .ssrc = 0x1000_0001,
        .csrc = &csrcs,
        .payload = "a",
    }, .{ .monotonic_us = 1_000_000, .clock_rate = clock_rate });
    try std.testing.expectEqual(RtpEventKind.new_stream, first.kind);
    try std.testing.expectEqual(@as(u32, 2), first.new_csrcs);
    try std.testing.expectEqual(@as(u32, 0), first.jitter);
    try std.testing.expectEqual(@as(?u64, null), first.arrival_interval_us);

    const second = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 11,
        .timestamp = 10_000,
        .ssrc = 0x1000_0001,
        .payload = "bc",
    }, .{ .monotonic_us = 1_010_000, .clock_rate = clock_rate });
    try std.testing.expectEqual(RtpEventKind.accepted, second.kind);
    try std.testing.expectEqual(@as(u32, 6), second.jitter);
    try std.testing.expectEqual(@as(?u64, 10_000), second.arrival_interval_us);

    const third = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 13,
        .timestamp = 12_000,
        .ssrc = 0x1000_0001,
        .payload = "d",
    }, .{ .monotonic_us = 1_025_000, .clock_rate = clock_rate });
    try std.testing.expectEqual(RtpEventKind.gap, third.kind);
    try std.testing.expectEqual(@as(u32, 1), third.gap_packets);
    try std.testing.expectEqual(@as(u64, 1), third.lost_packets);
    try std.testing.expectEqual(@as(u32, 46), third.jitter);

    const fourth = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 12,
        .timestamp = 11_000,
        .ssrc = 0x1000_0001,
        .payload = "e",
    }, .{ .monotonic_us = 1_030_000, .clock_rate = clock_rate });
    try std.testing.expectEqual(RtpEventKind.reordered, fourth.kind);
    try std.testing.expectEqual(@as(u64, 0), fourth.lost_packets);
    try std.testing.expectEqual(@as(u32, 133), fourth.jitter);
    try std.testing.expectEqual(@as(?u64, 5_000), fourth.arrival_interval_us);

    const duplicate = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 13,
        .timestamp = 12_000,
        .ssrc = 0x1000_0001,
        .payload = "d",
    }, .{ .monotonic_us = 1_035_000, .clock_rate = clock_rate });
    try std.testing.expectEqual(RtpEventKind.duplicate, duplicate.kind);
    try std.testing.expectEqual(@as(u32, 133), duplicate.jitter);

    const snapshot = analyzer.streamSnapshotBySsrc(0x1000_0001).?;
    try std.testing.expectEqual(@as(u64, 5), snapshot.observed_packets);
    try std.testing.expectEqual(@as(u64, 6), snapshot.payload_bytes);
    try std.testing.expectEqual(@as(u64, 74), snapshot.wire_bytes);
    try std.testing.expectEqual(@as(u32, 133), snapshot.jitter);
    try std.testing.expectEqual(@as(?u64, 5_000), snapshot.min_arrival_interval_us);
    try std.testing.expectEqual(@as(?u64, 15_000), snapshot.max_arrival_interval_us);
    try std.testing.expectEqual(@as(?u64, 8_750), snapshot.mean_arrival_interval_us);
    try std.testing.expectEqual(@as(u64, 4), snapshot.arrival_interval_count);
    try std.testing.expectEqual(@as(u64, 4), snapshot.sequence.unique_packets);
    try std.testing.expectEqual(@as(u64, 0), snapshot.sequence.lost_packets);
    try std.testing.expectEqual(@as(u64, 1), snapshot.sequence.duplicate_packets);
    try std.testing.expectEqual(@as(u64, 1), snapshot.sequence.reordered_packets);
    try std.testing.expectEqual(@as(u64, 0), snapshot.timestamp.discontinuity_count);

    const csrc_one = analyzer.streamSnapshotBySsrc(0x1111_1111).?;
    const csrc_two = analyzer.streamSnapshotBySsrc(0x2222_2222).?;
    try std.testing.expect(csrc_one.seen_as_csrc);
    try std.testing.expect(csrc_two.seen_as_csrc);
    try std.testing.expect(!csrc_one.has_rtp);
    try std.testing.expect(!csrc_two.has_rtp);
    try std.testing.expectEqual(@as(usize, 3), analyzer.sessionSnapshot().stream_count);

    const invalid_wire = try rtp.encode(allocator, .{
        .payload_type = 96,
        .sequence = 14,
        .timestamp = 13_000,
        .ssrc = 0x1000_0001,
        .payload = "x",
    });
    defer allocator.free(invalid_wire);
    const invalid_packet = try rtp.parse(invalid_wire);
    try std.testing.expectError(
        error.InvalidClockRate,
        analyzer.observeRtp(&invalid_packet, .{
            .monotonic_us = 1_040_000,
            .clock_rate = 0,
        }),
    );
}

test "Session analyzer detects timestamp skew with default thresholds" {
    const allocator = std.testing.allocator;
    var analyzer = try permissiveAnalyzer();
    _ = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 9_000,
        .ssrc = 0x1000_0001,
        .payload = "a",
    }, .{ .monotonic_us = 1_000_000, .clock_rate = 90_000 });

    const jumped = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 2,
        .timestamp = 909_000,
        .ssrc = 0x1000_0001,
        .payload = "b",
    }, .{ .monotonic_us = 1_010_000, .clock_rate = 90_000 });
    try std.testing.expectEqual(
        @as(?TimestampStatus, .discontinuity),
        jumped.timestamp_status,
    );
    try std.testing.expectEqual(@as(u32, 0), jumped.jitter);
    const snapshot = analyzer.streamSnapshotBySsrc(0x1000_0001).?;
    try std.testing.expectEqual(@as(u32, 909_000), snapshot.timestamp.base_raw);
    try std.testing.expectEqual(@as(i64, 9_001), snapshot.timestamp.base_extended);
    try std.testing.expectEqual(@as(i64, 9_001), snapshot.timestamp.last_extended);
    try std.testing.expectEqual(@as(i64, 9_001), snapshot.timestamp.highest_extended);
    try std.testing.expectEqual(@as(u64, 1), snapshot.timestamp.discontinuity_count);

    try std.testing.expectError(
        error.InvalidConfig,
        SessionAnalyzer.initWithConfig(.{
            .sequence = .{ .max_dropout = 0 },
        }),
    );
    var configured = try SessionAnalyzer.initWithConfig(.{
        .sequence = .{ .admission = .permissive },
        .timestamp = .{ .max_forward_step = 50, .max_backward_step = 50 },
        .timestamp_skew_tolerance_us = std.math.maxInt(u64),
    });
    _ = try observeTestRtp(&configured, allocator, .{
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 1_000,
        .ssrc = 0x2000_0001,
        .payload = "a",
    }, .{ .monotonic_us = 1_000_000, .clock_rate = 90_000 });
    const natural = try observeTestRtp(&configured, allocator, .{
        .payload_type = 96,
        .sequence = 2,
        .timestamp = 1_060,
        .ssrc = 0x2000_0001,
        .payload = "b",
    }, .{ .monotonic_us = 1_001_000, .clock_rate = 90_000 });
    try std.testing.expectEqual(
        @as(?TimestampStatus, .discontinuity),
        natural.timestamp_status,
    );
    try std.testing.expectEqual(
        @as(i64, 1_001),
        configured.streamSnapshotBySsrc(0x2000_0001).?.timestamp.base_extended,
    );
}

test "Session analyzer enforces strict admission and excludes rejected packets" {
    const allocator = std.testing.allocator;
    var analyzer = SessionAnalyzer.init();

    const probation = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 100,
        .timestamp = 1_000,
        .ssrc = 0x4000_0001,
        .payload = "a",
    }, .{ .monotonic_us = 1_000_000, .clock_rate = 90_000 });
    try std.testing.expectEqual(RtpEventKind.probation, probation.kind);
    try std.testing.expect(!probation.admitted);
    try std.testing.expect(probation.extended_sequence == null);
    try std.testing.expect(probation.timestamp_status == null);

    const admitted = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 101,
        .timestamp = 2_000,
        .ssrc = 0x4000_0001,
        .payload = "bc",
    }, .{ .monotonic_us = 1_010_000, .clock_rate = 90_000 });
    try std.testing.expectEqual(RtpEventKind.new_stream, admitted.kind);
    try std.testing.expect(admitted.admitted);
    try std.testing.expectEqual(@as(?u64, 101), admitted.extended_sequence);
    try std.testing.expectEqual(
        @as(?TimestampStatus, .initialized),
        admitted.timestamp_status,
    );

    const rejected = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 4_000,
        .timestamp = 3_000,
        .ssrc = 0x4000_0001,
        .payload = "zzz",
    }, .{ .monotonic_us = 1_012_000, .clock_rate = 90_000 });
    try std.testing.expectEqual(RtpEventKind.rejected_jump, rejected.kind);
    try std.testing.expect(!rejected.admitted);
    try std.testing.expect(rejected.extended_sequence == null);
    try std.testing.expect(rejected.timestamp_status == null);
    try std.testing.expect(rejected.arrival_interval_us == null);

    const rejected_snapshot = analyzer.streamSnapshotBySsrc(0x4000_0001).?;
    try std.testing.expectEqual(@as(u64, 3), rejected_snapshot.observed_packets);
    try std.testing.expectEqual(@as(u64, 1), rejected_snapshot.admitted_packets);
    try std.testing.expectEqual(@as(u64, 2), rejected_snapshot.rejected_packets);
    try std.testing.expectEqual(@as(u64, 2), rejected_snapshot.payload_bytes);
    try std.testing.expectEqual(@as(u64, 14), rejected_snapshot.wire_bytes);
    try std.testing.expectEqual(@as(?u64, 1_010_000), rejected_snapshot.last_arrival_us);
    try std.testing.expectEqual(@as(u64, 0), rejected_snapshot.arrival_interval_count);
    try std.testing.expectEqual(@as(u32, 2_000), rejected_snapshot.timestamp.last_raw);
    try std.testing.expect(rejected_snapshot.sequence.bad_sequence_pending);
    try std.testing.expectEqual(
        @as(u64, 101),
        rejected_snapshot.sequence.highest_extended,
    );
    try std.testing.expectEqual(
        @as(u64, 1),
        rejected_snapshot.sequence.unconfirmed_jump_packets,
    );

    const confirmed = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 4_001,
        .timestamp = 4_000,
        .ssrc = 0x4000_0001,
        .payload = "d",
    }, .{ .monotonic_us = 1_020_000, .clock_rate = 90_000 });
    try std.testing.expectEqual(RtpEventKind.discontinuity, confirmed.kind);
    try std.testing.expect(confirmed.admitted);
    try std.testing.expectEqual(@as(?u64, 4_001), confirmed.extended_sequence);
    try std.testing.expectEqual(@as(?u64, 10_000), confirmed.arrival_interval_us);
    try std.testing.expectEqual(
        @as(?TimestampStatus, .in_order),
        confirmed.timestamp_status,
    );

    const confirmed_snapshot = analyzer.streamSnapshotBySsrc(0x4000_0001).?;
    try std.testing.expectEqual(@as(u64, 4), confirmed_snapshot.observed_packets);
    try std.testing.expectEqual(@as(u64, 2), confirmed_snapshot.admitted_packets);
    try std.testing.expectEqual(@as(u64, 2), confirmed_snapshot.rejected_packets);
    try std.testing.expectEqual(@as(u64, 3), confirmed_snapshot.payload_bytes);
    try std.testing.expectEqual(@as(u64, 27), confirmed_snapshot.wire_bytes);
    try std.testing.expectEqual(@as(u64, 1), confirmed_snapshot.arrival_interval_count);
    try std.testing.expectEqual(
        @as(u64, 4_001),
        confirmed_snapshot.sequence.base_extended,
    );
    try std.testing.expectEqual(
        @as(u64, 4_001),
        confirmed_snapshot.sequence.highest_extended,
    );
    try std.testing.expectEqual(@as(u64, 1), confirmed_snapshot.sequence.discontinuity_count);
    try std.testing.expect(!confirmed_snapshot.sequence.bad_sequence_pending);

    const session = analyzer.sessionSnapshot();
    try std.testing.expectEqual(@as(u64, 4), session.rtp_packets);
    try std.testing.expectEqual(@as(u64, 2), session.admitted_rtp_packets);
    try std.testing.expectEqual(@as(u64, 2), session.rejected_rtp_packets);
}

test "Session analyzer skips skew check for delayed reordered packets" {
    const allocator = std.testing.allocator;
    var analyzer = SessionAnalyzer.init();
    const ssrc = 0x5000_0001;

    _ = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 100,
        .timestamp = 88_200,
        .ssrc = ssrc,
        .payload = &.{},
    }, .{ .monotonic_us = 980_000, .clock_rate = 90_000 });
    _ = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 101,
        .timestamp = 90_000,
        .ssrc = ssrc,
        .payload = "a",
    }, .{ .monotonic_us = 1_000_000, .clock_rate = 90_000 });
    _ = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 102,
        .timestamp = 91_800,
        .ssrc = ssrc,
        .payload = "b",
    }, .{ .monotonic_us = 1_020_000, .clock_rate = 90_000 });
    const gap = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 104,
        .timestamp = 95_400,
        .ssrc = ssrc,
        .payload = "d",
    }, .{ .monotonic_us = 1_060_000, .clock_rate = 90_000 });
    try std.testing.expectEqual(RtpEventKind.gap, gap.kind);

    const reordered = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 103,
        .timestamp = 93_600,
        .ssrc = ssrc,
        .payload = "c",
    }, .{ .monotonic_us = 4_060_000, .clock_rate = 90_000 });
    try std.testing.expectEqual(RtpEventKind.reordered, reordered.kind);
    try std.testing.expect(reordered.admitted);
    try std.testing.expectEqual(
        @as(?TimestampStatus, .reordered),
        reordered.timestamp_status,
    );
    try std.testing.expectEqual(@as(?u64, 3_000_000), reordered.arrival_interval_us);
    try std.testing.expectEqual(@as(u32, 16_987), reordered.jitter);

    const snapshot = analyzer.streamSnapshotBySsrc(ssrc).?;
    try std.testing.expectEqual(@as(u64, 0), snapshot.timestamp.discontinuity_count);
    try std.testing.expectEqual(@as(u32, 90_000), snapshot.timestamp.base_raw);
    try std.testing.expectEqual(@as(u32, 93_600), snapshot.timestamp.last_raw);
    try std.testing.expectEqual(@as(i64, 95_400), snapshot.timestamp.highest_extended);
    try std.testing.expectEqual(@as(u64, 3), snapshot.arrival_interval_count);
    try std.testing.expectEqual(@as(u32, 16_987), snapshot.jitter);
}

test "Session analyzer resets jitter on arrival regression and clock change" {
    const allocator = std.testing.allocator;
    var analyzer = try permissiveAnalyzer();
    _ = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 1_000,
        .ssrc = 0x3000_0001,
        .payload = "a",
    }, .{ .monotonic_us = 1_000_000, .clock_rate = 90_000 });
    const second = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 2,
        .timestamp = 2_000,
        .ssrc = 0x3000_0001,
        .payload = "b",
    }, .{ .monotonic_us = 1_010_000, .clock_rate = 90_000 });
    try std.testing.expectEqual(@as(u32, 6), second.jitter);

    const regressed = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 3,
        .timestamp = 3_000,
        .ssrc = 0x3000_0001,
        .payload = "c",
    }, .{ .monotonic_us = 1_005_000, .clock_rate = 90_000 });
    try std.testing.expect(regressed.arrival_clock_regressed);
    try std.testing.expectEqual(@as(?u64, null), regressed.arrival_interval_us);
    try std.testing.expectEqual(@as(u32, 6), regressed.jitter);

    const changed_rate = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 4,
        .timestamp = 4_000,
        .ssrc = 0x3000_0001,
        .payload = "d",
    }, .{ .monotonic_us = 1_020_000, .clock_rate = 48_000 });
    try std.testing.expectEqual(
        @as(?TimestampStatus, .discontinuity),
        changed_rate.timestamp_status,
    );
    try std.testing.expectEqual(@as(u32, 0), changed_rate.jitter);
    const snapshot = analyzer.streamSnapshotBySsrc(0x3000_0001).?;
    try std.testing.expectEqual(@as(u32, 48_000), snapshot.clock_rate);
    try std.testing.expectEqual(@as(u32, 1), snapshot.clock_rate_changes);
    try std.testing.expectEqual(@as(u64, 1), snapshot.arrival_clock_regressions);
    try std.testing.expectEqual(@as(u64, 2), snapshot.arrival_interval_count);
    try std.testing.expectEqual(@as(u32, 0), snapshot.jitter);
}

test "Session analyzer truncates long CNAME and recycles BYE slots" {
    const allocator = std.testing.allocator;
    var analyzer = SessionAnalyzer.init();
    var long_cname: [80]u8 = @splat('x');
    const sdes_wire = try rtcp_mod.encodeCompound(allocator, &.{
        .{ .source_description = .{
            .source_ssrc = 0x2222_2222,
            .chunks = &.{.{
                .source_ssrc = 0x2222_2222,
                .items = &.{.{ .type = 1, .text = &long_cname }},
            }},
        } },
    });
    defer allocator.free(sdes_wire);
    var sdes_compound = try rtcp_mod.parseCompound(allocator, sdes_wire);
    defer sdes_compound.deinit(allocator);
    var sdes_details: [4]RtcpDetailEvent = undefined;
    const sdes_result = analyzer.observeRtcpDetailed(
        &sdes_compound,
        .{ .monotonic_us = 1_000 },
        sdes_details[0..],
    );
    try std.testing.expectEqual(@as(usize, 1), sdes_result.written);
    try std.testing.expectEqual(@as(usize, 1), sdes_result.total);
    try std.testing.expect(!sdes_result.overflow);
    switch (sdes_details[0]) {
        .source_description => |event| {
            try std.testing.expectEqual(@as(u8, 64), event.cname_len);
            try std.testing.expect(event.cname_truncated);
        },
        else => return error.TestUnexpectedResult,
    }
    const cname_snapshot = analyzer.streamSnapshotBySsrc(0x2222_2222).?;
    try std.testing.expect(cname_snapshot.cname_truncated);
    try std.testing.expectEqual(@as(u8, 64), cname_snapshot.cname_len);
    try std.testing.expectEqualSlices(
        u8,
        long_cname[0..64],
        cname_snapshot.cname[0..64],
    );

    var full = try permissiveAnalyzer();
    for (0..max_streams) |index| {
        _ = try observeTestRtp(&full, allocator, .{
            .payload_type = 96,
            .sequence = 1,
            .timestamp = @intCast(index),
            .ssrc = @intCast(index + 1),
            .payload = &.{},
        }, .{ .monotonic_us = index * 1_000, .clock_rate = 90_000 });
    }
    const bye_wire = try rtcp_mod.encodeCompound(allocator, &.{
        .{ .bye = .{ .sources = &.{1}, .reason = "" } },
    });
    defer allocator.free(bye_wire);
    var bye_compound = try rtcp_mod.parseCompound(allocator, bye_wire);
    defer bye_compound.deinit(allocator);
    _ = full.observeRtcp(&bye_compound, .{ .monotonic_us = 100_000 });
    try std.testing.expect(full.streamSnapshotBySsrc(1).?.bye_seen);

    const rejoined = try observeTestRtp(&full, allocator, .{
        .payload_type = 96,
        .sequence = 2,
        .timestamp = 1,
        .ssrc = 1,
        .payload = &.{},
    }, .{ .monotonic_us = 100_500, .clock_rate = 90_000 });
    try std.testing.expectEqual(RtpEventKind.accepted, rejoined.kind);
    const after_bye = full.streamSnapshotBySsrc(1).?;
    try std.testing.expect(after_bye.bye_seen);
    try std.testing.expectEqual(@as(u64, 2), after_bye.sequence.highest_extended);

    const recycled = try observeTestRtp(&full, allocator, .{
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 10,
        .ssrc = 100,
        .payload = &.{},
    }, .{ .monotonic_us = 101_000, .clock_rate = 90_000 });
    try std.testing.expectEqual(RtpEventKind.new_stream, recycled.kind);
    try std.testing.expect(full.findStream(1) == null);
    try std.testing.expect(full.findStream(100) != null);
    try std.testing.expectEqual(@as(usize, max_streams), full.sessionSnapshot().stream_count);
    try std.testing.expectEqual(@as(u64, 1), full.sessionSnapshot().recycled_streams);
    try std.testing.expect(full.removeStream(100));
    try std.testing.expectEqual(@as(usize, max_streams - 1), full.sessionSnapshot().stream_count);
    _ = try observeTestRtp(&full, allocator, .{
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 11,
        .ssrc = 101,
        .payload = &.{},
    }, .{ .monotonic_us = 102_000, .clock_rate = 90_000 });
    try std.testing.expectEqual(@as(usize, max_streams), full.sessionSnapshot().stream_count);
    try std.testing.expectEqual(@as(u64, 1), full.sessionSnapshot().recycled_streams);
}

test "Session analyzer enforces the stream table bound" {
    const allocator = std.testing.allocator;
    var analyzer = try permissiveAnalyzer();
    for (0..max_streams) |index| {
        const event = try observeTestRtp(&analyzer, allocator, .{
            .payload_type = 96,
            .sequence = 1,
            .timestamp = @intCast(index),
            .ssrc = @intCast(index + 1),
            .payload = &.{},
        }, .{ .monotonic_us = index * 1_000, .clock_rate = 90_000 });
        try std.testing.expectEqual(RtpEventKind.new_stream, event.kind);
    }

    const overflow_event = try observeTestRtp(&analyzer, allocator, .{
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 1,
        .ssrc = max_streams + 1,
        .csrc = &.{0xbeef},
        .payload = &.{},
    }, .{ .monotonic_us = 100_000, .clock_rate = 90_000 });
    try std.testing.expectEqual(RtpEventKind.table_full, overflow_event.kind);
    try std.testing.expect(overflow_event.csrc_table_full);
    try std.testing.expect(overflow_event.stream_index == null);
    const snapshot = analyzer.sessionSnapshot();
    try std.testing.expectEqual(@as(usize, max_streams), snapshot.stream_count);
    try std.testing.expectEqual(@as(u64, 1), snapshot.table_full_drops);
}

test "Session analyzer correlates SR, RR, SDES, RTT and feedback" {
    const allocator = std.testing.allocator;
    var analyzer = SessionAnalyzer.init();
    const arrival_unix_ns: u64 = 1_700_000_000 * std.time.ns_per_s;
    const arrival_middle = ntpMiddle32FromUnixNanoseconds(arrival_unix_ns);
    const sr_lsr = arrival_middle -% 0x0001_0000;
    const rr_lsr = arrival_middle -% 0x0000_8000;

    const sr_reports = [_]rtcp_mod.Report{.{
        .source_ssrc = 0x2222_2222,
        .fraction_lost = 64,
        .total_lost = 0x00ff_ffff,
        .highest_sequence = 0x0001_0005,
        .jitter = 25,
        .last_sender_report = sr_lsr,
        .delay_since_sender_report = 0x8000,
    }};
    const rr_reports = [_]rtcp_mod.Report{.{
        .source_ssrc = 0x4444_4444,
        .fraction_lost = 0,
        .total_lost = 2,
        .highest_sequence = 10,
        .jitter = 5,
        .last_sender_report = rr_lsr,
        .delay_since_sender_report = 0x4000,
    }};
    const wire = try rtcp_mod.encodeCompound(allocator, &.{
        .{ .sender_report = .{
            .sender_ssrc = 0x1111_1111,
            .ntp_msb = 0x1234_5678,
            .ntp_lsb = 0x9abc_def0,
            .rtp_timestamp = 90_000,
            .packet_count = 5,
            .octet_count = 100,
            .reports = &sr_reports,
        } },
        .{ .source_description = .{
            .source_ssrc = 0x1111_1111,
            .chunks = &.{.{
                .source_ssrc = 0x1111_1111,
                .items = &.{.{ .type = 1, .text = "alice" }},
            }},
        } },
        .{ .receiver_report = .{
            .sender_ssrc = 0x3333_3333,
            .reports = &rr_reports,
        } },
    });
    defer allocator.free(wire);
    var compound = try rtcp_mod.parseCompound(allocator, wire);
    defer compound.deinit(allocator);

    var details: [8]RtcpDetailEvent = undefined;
    const detail_result = analyzer.observeRtcpDetailed(&compound, .{
        .monotonic_us = 5_000_000,
        .unix_ns = arrival_unix_ns,
    }, details[0..]);
    const event = detail_result.aggregate;
    try std.testing.expectEqual(@as(u32, 1), event.sender_reports);
    try std.testing.expectEqual(@as(u32, 1), event.receiver_reports);
    try std.testing.expectEqual(@as(u32, 2), event.reports_read);
    try std.testing.expectEqual(@as(u32, 1), event.sdes_chunks);
    try std.testing.expectEqual(@as(u32, 1), event.cname_updates);
    try std.testing.expectEqual(@as(u32, 2), event.rtt_samples);
    try std.testing.expectEqual(@as(usize, 5), detail_result.written);
    try std.testing.expectEqual(@as(usize, 5), detail_result.total);
    try std.testing.expect(!detail_result.overflow);
    switch (details[0]) {
        .sender_report => |item| {
            try std.testing.expectEqual(@as(u32, 0x1111_1111), item.sender_ssrc);
            try std.testing.expectEqual(@as(u32, 1), item.report_count);
            try std.testing.expectEqual(@as(u32, 90_000), item.rtp_timestamp);
        },
        else => return error.TestUnexpectedResult,
    }
    switch (details[1]) {
        .report_block => |item| {
            try std.testing.expectEqual(@as(u32, 0x1111_1111), item.reporter_ssrc);
            try std.testing.expectEqual(@as(u32, 0x2222_2222), item.source_ssrc);
            try std.testing.expectEqual(@as(i32, -1), item.cumulative_lost);
            try std.testing.expectEqual(@as(?u32, 0x8000), item.round_trip_ticks);
        },
        else => return error.TestUnexpectedResult,
    }
    switch (details[2]) {
        .source_description => |item| {
            try std.testing.expectEqual(@as(u32, 0x1111_1111), item.source_ssrc);
            try std.testing.expectEqual(@as(u32, 1), item.item_count);
            try std.testing.expectEqualStrings("alice", item.cname[0..item.cname_len]);
        },
        else => return error.TestUnexpectedResult,
    }
    switch (details[3]) {
        .receiver_report => |item| {
            try std.testing.expectEqual(@as(u32, 0x3333_3333), item.sender_ssrc);
            try std.testing.expectEqual(@as(u32, 1), item.report_count);
        },
        else => return error.TestUnexpectedResult,
    }
    switch (details[4]) {
        .report_block => |item| {
            try std.testing.expectEqual(@as(u32, 0x4444_4444), item.source_ssrc);
            try std.testing.expectEqual(@as(i32, 2), item.cumulative_lost);
        },
        else => return error.TestUnexpectedResult,
    }

    const sender = analyzer.streamSnapshotBySsrc(0x1111_1111).?;
    try std.testing.expect(sender.has_sender_report);
    try std.testing.expect(sender.has_cname);
    try std.testing.expectEqualStrings("alice", sender.cname[0..sender.cname_len]);
    try std.testing.expectEqual(@as(u32, 1), sender.sender_reports);
    try std.testing.expectEqual(@as(u32, 90_000), sender.last_sender_report.?.rtp_timestamp);
    try std.testing.expectEqual(@as(u32, 5), sender.last_sender_report.?.packet_count);

    const source = analyzer.streamSnapshotBySsrc(0x2222_2222).?;
    const source_report = source.last_reception_report.?;
    try std.testing.expectEqual(@as(u32, 0x1111_1111), source_report.reporter_ssrc);
    try std.testing.expectEqual(@as(i32, -1), source_report.cumulative_lost);
    try std.testing.expectEqual(@as(u8, 64), source_report.fraction_lost);
    try std.testing.expectEqual(@as(?u32, 0x8000), source_report.round_trip_ticks);

    const report_two = analyzer.streamSnapshotBySsrc(0x4444_4444).?.last_reception_report.?;
    try std.testing.expectEqual(@as(i32, 2), report_two.cumulative_lost);
    try std.testing.expectEqual(@as(?u32, 0x4000), report_two.round_trip_ticks);

    const receiver = analyzer.streamSnapshotBySsrc(0x3333_3333).?;
    try std.testing.expect(receiver.has_receiver_report);
    try std.testing.expectEqual(@as(u32, 1), receiver.receiver_reports);

    const pli_wire = try feedback.encodePli(allocator, 0x1111_1111, 0x2222_2222);
    defer allocator.free(pli_wire);
    var pli_compound = try rtcp_mod.parseCompound(allocator, pli_wire);
    defer pli_compound.deinit(allocator);
    var feedback_details: [4]RtcpDetailEvent = undefined;
    const feedback_result = analyzer.observeRtcpDetailed(&pli_compound, .{
        .monotonic_us = 6_000_000,
    }, feedback_details[0..]);
    const feedback_event = feedback_result.aggregate;
    try std.testing.expectEqual(@as(u32, 1), feedback_event.feedback_packets);
    try std.testing.expectEqual(@as(u32, 1), feedback_event.feedback_targets);
    try std.testing.expectEqual(@as(usize, 2), feedback_result.written);
    switch (feedback_details[0]) {
        .feedback => |item| {
            try std.testing.expectEqual(FeedbackKind.pli, item.kind);
            try std.testing.expectEqual(@as(u32, 0x2222_2222), item.media_ssrc);
        },
        else => return error.TestUnexpectedResult,
    }
    switch (feedback_details[1]) {
        .feedback_target => |item| {
            try std.testing.expectEqual(FeedbackKind.pli, item.kind);
            try std.testing.expectEqual(@as(u32, 0x2222_2222), item.target_ssrc);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(analyzer.streamSnapshotBySsrc(0x1111_1111).?.has_feedback);
    try std.testing.expect(analyzer.streamSnapshotBySsrc(0x2222_2222).?.has_feedback);
    try std.testing.expectEqual(
        @as(u32, 1),
        analyzer.streamSnapshotBySsrc(0x2222_2222).?.feedback_targets,
    );

    const session = analyzer.sessionSnapshot();
    try std.testing.expectEqual(@as(u64, 4), session.rtcp_packets);
    try std.testing.expectEqual(@as(u64, 2), session.rtt_samples);
    try std.testing.expectEqual(@as(u64, 1), session.feedback_packets);
    try std.testing.expectEqual(@as(u64, 1), session.feedback_targets);
}

test "Session analyzer reports detailed RTCP overflow with full aggregate" {
    const allocator = std.testing.allocator;
    var analyzer = SessionAnalyzer.init();
    const reports = [_]rtcp_mod.Report{
        .{
            .source_ssrc = 0x2001,
            .fraction_lost = 0,
            .total_lost = 0,
            .highest_sequence = 1,
            .jitter = 0,
            .last_sender_report = 0x1234,
            .delay_since_sender_report = 1,
        },
        .{
            .source_ssrc = 0x2002,
            .fraction_lost = 0,
            .total_lost = 0,
            .highest_sequence = 2,
            .jitter = 0,
            .last_sender_report = 0,
            .delay_since_sender_report = 0,
        },
    };
    const wire = try rtcp_mod.encodeCompound(allocator, &.{
        .{ .receiver_report = .{
            .sender_ssrc = 0x2000,
            .reports = &reports,
        } },
    });
    defer allocator.free(wire);
    var compound = try rtcp_mod.parseCompound(allocator, wire);
    defer compound.deinit(allocator);

    var details: [2]RtcpDetailEvent = undefined;
    const result = analyzer.observeRtcpDetailed(
        &compound,
        .{ .monotonic_us = 10_000 },
        details[0..],
    );
    try std.testing.expectEqual(@as(usize, 3), result.total);
    try std.testing.expectEqual(@as(usize, 2), result.written);
    try std.testing.expect(result.overflow);
    try std.testing.expectEqual(@as(u32, 1), result.aggregate.receiver_reports);
    try std.testing.expectEqual(@as(u32, 2), result.aggregate.reports_read);
    try std.testing.expectEqual(@as(u32, 0), result.aggregate.rtt_samples);
    try std.testing.expect(result.aggregate.arrival_ntp_middle32 == null);
    switch (details[0]) {
        .receiver_report => |event| {
            try std.testing.expectEqual(@as(u32, 2), event.report_count);
        },
        else => return error.TestUnexpectedResult,
    }
    switch (details[1]) {
        .report_block => |event| {
            try std.testing.expectEqual(@as(u32, 0x2001), event.source_ssrc);
            try std.testing.expect(event.round_trip_ticks == null);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(u64, 2), analyzer.sessionSnapshot().reports_read);
}

test "Session analyzer correlates FIR and REMB target SSRCs" {
    const allocator = std.testing.allocator;
    var analyzer = SessionAnalyzer.init();

    const fir_wire = try feedback.encodeFir(allocator, 0x100, 0x200, 7);
    defer allocator.free(fir_wire);
    var fir_compound = try rtcp_mod.parseCompound(allocator, fir_wire);
    defer fir_compound.deinit(allocator);
    var fir_details: [4]RtcpDetailEvent = undefined;
    const fir_result = analyzer.observeRtcpDetailed(
        &fir_compound,
        .{ .monotonic_us = 1 },
        fir_details[0..],
    );
    try std.testing.expectEqual(@as(usize, 2), fir_result.total);
    try std.testing.expectEqual(@as(usize, 2), fir_result.written);
    switch (fir_details[0]) {
        .feedback => |item| {
            try std.testing.expectEqual(FeedbackKind.fir, item.kind);
            try std.testing.expectEqual(@as(u32, 0x100), item.sender_ssrc);
        },
        else => return error.TestUnexpectedResult,
    }
    switch (fir_details[1]) {
        .feedback_target => |item| {
            try std.testing.expectEqual(FeedbackKind.fir, item.kind);
            try std.testing.expectEqual(@as(u32, 0x200), item.target_ssrc);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(
        @as(u32, 1),
        analyzer.streamSnapshotBySsrc(0x100).?.feedback_packets,
    );
    try std.testing.expect(analyzer.streamSnapshotBySsrc(0x200).?.has_feedback);
    try std.testing.expectEqual(
        @as(u32, 1),
        analyzer.streamSnapshotBySsrc(0x200).?.feedback_targets,
    );

    const remb_ssrcs = [_]u32{ 0x300, 0x400 };
    const remb_wire = try feedback.encodeRemb(
        allocator,
        0x100,
        500_000,
        &remb_ssrcs,
    );
    defer allocator.free(remb_wire);
    var remb_compound = try rtcp_mod.parseCompound(allocator, remb_wire);
    defer remb_compound.deinit(allocator);
    var remb_details: [4]RtcpDetailEvent = undefined;
    const remb_result = analyzer.observeRtcpDetailed(
        &remb_compound,
        .{ .monotonic_us = 2 },
        remb_details[0..],
    );
    try std.testing.expectEqual(@as(usize, 3), remb_result.total);
    try std.testing.expectEqual(@as(usize, 3), remb_result.written);
    switch (remb_details[0]) {
        .feedback => |item| {
            try std.testing.expectEqual(FeedbackKind.remb, item.kind);
        },
        else => return error.TestUnexpectedResult,
    }
    switch (remb_details[1]) {
        .feedback_target => |item| {
            try std.testing.expectEqual(FeedbackKind.remb, item.kind);
            try std.testing.expectEqual(@as(u32, 0x300), item.target_ssrc);
            try std.testing.expectEqual(@as(u32, 500_000), item.bitrate);
        },
        else => return error.TestUnexpectedResult,
    }
    switch (remb_details[2]) {
        .feedback_target => |item| {
            try std.testing.expectEqual(@as(u32, 0x400), item.target_ssrc);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(
        @as(u32, 2),
        analyzer.streamSnapshotBySsrc(0x100).?.feedback_packets,
    );
    try std.testing.expect(analyzer.streamSnapshotBySsrc(0x300).?.has_feedback);
    try std.testing.expect(analyzer.streamSnapshotBySsrc(0x400).?.has_feedback);
    const session = analyzer.sessionSnapshot();
    try std.testing.expectEqual(@as(u64, 2), session.feedback_packets);
    try std.testing.expectEqual(@as(u64, 3), session.feedback_targets);
}

test "Session analyzer reports RTCP table pressure" {
    const allocator = std.testing.allocator;
    var analyzer = SessionAnalyzer.init();
    for (0..max_streams) |index| {
        _ = try observeTestRtp(&analyzer, allocator, .{
            .payload_type = 96,
            .sequence = 1,
            .timestamp = @intCast(index),
            .ssrc = @intCast(index + 1),
            .payload = &.{},
        }, .{ .monotonic_us = index * 1_000, .clock_rate = 90_000 });
    }

    const sdes_wire = try rtcp_mod.encodeCompound(allocator, &.{
        .{ .source_description = .{
            .source_ssrc = 0x5555,
            .chunks = &.{.{
                .source_ssrc = 0x5555,
                .items = &.{.{ .type = 1, .text = "x" }},
            }},
        } },
    });
    defer allocator.free(sdes_wire);
    var sdes_compound = try rtcp_mod.parseCompound(allocator, sdes_wire);
    defer sdes_compound.deinit(allocator);
    const sdes_event = analyzer.observeRtcp(&sdes_compound, .{ .monotonic_us = 100_000 });
    try std.testing.expect(sdes_event.table_full);
    try std.testing.expectEqual(@as(u32, 1), sdes_event.sdes_chunks);
    try std.testing.expectEqual(@as(u32, 1), sdes_event.cname_updates);

    const pli_wire = try feedback.encodePli(allocator, 0x6666, 0x7777);
    defer allocator.free(pli_wire);
    var pli_compound = try rtcp_mod.parseCompound(allocator, pli_wire);
    defer pli_compound.deinit(allocator);
    const feedback_event = analyzer.observeRtcp(&pli_compound, .{ .monotonic_us = 101_000 });
    try std.testing.expect(feedback_event.table_full);
    try std.testing.expectEqual(@as(u32, 1), feedback_event.feedback_packets);
    try std.testing.expectEqual(@as(u32, 1), feedback_event.feedback_targets);

    const session = analyzer.sessionSnapshot();
    try std.testing.expectEqual(@as(usize, max_streams), session.stream_count);
    try std.testing.expectEqual(@as(u64, 3), session.table_full_drops);
    try std.testing.expect(analyzer.findStream(0x5555) == null);
    try std.testing.expect(analyzer.findStream(0x6666) == null);
    try std.testing.expect(analyzer.findStream(0x7777) == null);
}

test "NTP, RTT and cumulative loss conversions honor RFC 3550 fields" {
    const anchor = schedule.NtpTimestamp{ .seconds = 1_000, .fraction = 0 };
    const later = schedule.NtpTimestamp{ .seconds = 1_001, .fraction = 0 };
    const earlier = schedule.NtpTimestamp{ .seconds = 999, .fraction = 0 };
    try std.testing.expectEqual(
        @as(?u32, 91_000),
        rtpTimestampAtNtp(anchor, 1_000, later, 90_000),
    );
    try std.testing.expectEqual(
        @as(?u32, @as(u32, 1_000) -% 90_000),
        rtpTimestampAtNtp(anchor, 1_000, earlier, 90_000),
    );
    try std.testing.expect(rtpTimestampAtNtp(anchor, 1_000, later, 0) == null);

    const middle = ntpMiddle32(schedule.NtpTimestamp{
        .seconds = 0x1234_5678,
        .fraction = 0x9abc_def0,
    });
    try std.testing.expectEqual(@as(u32, 0x5678_9abc), middle);
    try std.testing.expectEqual(
        @as(?u32, 0x8000),
        rttTicksFromReport(middle, middle -% 0x10000, 0x8000),
    );
    try std.testing.expect(rttTicksFromReport(middle, 0, 0) == null);
    try std.testing.expect(rttTicksFromReport(middle, middle +% 1, 0) == null);
    try std.testing.expect(rttTicksFromReport(middle, middle -% 0x100, 0x200) == null);

    try std.testing.expectEqual(@as(i32, -1), cumulativeLostSigned(0x00ff_ffff));
    try std.testing.expectEqual(@as(i32, -8_388_608), cumulativeLostSigned(0x0080_0000));
    try std.testing.expectEqual(@as(i32, 8_388_607), cumulativeLostSigned(0x007f_ffff));
    try std.testing.expectEqual(@as(u32, 0x00ff_ffff), cumulativeLostBits(-1));
    try std.testing.expectEqual(@as(u32, 0x0080_0000), cumulativeLostBits(-9_000_000));
    try std.testing.expectEqual(@as(u32, 0x007f_ffff), cumulativeLostBits(9_000_000));
    try std.testing.expectEqual(@as(u8, 25), fractionLostFromInterval(100, 90));
    try std.testing.expectEqual(@as(u8, 255), fractionLostFromInterval(4, 0));
    try std.testing.expectEqual(@as(u8, 0), fractionLostFromInterval(0, 0));
    try std.testing.expectEqual(@as(u8, 0), fractionLostFromInterval(10, 11));
}
