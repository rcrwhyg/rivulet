const std = @import("std");
const rtcp = @import("rivulet_rtcp");
const feedback = rtcp.feedback;

pub const Error = error{
    InvalidConfig,
};

pub const Kind = enum(u8) {
    pli,
    fir,
};

pub const Config = struct {
    minimum_interval_us: u64 = 200_000,
    fir_fallback_us: u64 = 1_000_000,

    pub fn validate(self: *const Config) Error!void {
        if (self.minimum_interval_us == 0 or self.minimum_interval_us > 10_000_000) {
            return error.InvalidConfig;
        }
        if (self.fir_fallback_us < self.minimum_interval_us or
            self.fir_fallback_us > 60_000_000) return error.InvalidConfig;
    }
};

pub const Requester = struct {
    config: Config,
    last_request_us: ?u64 = null,
    pli_pending_since_us: ?u64 = null,
    fir_pending_since_us: ?u64 = null,
    last_keyframe_us: ?u64 = null,
    requests_sent: u64 = 0,
    requests_suppressed: u64 = 0,

    pub fn init(config: Config) Error!Requester {
        try config.validate();
        return .{ .config = config };
    }

    pub fn notePli(self: *Requester, now_us: u64) void {
        if (self.pli_pending_since_us == null) self.pli_pending_since_us = now_us;
    }

    pub fn noteFir(self: *Requester, now_us: u64) void {
        if (self.fir_pending_since_us == null) self.fir_pending_since_us = now_us;
    }

    pub fn noteFeedback(self: *Requester, summary: feedback.Summary, now_us: u64) void {
        switch (summary) {
            .pli => self.notePli(now_us),
            .fir => self.noteFir(now_us),
            else => {},
        }
    }

    pub fn noteKeyframe(self: *Requester, now_us: u64) void {
        self.last_keyframe_us = now_us;
        self.pli_pending_since_us = null;
        self.fir_pending_since_us = null;
    }

    pub fn nextDeadlineUs(self: *const Requester) ?u64 {
        var earliest: ?u64 = null;
        if (self.pli_pending_since_us) |pending| {
            const deadline = if (self.last_request_us) |last|
                @max(pending, last +| self.config.minimum_interval_us)
            else
                pending;
            earliest = deadline;
        }
        if (self.fir_pending_since_us) |pending| {
            const deadline = if (self.last_request_us) |last|
                @max(pending, last +| self.config.minimum_interval_us)
            else
                pending;
            if (earliest == null or deadline < earliest.?) earliest = deadline;
        }
        return earliest;
    }

    /// Emits at most one request per minimum interval. PLI is preferred; FIR is
    /// used after the fallback interval when no keyframe arrives.
    pub fn poll(self: *Requester, now_us: u64) ?Kind {
        if (self.last_request_us) |last| {
            if (now_us -| last < self.config.minimum_interval_us) {
                if (self.pli_pending_since_us != null or self.fir_pending_since_us != null) {
                    self.requests_suppressed += 1;
                }
                return null;
            }
        }
        if (self.pli_pending_since_us) |pending| {
            if (now_us -| pending >= self.config.fir_fallback_us) {
                self.clearPending();
                self.last_request_us = now_us;
                self.requests_sent += 1;
                return .fir;
            }
            self.pli_pending_since_us = null;
            self.last_request_us = now_us;
            self.requests_sent += 1;
            return .pli;
        }
        if (self.fir_pending_since_us != null) {
            self.fir_pending_since_us = null;
            self.last_request_us = now_us;
            self.requests_sent += 1;
            return .fir;
        }
        return null;
    }

    fn clearPending(self: *Requester) void {
        self.pli_pending_since_us = null;
        self.fir_pending_since_us = null;
    }
};

test "keyframe requester throttles PLI and falls back to FIR" {
    var requester = try Requester.init(.{
        .minimum_interval_us = 100,
        .fir_fallback_us = 250,
    });
    try std.testing.expectEqual(@as(?u64, null), requester.nextDeadlineUs());
    requester.notePli(1_000);
    try std.testing.expectEqual(@as(?u64, 1_000), requester.nextDeadlineUs());
    try std.testing.expectEqual(Kind.pli, requester.poll(1_000).?);
    requester.notePli(1_050);
    try std.testing.expectEqual(@as(?u64, 1_100), requester.nextDeadlineUs());
    try std.testing.expect((requester.poll(1_050)) == null);
    try std.testing.expectEqual(@as(u64, 1), requester.requests_suppressed);
    try std.testing.expectEqual(Kind.fir, requester.poll(1_300).?);
    requester.noteFir(1_400);
    try std.testing.expectEqual(@as(?u64, 1_400), requester.nextDeadlineUs());
    try std.testing.expectEqual(Kind.fir, requester.poll(1_500).?);
    requester.notePli(1_600);
    requester.noteKeyframe(1_650);
    try std.testing.expectEqual(@as(?u64, null), requester.nextDeadlineUs());
    try std.testing.expect((requester.poll(2_000)) == null);
}
