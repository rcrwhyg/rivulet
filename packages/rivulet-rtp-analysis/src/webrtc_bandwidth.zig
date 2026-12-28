const std = @import("std");
const rtcp = @import("rivulet_rtcp");
const twcc = rtcp.twcc;

pub const Error = error{
    InvalidConfig,
    InvalidState,
};

pub const Config = struct {
    minimum_bitrate: u64 = 100_000,
    maximum_bitrate: u64 = 20_000_000,
    initial_bitrate: u64 = 2_000_000,
    high_loss_per_mille: u16 = 100,
    low_loss_per_mille: u16 = 20,
    decrease_percent: u8 = 15,
    increase_percent: u8 = 5,

    pub fn validate(self: *const Config) Error!void {
        if (self.minimum_bitrate == 0 or
            self.initial_bitrate < self.minimum_bitrate or
            self.maximum_bitrate < self.initial_bitrate) return error.InvalidConfig;
        if (self.low_loss_per_mille >= self.high_loss_per_mille or
            self.high_loss_per_mille > 1_000) return error.InvalidConfig;
        if (self.decrease_percent == 0 or self.decrease_percent > 100 or
            self.increase_percent == 0 or self.increase_percent > 100) return error.InvalidConfig;
    }
};

pub const Controller = struct {
    config: Config,
    target_bitrate: u64,
    tokens: u64,
    last_refill_us: u64,
    updates: u64 = 0,
    remb_updates: u64 = 0,
    twcc_updates: u64 = 0,

    pub fn init(config: Config, now_us: u64) Error!Controller {
        try config.validate();
        return .{
            .config = config,
            .target_bitrate = config.initial_bitrate,
            .tokens = config.initial_bitrate,
            .last_refill_us = now_us,
        };
    }

    pub fn onRemb(self: *Controller, bitrate: u64) void {
        self.target_bitrate = @max(
            self.config.minimum_bitrate,
            @min(bitrate, self.config.maximum_bitrate),
        );
        self.updates += 1;
        self.remb_updates += 1;
    }

    pub fn onTwcc(self: *Controller, summary: twcc.Summary) void {
        if (summary.status_count == 0) return;
        const loss_per_mille = @as(u64, summary.missing_count) * 1_000 / summary.status_count;
        if (loss_per_mille >= self.config.high_loss_per_mille) {
            self.target_bitrate = @max(
                self.config.minimum_bitrate,
                self.target_bitrate * (100 - self.config.decrease_percent) / 100,
            );
        } else if (loss_per_mille <= self.config.low_loss_per_mille) {
            self.target_bitrate = @min(
                self.config.maximum_bitrate,
                self.target_bitrate * (100 + self.config.increase_percent) / 100,
            );
        }
        self.updates += 1;
        self.twcc_updates += 1;
    }

    pub fn refill(self: *Controller, now_us: u64) void {
        if (now_us <= self.last_refill_us) return;
        const elapsed_us = now_us - self.last_refill_us;
        const generated = self.target_bitrate * elapsed_us / (8 * std.time.us_per_s);
        self.tokens = @min(self.target_bitrate / 8, self.tokens + generated);
        self.last_refill_us = now_us;
    }

    pub fn canSend(self: *Controller, bytes: usize, now_us: u64) bool {
        if (bytes == 0) return false;
        self.refill(now_us);
        return bytes <= self.tokens;
    }

    pub fn consume(self: *Controller, bytes: usize) Error!void {
        if (bytes == 0 or bytes > self.tokens) return error.InvalidState;
        self.tokens -= bytes;
    }

    pub fn canSendAndConsume(self: *Controller, bytes: usize, now_us: u64) Error!bool {
        if (!self.canSend(bytes, now_us)) return false;
        try self.consume(bytes);
        return true;
    }
};

test "WebRTC bandwidth controller applies REMB and TWCC loss" {
    var controller = try Controller.init(.{
        .minimum_bitrate = 100_000,
        .maximum_bitrate = 10_000_000,
        .initial_bitrate = 1_000_000,
    }, 0);
    controller.onRemb(4_000_000);
    try std.testing.expectEqual(@as(u64, 4_000_000), controller.target_bitrate);
    controller.onTwcc(.{
        .sender_ssrc = 1,
        .media_ssrc = 2,
        .base_sequence = 0,
        .status_count = 10,
        .reference_time = 0,
        .feedback_packet_count = 0,
        .received_count = 8,
        .missing_count = 2,
        .chunk_count = 1,
    });
    try std.testing.expectEqual(@as(u64, 3_400_000), controller.target_bitrate);
    controller.onTwcc(.{
        .sender_ssrc = 1,
        .media_ssrc = 2,
        .base_sequence = 0,
        .status_count = 100,
        .reference_time = 0,
        .feedback_packet_count = 1,
        .received_count = 100,
        .missing_count = 0,
        .chunk_count = 1,
    });
    try std.testing.expectEqual(@as(u64, 3_570_000), controller.target_bitrate);
}

test "WebRTC bandwidth pacer enforces bounded tokens" {
    var controller = try Controller.init(.{
        .initial_bitrate = 80_000,
        .minimum_bitrate = 10_000,
        .maximum_bitrate = 1_000_000,
    }, 0);
    controller.tokens = 0;
    try std.testing.expect(!controller.canSend(1_000, 50_000));
    try std.testing.expect(try controller.canSendAndConsume(500, 100_000));
    try std.testing.expect(controller.tokens <= 10_000);
}
