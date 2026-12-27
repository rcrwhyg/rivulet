const std = @import("std");

pub const Error = error{
    InvalidConfig,
    InvalidState,
};

pub const Config = struct {
    initial_window_packets: u32 = 32,
    minimum_window_packets: u32 = 2,
    maximum_window_packets: u32 = 4_096,
    maximum_segment_size_bytes: u32 = 1_316,
    initial_rate_bytes_per_second: u64 = 1_000_000,
    minimum_rate_bytes_per_second: u64 = 32_000,
    maximum_rate_bytes_per_second: u64 = 100_000_000,

    pub fn validate(self: *const Config) Error!void {
        if (self.minimum_window_packets == 0 or
            self.initial_window_packets < self.minimum_window_packets or
            self.maximum_window_packets < self.initial_window_packets) return error.InvalidConfig;
        if (self.maximum_segment_size_bytes == 0) return error.InvalidConfig;
        if (self.minimum_rate_bytes_per_second == 0 or
            self.initial_rate_bytes_per_second < self.minimum_rate_bytes_per_second or
            self.maximum_rate_bytes_per_second < self.initial_rate_bytes_per_second)
        {
            return error.InvalidConfig;
        }
    }
};

pub const Controller = struct {
    config: Config,
    window_packets: u32,
    slow_start_threshold: u32,
    pacing_rate_bytes_per_second: u64,
    tokens: u64,
    last_refill_us: u64,
    acks_applied: u64 = 0,
    loss_events: u64 = 0,
    timeouts: u64 = 0,

    pub fn init(config: Config, now_us: u64) Error!Controller {
        try config.validate();
        return .{
            .config = config,
            .window_packets = config.initial_window_packets,
            .slow_start_threshold = config.maximum_window_packets,
            .pacing_rate_bytes_per_second = config.initial_rate_bytes_per_second,
            .tokens = config.initial_rate_bytes_per_second,
            .last_refill_us = now_us,
        };
    }

    pub fn onAck(self: *Controller, rtt_us: u32) void {
        if (self.window_packets < self.slow_start_threshold) {
            self.window_packets = @min(self.window_packets + 1, self.config.maximum_window_packets);
        } else {
            self.window_packets = @min(self.window_packets + 1, self.config.maximum_window_packets);
        }
        if (rtt_us != 0) {
            const rtt_scale = @min(@as(u64, rtt_us), 1_000_000);
            const rate = @max(
                self.config.minimum_rate_bytes_per_second,
                @min(
                    self.config.maximum_rate_bytes_per_second,
                    @as(u64, self.window_packets) *
                        self.config.maximum_segment_size_bytes * 1_000_000 / rtt_scale,
                ),
            );
            self.pacing_rate_bytes_per_second = rate;
        }
        self.acks_applied += 1;
    }

    pub fn onNak(self: *Controller, lost_packets: u32) void {
        if (lost_packets == 0) return;
        self.window_packets = @max(
            self.config.minimum_window_packets,
            self.window_packets / 2,
        );
        self.slow_start_threshold = self.window_packets;
        self.pacing_rate_bytes_per_second = @max(
            self.config.minimum_rate_bytes_per_second,
            self.pacing_rate_bytes_per_second / 2,
        );
        self.loss_events += 1;
    }

    pub fn onTimeout(self: *Controller) void {
        self.window_packets = self.config.minimum_window_packets;
        self.slow_start_threshold = self.config.minimum_window_packets;
        self.pacing_rate_bytes_per_second = self.config.minimum_rate_bytes_per_second;
        self.tokens = 0;
        self.timeouts += 1;
    }

    pub fn refill(self: *Controller, now_us: u64) void {
        if (now_us <= self.last_refill_us) return;
        const elapsed_us = now_us - self.last_refill_us;
        const generated = @as(u64, self.pacing_rate_bytes_per_second) * elapsed_us /
            std.time.us_per_s;
        const maximum_tokens = @max(self.pacing_rate_bytes_per_second, 1);
        self.tokens = @min(maximum_tokens, self.tokens + generated);
        self.last_refill_us = now_us;
    }

    pub fn canSend(self: *Controller, bytes: usize, now_us: u64) bool {
        if (bytes == 0) return false;
        self.refill(now_us);
        return bytes <= self.tokens;
    }

    pub fn availableTokens(self: *Controller, now_us: u64) u64 {
        self.refill(now_us);
        return self.tokens;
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

test "SRT congestion controller applies AIMD and floors" {
    var controller = try Controller.init(.{
        .initial_window_packets = 8,
        .minimum_window_packets = 2,
        .maximum_window_packets = 64,
        .initial_rate_bytes_per_second = 100_000,
        .minimum_rate_bytes_per_second = 10_000,
    }, 0);
    controller.onAck(50_000);
    try std.testing.expectEqual(@as(u32, 9), controller.window_packets);
    controller.onNak(1);
    try std.testing.expectEqual(@as(u32, 4), controller.window_packets);
    controller.onNak(1);
    try std.testing.expectEqual(@as(u32, 2), controller.window_packets);
    controller.onNak(1);
    try std.testing.expectEqual(@as(u32, 2), controller.window_packets);
    controller.onTimeout();
    try std.testing.expectEqual(@as(u64, 0), controller.tokens);
    try std.testing.expectEqual(@as(u32, 2), controller.window_packets);
}

test "SRT congestion pacing refills and consumes bounded tokens" {
    var controller = try Controller.init(.{
        .initial_rate_bytes_per_second = 10_000,
        .minimum_rate_bytes_per_second = 1_000,
        .maximum_rate_bytes_per_second = 100_000,
    }, 0);
    controller.tokens = 0;
    try std.testing.expect(!controller.canSend(1_000, 50_000));
    try std.testing.expect(try controller.canSendAndConsume(500, 100_000));
    try std.testing.expectEqual(@as(u64, 500), controller.tokens);
    controller.refill(200_000);
    try std.testing.expectEqual(@as(u64, 1_500), controller.tokens);
}
