const std = @import("std");

pub const Error = error{
    InvalidConfig,
};

pub const Config = struct {
    minimum_every_packets: u32 = 1,
    maximum_every_packets: u32 = 16,
    initial_every_packets: u32 = 4,
    minimum_interval_us: u32 = 1_000,
    maximum_interval_us: u32 = 20_000,
    initial_interval_us: u32 = 5_000,
    low_rtt_us: u32 = 50_000,
    high_rtt_us: u32 = 200_000,

    pub fn validate(self: *const Config) Error!void {
        if (self.minimum_every_packets == 0 or
            self.initial_every_packets < self.minimum_every_packets or
            self.maximum_every_packets < self.initial_every_packets) return error.InvalidConfig;
        if (self.minimum_interval_us == 0 or
            self.initial_interval_us < self.minimum_interval_us or
            self.maximum_interval_us < self.initial_interval_us) return error.InvalidConfig;
        if (self.low_rtt_us == 0 or self.high_rtt_us <= self.low_rtt_us) return error.InvalidConfig;
    }
};

pub const Controller = struct {
    config: Config,
    every_packets: u32,
    interval_us: u32,
    rtt_samples: u64 = 0,
    loss_events: u64 = 0,

    pub fn init(config: Config) Error!Controller {
        try config.validate();
        return .{
            .config = config,
            .every_packets = config.initial_every_packets,
            .interval_us = config.initial_interval_us,
        };
    }

    pub fn onRttSample(self: *Controller, rtt_us: u32) void {
        if (rtt_us >= self.config.high_rtt_us) {
            self.every_packets = @max(
                self.config.minimum_every_packets,
                self.every_packets / 2,
            );
            self.interval_us = @max(
                self.config.minimum_interval_us,
                self.interval_us / 2,
            );
        } else if (rtt_us <= self.config.low_rtt_us) {
            self.every_packets = @min(
                self.config.maximum_every_packets,
                self.every_packets + 1,
            );
            self.interval_us = @min(
                self.config.maximum_interval_us,
                self.interval_us + @max(1, self.interval_us / 2),
            );
        }
        self.rtt_samples += 1;
    }

    pub fn onLoss(self: *Controller) void {
        self.every_packets = self.config.minimum_every_packets;
        self.interval_us = self.config.minimum_interval_us;
        self.loss_events += 1;
    }
};

test "SRT ACK frequency reacts to RTT and loss" {
    var controller = try Controller.init(.{});
    controller.onRttSample(20_000);
    try std.testing.expectEqual(@as(u32, 5), controller.every_packets);
    try std.testing.expectEqual(@as(u32, 7_500), controller.interval_us);
    controller.onRttSample(300_000);
    try std.testing.expectEqual(@as(u32, 2), controller.every_packets);
    try std.testing.expectEqual(@as(u32, 3_750), controller.interval_us);
    controller.onRttSample(300_000);
    try std.testing.expectEqual(@as(u32, 1), controller.every_packets);
    try std.testing.expectEqual(@as(u32, 1_875), controller.interval_us);
    controller.onLoss();
    try std.testing.expectEqual(@as(u32, 1), controller.every_packets);
    try std.testing.expectEqual(@as(u32, 1_000), controller.interval_us);
    try std.testing.expectEqual(@as(u32, 1), controller.every_packets);
}
