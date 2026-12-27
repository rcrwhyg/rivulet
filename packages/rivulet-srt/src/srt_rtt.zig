const std = @import("std");

pub const Error = error{
    InvalidConfig,
    InvalidSample,
};

pub const Config = struct {
    initial_rtt_us: u32 = 100_000,
    minimum_rto_us: u32 = 20_000,
    maximum_rto_us: u32 = 60_000_000,

    pub fn validate(self: *const Config) Error!void {
        if (self.initial_rtt_us == 0 or self.minimum_rto_us == 0 or
            self.maximum_rto_us < self.minimum_rto_us) return error.InvalidConfig;
    }
};

pub const Estimator = struct {
    config: Config,
    initialized: bool = false,
    srtt_us: u32 = 0,
    rttvar_us: u32 = 0,
    rto_us: u32,
    samples: u64 = 0,

    pub fn init(config: Config) Error!Estimator {
        try config.validate();
        return .{
            .config = config,
            .rto_us = @max(config.minimum_rto_us, config.initial_rtt_us),
        };
    }

    pub fn onSample(self: *Estimator, sample_us: u32) Error!void {
        if (sample_us == 0) return error.InvalidSample;
        if (!self.initialized) {
            self.srtt_us = sample_us;
            self.rttvar_us = sample_us / 2;
            self.initialized = true;
        } else {
            const difference = if (sample_us >= self.srtt_us)
                sample_us - self.srtt_us
            else
                self.srtt_us - sample_us;
            self.rttvar_us = @intCast(
                (@as(u64, self.rttvar_us) * 3 + difference) / 4,
            );
            self.srtt_us = @intCast(
                (@as(u64, self.srtt_us) * 7 + sample_us) / 8,
            );
        }
        const candidate = @as(u64, self.srtt_us) + @as(u64, self.rttvar_us) * 4;
        self.rto_us = @intCast(@max(
            @as(u64, self.config.minimum_rto_us),
            @min(candidate, self.config.maximum_rto_us),
        ));
        self.samples += 1;
    }

    pub fn srtt(self: *const Estimator) ?u32 {
        return if (self.initialized) self.srtt_us else null;
    }
};

test "SRT RTT estimator smooths samples and clamps RTO" {
    var estimator = try Estimator.init(.{
        .initial_rtt_us = 100_000,
        .minimum_rto_us = 20_000,
        .maximum_rto_us = 1_000_000,
    });
    try estimator.onSample(100_000);
    try std.testing.expectEqual(@as(u32, 100_000), estimator.srtt().?);
    try std.testing.expectEqual(@as(u32, 50_000), estimator.rttvar_us);
    try std.testing.expectEqual(@as(u32, 300_000), estimator.rto_us);
    try estimator.onSample(200_000);
    try std.testing.expectEqual(@as(u32, 112_500), estimator.srtt().?);
    try std.testing.expectEqual(@as(u32, 62_500), estimator.rttvar_us);
    try std.testing.expectEqual(@as(u32, 362_500), estimator.rto_us);
    try estimator.onSample(10_000_000);
    try std.testing.expectEqual(@as(u32, 1_000_000), estimator.rto_us);
    try std.testing.expectError(error.InvalidSample, estimator.onSample(0));
}
