const std = @import("std");
const analysis = @import("rivulet_rtp_analysis");

test "rivulet_rtp_analysis exposes stateful controllers" {
    var bandwidth = try analysis.bandwidth.Controller.init(.{
        .minimum_bitrate = 100_000,
        .maximum_bitrate = 10_000_000,
        .initial_bitrate = 1_000_000,
    }, 0);
    bandwidth.onRemb(4_000_000);
    try std.testing.expectEqual(@as(u64, 4_000_000), bandwidth.target_bitrate);

    var scheduler = try analysis.rtcp_schedule.Scheduler.init(.{
        .sender_report_interval_us = 100,
        .receiver_report_interval_us = 250,
        .feedback_interval_us = 175,
    });
    scheduler.start(1_000);
    try std.testing.expectEqual(@as(?u64, 1_100), scheduler.nextSenderDeadline());
    try std.testing.expect(scheduler.poll(1_100).sender_report);

    var keyframe = try analysis.keyframe.Requester.init(.{
        .minimum_interval_us = 100,
        .fir_fallback_us = 250,
    });
    keyframe.notePli(1_000);
    try std.testing.expectEqual(analysis.keyframe.Kind.pli, keyframe.poll(1_000).?);

    var suppressor = analysis.rtx_suppress.Suppressor.init(.{
        .suppress_interval_us = 100,
    });
    suppressor.mark(1, 42, 0);
    try std.testing.expect(suppressor.isSuppressed(1, 42, 50));
    try std.testing.expect(!suppressor.isSuppressed(1, 42, 100));
}
