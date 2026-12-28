const std = @import("std");
const rtp = @import("rivulet_rtp");

const ZeroRandom = struct {
    fn fill(_: *ZeroRandom, buf: []u8) void {
        @memset(buf, 0);
    }
};

test "rivulet_rtp exposes stateful transport controllers" {
    var bandwidth = try rtp.bandwidth.Controller.init(.{
        .minimum_bitrate = 100_000,
        .maximum_bitrate = 10_000_000,
        .initial_bitrate = 1_000_000,
    }, 0);
    bandwidth.onRemb(4_000_000);
    try std.testing.expectEqual(@as(u64, 4_000_000), bandwidth.target_bitrate);

    var scheduler = try rtp.rtcp_schedule.Scheduler.init(.{
        .sender_report_interval_us = 100,
        .receiver_report_interval_us = 250,
        .feedback_interval_us = 175,
    });
    scheduler.start(1_000);
    try std.testing.expectEqual(@as(?u64, 1_100), scheduler.nextSenderDeadline());
    try std.testing.expect(scheduler.poll(1_100).sender_report);

    var zero_random: ZeroRandom = .{};
    const random = std.Random.init(&zero_random, ZeroRandom.fill);
    var rfc_scheduler = try rtp.rtcp_schedule.Rfc3550Scheduler.init(.{
        .members = 1,
        .senders = 0,
        .rtcp_bandwidth_octets_per_second = 1_000,
        .average_rtcp_size_octets = 1_000,
        .feedback_interval_us = 10_000_000,
    });
    try rfc_scheduler.start(0, random);
    const report_deadline = rfc_scheduler.nextReportDeadline().?;
    const report_due = try rfc_scheduler.poll(report_deadline, 0, random);
    try std.testing.expect(report_due.receiver_report);
    try std.testing.expect(!report_due.sender_report);

    var keyframe = try rtp.keyframe.Requester.init(.{
        .minimum_interval_us = 100,
        .fir_fallback_us = 250,
    });
    keyframe.notePli(1_000);
    try std.testing.expectEqual(rtp.keyframe.Kind.pli, keyframe.poll(1_000).?);

    var suppressor = rtp.rtx_suppression.Suppressor.init(.{
        .suppress_interval_us = 100,
    });
    suppressor.mark(1, 42, 0);
    try std.testing.expect(suppressor.isSuppressed(1, 42, 50));
    try std.testing.expect(!suppressor.isSuppressed(1, 42, 100));
}
