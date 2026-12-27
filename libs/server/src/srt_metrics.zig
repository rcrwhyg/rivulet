const std = @import("std");
const crypto = @import("rivulet-crypto-transport");
const observability = @import("rivulet-observability");

pub const Error = observability.MetricRegistry.SetterError ||
    observability.MetricNameError;

fn setGauge(
    metrics: *observability.MetricRegistry,
    name_buffer: *[160]u8,
    metric_prefix: []const u8,
    suffix: []const u8,
    help: []const u8,
    value: u64,
) Error!void {
    const name = std.fmt.bufPrint(name_buffer, "{s}_{s}", .{
        metric_prefix,
        suffix,
    }) catch return error.BufferTooSmall;
    try metrics.setGauge(name, help, @floatFromInt(value));
}

/// Maps one SRT media-session snapshot to prefixed Prometheus metrics. The
/// prefix keeps independent sessions and registry resources from overwriting
/// one shared unlabelled series.
pub fn record(
    stats: crypto.srt_session.Stats,
    metrics: *observability.MetricRegistry,
    metric_prefix: []const u8,
) Error!void {
    try observability.validateMetricPrefix(metric_prefix);
    var name_buffer: [160]u8 = undefined;
    const counters = [_]struct {
        suffix: []const u8,
        value: u64,
        help: []const u8,
    }{
        .{
            .suffix = "received_packets_total",
            .value = stats.received_packets,
            .help = "Accepted SRT media packets.",
        },
        .{
            .suffix = "duplicate_packets_total",
            .value = stats.duplicate_packets,
            .help = "Duplicate SRT media packets.",
        },
        .{
            .suffix = "published_packets_total",
            .value = stats.published_packets,
            .help = "Published SRT media access units.",
        },
        .{
            .suffix = "sender_packets_sent_total",
            .value = stats.sender_packets_sent,
            .help = "SRT sender packets enqueued for transmission.",
        },
        .{
            .suffix = "sender_packets_retransmitted_total",
            .value = stats.sender_packets_retransmitted,
            .help = "SRT sender packets selected for retransmission.",
        },
        .{
            .suffix = "sender_packets_acked_total",
            .value = stats.sender_packets_acked,
            .help = "SRT sender packets cumulatively acknowledged.",
        },
        .{
            .suffix = "sender_packets_dropped_total",
            .value = stats.sender_packets_dropped,
            .help = "SRT sender packets dropped by policy.",
        },
        .{
            .suffix = "encrypted_packets_sent_total",
            .value = stats.encrypted_packets_sent,
            .help = "SRT data packets encrypted for transmission.",
        },
        .{
            .suffix = "encrypted_packets_received_total",
            .value = stats.encrypted_packets_received,
            .help = "SRT data packets decrypted after receipt.",
        },
        .{
            .suffix = "decryption_rejected_total",
            .value = stats.decryption_rejected,
            .help = "SRT data packets rejected by encryption policy.",
        },
        .{
            .suffix = "delivery_late_dropped_total",
            .value = stats.delivery_late_dropped_packets,
            .help = "SRT packets dropped after their delivery deadline.",
        },
        .{
            .suffix = "delivery_gap_abandoned_total",
            .value = stats.delivery_gap_abandoned_packets,
            .help = "SRT missing packets abandoned to unblock delivery.",
        },
        .{
            .suffix = "delivery_orphan_packets_total",
            .value = stats.delivery_orphan_packets,
            .help = "SRT continuation packets delivered without an assembly.",
        },
        .{
            .suffix = "delivery_assembly_discards_total",
            .value = stats.delivery_assembly_discards,
            .help = "SRT partial assemblies invalidated by gap abandonment.",
        },
        .{
            .suffix = "delivery_delivered_total",
            .value = stats.delivery_delivered_packets,
            .help = "SRT packets delivered through TSBPD.",
        },
        .{
            .suffix = "acks_applied_total",
            .value = stats.acks_applied,
            .help = "SRT ACK events applied to congestion control.",
        },
        .{
            .suffix = "loss_events_total",
            .value = stats.loss_events,
            .help = "SRT loss events applied to congestion control.",
        },
        .{
            .suffix = "timeouts_total",
            .value = stats.timeouts,
            .help = "SRT sender timeout events.",
        },
        .{
            .suffix = "ack_ack_samples_total",
            .value = stats.ack_ack_samples,
            .help = "SRT ACKACK RTT samples.",
        },
    };
    for (counters) |counter| {
        const name = std.fmt.bufPrint(&name_buffer, "{s}_{s}", .{
            metric_prefix,
            counter.suffix,
        }) catch return error.BufferTooSmall;
        try metrics.setCounter(name, counter.help, counter.value);
    }
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "sender_outstanding_packets",
        "SRT sender packets awaiting acknowledgement.",
        stats.sender_outstanding_packets,
    );
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "sender_outstanding_bytes",
        "SRT sender wire bytes awaiting acknowledgement.",
        stats.sender_outstanding_bytes,
    );
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "delivery_queued_packets",
        "SRT packets queued for TSBPD delivery.",
        stats.delivery_queued_packets,
    );
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "delivery_queued_bytes",
        "SRT payload bytes queued for TSBPD delivery.",
        stats.delivery_queued_bytes,
    );
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "delivery_pending_loss_packets",
        "SRT sequence distance blocked by pending loss.",
        stats.delivery_pending_loss_packets,
    );
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "congestion_window_packets",
        "Current SRT congestion window in packets.",
        stats.congestion_window_packets,
    );
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "pacing_rate_bytes_per_second",
        "Current SRT pacing rate in bytes per second.",
        stats.pacing_rate_bytes_per_second,
    );
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "srtt_microseconds",
        "Smoothed SRT round-trip time in microseconds, or zero before sampling.",
        stats.srtt_us orelse 0,
    );
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "rttvar_microseconds",
        "SRT round-trip time variance in microseconds.",
        stats.rttvar_us,
    );
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "rto_microseconds",
        "Current SRT retransmission timeout in microseconds.",
        stats.rto_us,
    );
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "ack_every_packets",
        "Current SRT ACK packet threshold.",
        stats.ack_every_packets,
    );
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "ack_interval_microseconds",
        "Current SRT delayed ACK interval in microseconds.",
        stats.ack_interval_us,
    );
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "shutdown_received",
        "Whether the peer sent an SRT shutdown request.",
        @intFromBool(stats.shutdown_received),
    );
    try setGauge(
        metrics,
        &name_buffer,
        metric_prefix,
        "shutdown_sent",
        "Whether this endpoint sent an SRT shutdown request.",
        @intFromBool(stats.shutdown_sent),
    );
}

test "SRT metric mapping records counters and gauges under a safe prefix" {
    const stats: crypto.srt_session.Stats = .{
        .local_socket_id = 1,
        .peer_socket_id = 2,
        .received_packets = 3,
        .duplicate_packets = 4,
        .published_packets = 5,
        .sender_packets_sent = 6,
        .sender_packets_retransmitted = 7,
        .sender_packets_acked = 8,
        .sender_packets_dropped = 9,
        .encrypted_packets_sent = 10,
        .encrypted_packets_received = 11,
        .decryption_rejected = 12,
        .sender_outstanding_packets = 10,
        .sender_outstanding_bytes = 11,
        .delivery_queued_packets = 12,
        .delivery_queued_bytes = 13,
        .delivery_late_dropped_packets = 14,
        .delivery_gap_abandoned_packets = 15,
        .delivery_orphan_packets = 16,
        .delivery_assembly_discards = 17,
        .delivery_delivered_packets = 15,
        .delivery_pending_loss_packets = 16,
        .congestion_window_packets = 17,
        .pacing_rate_bytes_per_second = 18,
        .acks_applied = 19,
        .loss_events = 20,
        .timeouts = 21,
        .srtt_us = 22,
        .rttvar_us = 23,
        .rto_us = 24,
        .ack_ack_samples = 25,
        .ack_every_packets = 26,
        .ack_interval_us = 27,
        .shutdown_received = true,
        .shutdown_sent = true,
    };
    var metrics = observability.MetricRegistry.init(std.testing.allocator);
    defer metrics.deinit();

    try record(stats, &metrics, "srt_session");
    try std.testing.expectEqual(
        @as(f64, 3),
        metrics.value("srt_session_received_packets_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 7),
        metrics.value("srt_session_sender_packets_retransmitted_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 10),
        metrics.value("srt_session_encrypted_packets_sent_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 11),
        metrics.value("srt_session_encrypted_packets_received_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 12),
        metrics.value("srt_session_decryption_rejected_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 16),
        metrics.value("srt_session_delivery_pending_loss_packets").?,
    );
    try std.testing.expectEqual(
        @as(f64, 15),
        metrics.value("srt_session_delivery_gap_abandoned_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 16),
        metrics.value("srt_session_delivery_orphan_packets_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 17),
        metrics.value("srt_session_delivery_assembly_discards_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 17),
        metrics.value("srt_session_congestion_window_packets").?,
    );
    try std.testing.expectEqual(
        @as(f64, 22),
        metrics.value("srt_session_srtt_microseconds").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("srt_session_shutdown_sent").?,
    );
    try std.testing.expectError(
        error.InvalidMetricPrefix,
        record(stats, &metrics, "0invalid"),
    );
    try std.testing.expectError(
        error.InvalidMetricPrefix,
        record(stats, &metrics, "invalid-prefix"),
    );
}
