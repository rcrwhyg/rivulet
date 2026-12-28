const std = @import("std");
const rivulet_config = @import("rivulet-config");
const rivulet_net = @import("rivulet-net");
const rivulet_media = @import("rivulet-media");
const rivulet_server = @import("rivulet-server");
const rivulet_crypto_transport = @import("rivulet-crypto-transport");
const rivulet_observability = @import("rivulet-observability");
const clock = @import("../clock.zig");

const readMonotonicNs = clock.readMonotonicNs;

pub const SrtRuntime = struct {
    pipeline: rivulet_media.Pipeline,
    listener: rivulet_server.SrtUdpListener,
    prng: std.Random.DefaultPrng,

    pub fn init(
        self: *SrtRuntime,
        allocator: std.mem.Allocator,
        io: std.Io,
        registry: *rivulet_server.Registry,
        config: rivulet_config.SrtConfig,
    ) !void {
        const track_kind = std.meta.stringToEnum(
            rivulet_media.TrackKind,
            config.track_kind,
        ) orelse return error.InvalidSrtConfig;
        const codec = std.meta.stringToEnum(
            rivulet_media.Codec,
            config.codec,
        ) orelse return error.InvalidSrtConfig;
        const payload_format = std.meta.stringToEnum(
            rivulet_media.PayloadFormat,
            config.payload_format,
        ) orelse return error.InvalidSrtConfig;
        const address = try rivulet_net.Address.parseLiteral(config.listen);
        var socket = try rivulet_net.UdpSession.bind(
            io,
            address,
            .{ .high = config.socket_id, .low = 1 },
            .{
                .ip6_only = switch (address) {
                    .ip4 => null,
                    .ip6 => false,
                },
            },
        );
        errdefer socket.close(io);
        const local_address = socket.localAddress();
        const local_words = rivulet_server.srtAddressWords(local_address);
        const encryption_cipher: rivulet_crypto_transport.srt_crypto.Cipher =
            if (std.mem.eql(u8, config.encryption_cipher, "none"))
                .none
            else if (std.mem.eql(u8, config.encryption_cipher, "aes_128"))
                .aes_128
            else if (std.mem.eql(u8, config.encryption_cipher, "aes_256"))
                .aes_256
            else
                return error.InvalidSrtConfig;
        const encryption_passphrase: ?[]const u8 =
            if (config.encryption_passphrase.len == 0)
                null
            else
                config.encryption_passphrase;
        if ((encryption_cipher == .none) != (encryption_passphrase == null)) {
            return error.InvalidSrtConfig;
        }
        const track = rivulet_media.Track.init(
            config.track_id,
            track_kind,
            codec,
            payload_format,
            config.clock_rate,
        );
        try provisionSrtStreams(registry, config.streams, track, readMonotonicNs(io));
        var seed_bytes: [8]u8 = undefined;
        io.randomSecure(&seed_bytes) catch io.random(&seed_bytes);
        self.* = .{
            .pipeline = rivulet_media.Pipeline.init(allocator, 64),
            .listener = undefined,
            .prng = std.Random.DefaultPrng.init(
                std.mem.readInt(u64, &seed_bytes, .little),
            ),
        };
        errdefer self.pipeline.deinit();
        const delivery_delay_ms = std.math.cast(
            u16,
            (@as(u64, config.delivery_delay_us) + std.time.us_per_ms - 1) /
                std.time.us_per_ms,
        ) orelse return error.InvalidSrtConfig;
        const listener_config: rivulet_crypto_transport.srt_handshake.ListenerConfig = .{
            .local_socket_id = config.socket_id,
            .local_address = local_words,
            .local_port = local_address.getPort(),
            .initial_sequence = config.initial_sequence,
            .advertised_cipher = encryption_cipher,
            .passphrase = encryption_passphrase,
            .random = if (encryption_passphrase != null)
                self.prng.random()
            else
                null,
            .maximum_transmission_unit = config.maximum_transmission_unit,
            .maximum_flow_window = config.maximum_flow_window,
            .cookie_secret = config.cookie_secret,
            .receiver_delay_ms = delivery_delay_ms,
            .sender_delay_ms = delivery_delay_ms,
        };
        try listener_config.validate();
        self.listener = try rivulet_server.SrtUdpListener.init(
            allocator,
            io,
            socket,
            registry,
            &self.pipeline,
            listener_config,
            .{
                .track = track,
                .local_initial_sequence = config.initial_sequence,
                .delivery_delay_us = config.delivery_delay_us,
                .use_negotiated_tsbpd_delay = true,
                .gap_abandonment_timeout_us = config.gap_abandonment_timeout_us,
            },
            .{
                .maximum_sessions = config.maximum_sessions,
                .maximum_subscriber_frames = config.maximum_subscriber_frames,
                .maximum_gop_cache_frames = config.maximum_gop_cache_frames,
                .maximum_gop_cache_bytes = config.maximum_gop_cache_bytes,
                .maximum_subscriber_payload_bytes = config.maximum_subscriber_payload_bytes,
                .maximum_subscriber_packets_per_poll = config.maximum_subscriber_packets_per_poll,
                .maximum_subscriber_bytes_per_poll = config.maximum_subscriber_bytes_per_poll,
                .maximum_total_subscriber_packets_per_poll = config.maximum_total_subscriber_packets_per_poll,
                .maximum_total_subscriber_bytes_per_poll = config.maximum_total_subscriber_bytes_per_poll,
                .maximum_retransmission_bytes_per_poll = config.maximum_retransmission_bytes_per_poll,
            },
        );
    }

    pub fn deinit(self: *SrtRuntime) void {
        self.listener.deinit();
        self.pipeline.deinit();
        std.crypto.secureZero(u8, std.mem.asBytes(&self.prng));
        self.* = undefined;
    }
};

pub const SrtListenerMetricsContext = struct {
    pub fn refresh(
        context: *anyopaque,
        metrics: *rivulet_observability.MetricRegistry,
    ) rivulet_observability.PublicationError!void {
        const runtime: *SrtRuntime = @ptrCast(@alignCast(context));
        publishSrtMetrics(runtime, metrics);
    }
};

fn recordSrtCacheMetrics(
    runtime: *SrtRuntime,
    metrics: *rivulet_observability.MetricRegistry,
) void {
    const cache_stats = runtime.listener.cacheStats();
    metrics.setGauge(
        "rivulet_srt_gop_cache_pipelines",
        "Active SRT per-stream media pipelines with GOP caching.",
        @floatFromInt(cache_stats.cached_pipelines),
    ) catch |err| {
        std.debug.print("cannot publish SRT GOP pipeline metrics: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_srt_gop_cache_capacity_frames",
        "Configured SRT GOP cache capacity in frames per stream.",
        @floatFromInt(cache_stats.maximum_gop_frames),
    ) catch |err| {
        std.debug.print("cannot publish SRT GOP capacity metrics: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_srt_gop_cache_capacity_bytes",
        "Configured SRT GOP cache payload byte budget per stream.",
        @floatFromInt(cache_stats.maximum_gop_bytes),
    ) catch |err| {
        std.debug.print("cannot publish SRT GOP byte capacity metrics: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_srt_gop_cache_frames",
        "Frames retained in active SRT GOP caches.",
        @floatFromInt(cache_stats.cached_frames),
    ) catch |err| {
        std.debug.print("cannot publish SRT GOP cache metrics: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_srt_gop_cache_bytes",
        "Payload bytes retained in active SRT GOP caches.",
        @floatFromInt(cache_stats.cached_bytes),
    ) catch |err| {
        std.debug.print("cannot publish SRT GOP byte cache metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_gop_cache_resets_total",
        "SRT GOP cache resets caused by new keyframes.",
        cache_stats.cache_resets,
    ) catch |err| {
        std.debug.print("cannot publish SRT GOP reset metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_gop_cache_dangling_frames_total",
        "SRT interframes discarded before their first GOP keyframe.",
        cache_stats.cache_dangling_frames,
    ) catch |err| {
        std.debug.print("cannot publish SRT GOP dangling metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_gop_cache_source_restarts_total",
        "SRT GOP cache invalidations caused by logical source restarts.",
        cache_stats.cache_source_restarts,
    ) catch |err| {
        std.debug.print("cannot publish SRT GOP restart metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_gop_cache_frame_budget_rejections_total",
        "SRT GOP cache frames rejected when the frame budget was exceeded.",
        cache_stats.cache_frame_budget_rejections,
    ) catch |err| {
        std.debug.print("cannot publish SRT GOP frame budget metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_gop_cache_byte_budget_rejections_total",
        "SRT GOP cache frames rejected when the payload byte budget was exceeded.",
        cache_stats.cache_byte_budget_rejections,
    ) catch |err| {
        std.debug.print("cannot publish SRT GOP byte budget metrics: {t}\n", .{err});
    };
}

fn provisionSrtStreams(
    registry: *rivulet_server.Registry,
    streams: []const rivulet_config.SrtStreamConfig,
    track: rivulet_media.Track,
    now_ns: u64,
) !void {
    const track_input = [_]rivulet_server.TrackInput{.{
        .id = "v0",
        .kind = track.kind,
        .codec = track.codec,
        .clock_rate = track.clock_rate,
        .payload_format = @tagName(track.payload_format),
    }};
    for (streams) |stream| {
        _ = try registry.createStream(.{
            .key = .{
                .tenant = stream.tenant,
                .namespace = stream.namespace,
                .stream_id = stream.stream_id,
            },
            .tracks = &track_input,
        }, now_ns);
    }
}

pub fn publishSrtMetrics(
    runtime: *SrtRuntime,
    metrics: *rivulet_observability.MetricRegistry,
) void {
    metrics.setGauge(
        "rivulet_srt_sessions",
        "Active SRT listener sessions.",
        @floatFromInt(runtime.listener.sessionCount()),
    ) catch |err| {
        std.debug.print("cannot publish SRT session metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_datagrams_received_total",
        "SRT listener datagrams received.",
        runtime.listener.datagrams_received,
    ) catch |err| {
        std.debug.print("cannot publish SRT receive metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_datagrams_sent_total",
        "SRT listener datagrams sent.",
        runtime.listener.datagrams_sent,
    ) catch |err| {
        std.debug.print("cannot publish SRT send metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_shutdowns_received_total",
        "SRT listener peer shutdown controls received.",
        runtime.listener.shutdowns_received,
    ) catch |err| {
        std.debug.print("cannot publish SRT shutdown metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_peer_errors_received_total",
        "SRT listener fatal peer-error controls received.",
        runtime.listener.peer_errors_received,
    ) catch |err| {
        std.debug.print("cannot publish SRT peer-error metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_ignored_datagrams_total",
        "SRT listener datagrams ignored without refreshing peer activity.",
        runtime.listener.ignored_datagrams,
    ) catch |err| {
        std.debug.print("cannot publish SRT ignored-datagram metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_timer_polls_total",
        "SRT listener timer polling passes executed.",
        runtime.listener.timer_polls,
    ) catch |err| {
        std.debug.print("cannot publish SRT timer-poll metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_retransmissions_sent_total",
        "SRT listener timer-selected retransmission packets sent.",
        runtime.listener.retransmissions_sent,
    ) catch |err| {
        std.debug.print("cannot publish SRT retransmission metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_retransmission_bytes_sent_total",
        "SRT listener timer-selected retransmission wire bytes sent.",
        runtime.listener.retransmission_bytes_sent,
    ) catch |err| {
        std.debug.print("cannot publish SRT retransmission-byte metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_gap_packets_abandoned_total",
        "SRT listener TSBPD gap packets abandoned by timer policy.",
        runtime.listener.gap_packets_abandoned,
    ) catch |err| {
        std.debug.print("cannot publish SRT gap-abandonment metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_keepalives_sent_total",
        "SRT listener timer-driven keepalive packets sent.",
        runtime.listener.keepalives_sent,
    ) catch |err| {
        std.debug.print("cannot publish SRT keepalive metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_delayed_acks_sent_total",
        "SRT listener timer-driven delayed ACK packets sent.",
        runtime.listener.delayed_acks_sent,
    ) catch |err| {
        std.debug.print("cannot publish SRT delayed-ACK metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_expired_peers_total",
        "SRT listener peers retired by idle timeout.",
        runtime.listener.expired_peers,
    ) catch |err| {
        std.debug.print("cannot publish SRT expired-peer metrics: {t}\n", .{err});
    };
    const subscriber_stats = runtime.listener.subscriberStats();
    metrics.setCounter(
        "rivulet_srt_subscriber_frames_enqueued_total",
        "SRT subscriber frames accepted into bounded queues.",
        subscriber_stats.frames_enqueued,
    ) catch |err| {
        std.debug.print("cannot publish SRT subscriber enqueue metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_subscriber_frames_sent_total",
        "SRT subscriber frames fully sent.",
        subscriber_stats.frames_sent,
    ) catch |err| {
        std.debug.print("cannot publish SRT subscriber frame metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_subscriber_frames_dropped_total",
        "SRT subscriber frames dropped by backpressure.",
        subscriber_stats.frames_dropped,
    ) catch |err| {
        std.debug.print("cannot publish SRT subscriber drop metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_subscriber_frames_before_keyframe_total",
        "SRT subscriber video frames skipped while waiting for a keyframe.",
        subscriber_stats.frames_before_keyframe,
    ) catch |err| {
        std.debug.print("cannot publish SRT subscriber keyframe metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_subscriber_source_restarts_total",
        "SRT logical-source restarts observed by subscriber bridges.",
        subscriber_stats.source_restarts,
    ) catch |err| {
        std.debug.print("cannot publish SRT subscriber restart metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_subscriber_restart_frames_discarded_total",
        "SRT old-source frames discarded when a logical source restarted.",
        subscriber_stats.restart_frames_discarded,
    ) catch |err| {
        std.debug.print("cannot publish SRT restart flush metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_subscriber_packets_sent_total",
        "SRT subscriber packets sent.",
        subscriber_stats.packets_sent,
    ) catch |err| {
        std.debug.print("cannot publish SRT subscriber packet metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_srt_subscriber_pacing_stalls_total",
        "SRT subscriber pacing stalls.",
        subscriber_stats.pacing_stalls,
    ) catch |err| {
        std.debug.print("cannot publish SRT subscriber pacing metrics: {t}\n", .{err});
    };
    recordSrtCacheMetrics(runtime, metrics);
}

test "configured SRT streams pre-provision registry records" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(7101);
    var events = rivulet_observability.EventBus.init(allocator, 16, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(7102);
    var registry = rivulet_server.Registry.init(allocator, 4, 4, 4, registry_random.random(), &events);
    defer registry.deinit();
    const streams = [_]rivulet_config.SrtStreamConfig{.{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "news-1",
    }};
    try provisionSrtStreams(
        &registry,
        &streams,
        rivulet_media.Track.init(
            1,
            .video,
            .h264,
            .annexb_elementary,
            90_000,
        ),
        123,
    );
    const key = rivulet_media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "news-1",
    };
    const stream = registry.streamByKey(&key).?;
    try std.testing.expectEqual(rivulet_server.StreamState.created, stream.state);
    try std.testing.expectEqual(@as(usize, 1), stream.tracks.items.len);
    try std.testing.expectEqualStrings("v0", stream.tracks.items[0].id);
    try std.testing.expectEqualStrings("annexb_elementary", stream.tracks.items[0].payload_format);
    try std.testing.expectError(error.InvalidState, provisionSrtStreams(
        &registry,
        &streams,
        rivulet_media.Track.init(1, .video, .h264, .annexb_elementary, 90_000),
        124,
    ));
}
