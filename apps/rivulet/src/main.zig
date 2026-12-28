const std = @import("std");
const builtin = @import("builtin");
const rivulet_config = @import("rivulet-config");
const rivulet_core = @import("rivulet-core");
const rivulet_net = @import("rivulet-net");
const rivulet_media = @import("rivulet-media");
const rivulet_protocols = @import("rivulet-protocols");
const rivulet_crypto_transport = @import("rivulet-crypto-transport");
const rivulet_observability = @import("rivulet-observability");
const rivulet_server = @import("rivulet-server");
const webrtc_stun = rivulet_crypto_transport.webrtc_stun;
const webrtc_turn = rivulet_crypto_transport.webrtc_turn;
const webrtc_turn_server = rivulet_crypto_transport.webrtc_turn_server;

comptime {
    _ = rivulet_protocols;
}

const usage =
    \\Rivulet Media Server
    \\
    \\Usage:
    \\  rivulet --version
    \\  rivulet --print-config-example
    \\  rivulet --config <path> --serve
    \\  rivulet --config <path> --serve-once
    \\
    \\The runner can enable Control API v0, an SRT UDP listener, WebRTC
    \\WHIP/WHEP over UDP, an external TURN UDP client and a TURN UDP relay
    \\server through the "srt", "webrtc", "turn", "turn_server", "sip" and
    \\"onvif" sections. SIP supports optional UDP and TCP listeners. The
    \\"gb28181" section enables bounded device signaling when "sip" is also
    \\enabled. The "onvif" section enables bounded Profile S SOAP and
    \\WS-Discovery listeners.
    \\WebRTC HTTP signaling requires control.enabled=true.
    \\--serve-once is deterministic for lifecycle tests; --serve accepts sequential
    \\connections and polls SIGINT/SIGTERM. Set control.allow_shutdown to expose a
    \\token-protected POST /v0/shutdown endpoint.
    \\
;

var signal_shutdown = std.atomic.Value(bool).init(false);

const CapacityState = enum(u8) {
    ok = 0,
    warning = 1,
    critical = 2,
};

fn evaluateCapacityState(
    snapshot_count: usize,
    maximum_snapshots: usize,
    encoded_bytes: usize,
    maximum_file_bytes: usize,
    warning_percent: u8,
    critical_percent: u8,
) CapacityState {
    std.debug.assert(maximum_snapshots > 0);
    std.debug.assert(maximum_file_bytes > 0);
    if (capacityExceeds(
        snapshot_count,
        maximum_snapshots,
        critical_percent,
    ) or capacityExceeds(encoded_bytes, maximum_file_bytes, critical_percent)) {
        return .critical;
    }
    if (capacityExceeds(
        snapshot_count,
        maximum_snapshots,
        warning_percent,
    ) or capacityExceeds(encoded_bytes, maximum_file_bytes, warning_percent)) {
        return .warning;
    }
    return .ok;
}

fn capacityExceeds(value: usize, maximum: usize, percent: u8) bool {
    return @as(u128, value) * 100 >= @as(u128, maximum) * percent;
}

fn capacityTransitionEvent(
    previous: CapacityState,
    current: CapacityState,
) ?rivulet_observability.EventType {
    if (current == previous) return null;
    if (@backingInt(current) < @backingInt(previous)) {
        return .metric_history_capacity_recovered;
    }
    return switch (current) {
        .ok => null,
        .warning => .metric_history_capacity_warning,
        .critical => .metric_history_capacity_critical,
    };
}

fn persistenceTransitionEvent(
    previously_failed: bool,
    succeeded: bool,
) ?rivulet_observability.EventType {
    if (!previously_failed and !succeeded) return .metric_history_save_failed;
    if (previously_failed and succeeded) return .metric_history_save_recovered;
    return null;
}

const MetricsPersistenceRuntime = struct {
    io: std.Io,
    events: *rivulet_observability.EventBus,
    event_subject: rivulet_observability.EventSubject,
    history: rivulet_observability.MetricHistory,
    store: rivulet_observability.MetricHistoryFileStore,
    scheduler: rivulet_observability.MetricHistorySaveScheduler,
    restored_generation: ?u7 = null,
    maximum_snapshots: usize,
    maximum_file_bytes: usize,
    warning_capacity_percent: u8,
    critical_capacity_percent: u8,
    last_capacity_state: CapacityState = .ok,
    capacity_alert_transitions: u64 = 0,
    save_failed: bool = false,
    consecutive_save_failures: u64 = 0,

    fn init(
        self: *MetricsPersistenceRuntime,
        allocator: std.mem.Allocator,
        io: std.Io,
        events: *rivulet_observability.EventBus,
        config: rivulet_config.MetricsHistoryConfig,
        now_ns: u64,
    ) !void {
        const save_interval_ns = std.math.mul(
            u64,
            config.save_interval_seconds,
            std.time.ns_per_s,
        ) catch return error.InvalidConfig;
        const retry_interval_ns = std.math.mul(
            u64,
            config.retry_interval_seconds,
            std.time.ns_per_s,
        ) catch return error.InvalidConfig;
        const history_config: rivulet_observability.MetricHistoryConfig = .{
            .maximum_snapshots = config.max_snapshots,
            .snapshot_limits = .{
                .maximum_metrics = config.max_metrics_per_snapshot,
                .maximum_encoded_bytes = config.max_snapshot_bytes,
            },
        };
        self.* = undefined;
        self.io = io;
        self.events = events;
        self.event_subject = try rivulet_observability.EventSubject.init(
            "rivulet",
            "metrics",
            "history",
        );
        self.restored_generation = null;
        self.last_capacity_state = .ok;
        self.capacity_alert_transitions = 0;
        self.save_failed = false;
        self.consecutive_save_failures = 0;
        self.maximum_snapshots = config.max_snapshots;
        self.maximum_file_bytes = config.max_file_bytes;
        self.warning_capacity_percent = config.warning_capacity_percent;
        self.critical_capacity_percent = config.critical_capacity_percent;
        self.store = try rivulet_observability.MetricHistoryFileStore.init(
            allocator,
            io,
            std.Io.Dir.cwd(),
            .{
                .primary_path = config.path,
                .backup_path = if (config.backup_path.len == 0)
                    null
                else
                    config.backup_path,
                .backup_generations = config.backup_generations,
                .maximum_file_bytes = config.max_file_bytes,
            },
        );
        errdefer self.store.deinit();
        const loaded = self.store.loadWithFallback(history_config) catch |err| switch (err) {
            error.NoValidMetricHistory => null,
            else => return err,
        };
        if (loaded) |outcome| {
            self.history = outcome.history;
            self.restored_generation = outcome.source_generation;
        } else {
            self.history = try rivulet_observability.MetricHistory.init(
                allocator,
                history_config,
            );
            self.restored_generation = null;
        }
        errdefer self.history.deinit();
        self.scheduler = try rivulet_observability.MetricHistorySaveScheduler.init(
            &self.store,
            now_ns,
            .{
                .interval_ns = save_interval_ns,
                .retry_interval_ns = retry_interval_ns,
                .save_on_start = config.save_on_start,
            },
        );
    }

    fn deinit(self: *MetricsPersistenceRuntime) void {
        self.store.deinit();
        self.history.deinit();
        self.* = undefined;
    }

    fn clock(self: *MetricsPersistenceRuntime) rivulet_observability.MetricHistoryClock {
        return .{
            .context = self,
            .now_ns = clockNowNs,
        };
    }

    fn publishMetrics(
        self: *MetricsPersistenceRuntime,
        metrics: *rivulet_observability.MetricRegistry,
    ) !void {
        try metrics.setCounter(
            "rivulet_metric_history_saves_total",
            "Successful metric-history file saves.",
            self.scheduler.successful_saves,
        );
        try metrics.setCounter(
            "rivulet_metric_history_save_failures_total",
            "Failed metric-history file saves.",
            self.scheduler.failed_saves,
        );
        try metrics.setGauge(
            "rivulet_metric_history_next_save_ns",
            "Next metric-history save deadline in monotonic nanoseconds.",
            @floatFromInt(self.scheduler.nextDeadlineNs()),
        );
        if (self.scheduler.last_saved_ns) |last_saved_ns| {
            try metrics.setGauge(
                "rivulet_metric_history_last_save_ns",
                "Last successful metric-history save in monotonic nanoseconds.",
                @floatFromInt(last_saved_ns),
            );
        }
        try metrics.setGauge(
            "rivulet_metric_history_restored",
            "Whether metric history was restored from disk at startup.",
            @floatFromInt(@intFromBool(self.restored_generation != null)),
        );
        try metrics.setGauge(
            "rivulet_metric_history_restored_generation",
            "Restored generation; zero is primary and positive values are backups.",
            if (self.restored_generation) |generation|
                @floatFromInt(generation)
            else
                -1,
        );
        const snapshot_capacity_ratio =
            @as(f64, @floatFromInt(self.history.count())) /
            @as(f64, @floatFromInt(self.maximum_snapshots));
        const file_capacity_ratio =
            @as(f64, @floatFromInt(self.history.byteSize())) /
            @as(f64, @floatFromInt(self.maximum_file_bytes));
        const capacity_state = evaluateCapacityState(
            self.history.count(),
            self.maximum_snapshots,
            self.history.byteSize(),
            self.maximum_file_bytes,
            self.warning_capacity_percent,
            self.critical_capacity_percent,
        );
        if (capacityTransitionEvent(self.last_capacity_state, capacity_state)) |event_type| {
            var detail_buffer: [96]u8 = undefined;
            const detail = std.fmt.bufPrint(
                &detail_buffer,
                "state={s};snapshot_ratio={d:.3};file_ratio={d:.3}",
                .{
                    @tagName(capacity_state),
                    snapshot_capacity_ratio,
                    file_capacity_ratio,
                },
            ) catch return error.CapacityEventDetailTooLong;
            _ = try self.events.publish(
                event_type,
                self.event_subject,
                detail,
                readMonotonicNs(self.io),
            );
            if (@backingInt(capacity_state) > @backingInt(self.last_capacity_state)) {
                self.capacity_alert_transitions += 1;
            }
            self.last_capacity_state = capacity_state;
        }
        try metrics.setGauge(
            "rivulet_metric_history_snapshot_capacity_ratio",
            "Metric-history snapshot count divided by configured capacity.",
            snapshot_capacity_ratio,
        );
        try metrics.setGauge(
            "rivulet_metric_history_file_capacity_ratio",
            "Metric-history encoded bytes divided by maximum file bytes.",
            file_capacity_ratio,
        );
        try metrics.setGauge(
            "rivulet_metric_history_capacity_state",
            "Metric-history capacity state: zero ok, one warning, two critical.",
            @floatFromInt(@backingInt(capacity_state)),
        );
        try metrics.setCounter(
            "rivulet_metric_history_capacity_alerts_total",
            "Metric-history transitions into a more severe capacity state.",
            self.capacity_alert_transitions,
        );
        try metrics.setGauge(
            "rivulet_metric_history_save_failed",
            "Whether the most recent due metric-history save attempt failed.",
            @floatFromInt(@intFromBool(self.save_failed)),
        );
        try metrics.setGauge(
            "rivulet_metric_history_consecutive_save_failures",
            "Consecutive failed metric-history save attempts.",
            @floatFromInt(self.consecutive_save_failures),
        );
    }

    fn pollPersistence(
        self: *MetricsPersistenceRuntime,
        now_ns: u64,
    ) !rivulet_observability.MetricHistorySaveOutcome {
        const outcome = self.scheduler.poll(&self.history, now_ns) catch |err| {
            const failures_before = self.consecutive_save_failures;
            self.consecutive_save_failures += 1;
            if (persistenceTransitionEvent(self.save_failed, false)) |event_type| {
                self.save_failed = true;
                var detail_buffer: [96]u8 = undefined;
                const detail = std.fmt.bufPrint(
                    &detail_buffer,
                    "consecutive_failures={d}",
                    .{failures_before + 1},
                ) catch return err;
                self.publishPersistenceEvent(event_type, detail) catch |event_err| {
                    std.debug.print(
                        "cannot publish metric history save failure: {t}\n",
                        .{event_err},
                    );
                };
            }
            return err;
        };
        if (outcome == .saved) {
            if (persistenceTransitionEvent(self.save_failed, true)) |event_type| {
                const failures_before = self.consecutive_save_failures;
                self.save_failed = false;
                self.consecutive_save_failures = 0;
                var detail_buffer: [96]u8 = undefined;
                const detail = std.fmt.bufPrint(
                    &detail_buffer,
                    "recovered_after_failures={d}",
                    .{failures_before},
                ) catch return error.PersistenceEventDetailTooLong;
                try self.publishPersistenceEvent(event_type, detail);
            } else {
                self.consecutive_save_failures = 0;
            }
        }
        return outcome;
    }

    fn publishPersistenceEvent(
        self: *MetricsPersistenceRuntime,
        event_type: rivulet_observability.EventType,
        detail: []const u8,
    ) !void {
        _ = try self.events.publish(
            event_type,
            self.event_subject,
            detail,
            readMonotonicNs(self.io),
        );
    }

    fn clockNowNs(context: *anyopaque) u64 {
        const self: *MetricsPersistenceRuntime = @ptrCast(@alignCast(context));
        return readMonotonicNs(self.io);
    }
};

const SrtRuntime = struct {
    pipeline: rivulet_media.Pipeline,
    listener: rivulet_server.SrtUdpListener,
    prng: std.Random.DefaultPrng,

    fn init(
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

    fn deinit(self: *SrtRuntime) void {
        self.listener.deinit();
        self.pipeline.deinit();
        std.crypto.secureZero(u8, std.mem.asBytes(&self.prng));
        self.* = undefined;
    }
};

const TurnRuntime = struct {
    client: rivulet_server.TurnUdpClient,

    fn init(
        self: *TurnRuntime,
        allocator: std.mem.Allocator,
        io: std.Io,
        config: rivulet_config.TurnConfig,
        random: std.Random,
    ) !void {
        const server_address = try rivulet_net.Address.parseLiteral(config.server);
        const server_endpoint = stunEndpointFromAddress(
            server_address,
            server_address.getPort(),
        ) orelse return error.InvalidTurnConfig;
        const requested_address_family: ?webrtc_stun.AddressFamily =
            if (config.address_family.len == 0)
                null
            else if (std.mem.eql(u8, config.address_family, "ipv4"))
                .ipv4
            else if (std.mem.eql(u8, config.address_family, "ipv6"))
                .ipv6
            else
                return error.InvalidTurnConfig;
        const additional_address_family: ?webrtc_stun.AddressFamily =
            if (config.additional_address_family.len == 0)
                null
            else if (std.mem.eql(u8, config.additional_address_family, "ipv6"))
                .ipv6
            else
                return error.InvalidTurnConfig;
        const bind_address: rivulet_net.Address = if (config.bind.len != 0)
            try rivulet_net.Address.parseLiteral(config.bind)
        else switch (server_address) {
            .ip4 => .{ .ip4 = .unspecified(0) },
            .ip6 => .{ .ip6 = .unspecified(0) },
        };
        var socket = try rivulet_net.UdpSession.bind(
            io,
            bind_address,
            .{ .high = 0x5455_524E, .low = 1 },
            .{
                .ip6_only = switch (bind_address) {
                    .ip4 => null,
                    .ip6 => false,
                },
            },
        );
        errdefer socket.close(io);
        var client = try rivulet_server.TurnUdpClient.initWithOptions(
            allocator,
            io,
            socket,
            random,
            .{
                .server = server_endpoint,
                .username = config.username,
                .password = config.password,
                .realm = if (config.realm.len != 0) config.realm else null,
                .nonce = if (config.nonce.len != 0) config.nonce else null,
                .software = config.software,
                .requested_lifetime_seconds = config.requested_lifetime_seconds,
                .requested_address_family = requested_address_family,
                .additional_address_family = additional_address_family,
                .dont_fragment = config.dont_fragment,
                .max_channels = config.maximum_channels,
                .max_permissions = config.maximum_permissions,
                .max_transactions = config.maximum_transactions,
            },
            .{
                .initial_retry_us = config.initial_retry_ms * std.time.us_per_ms,
                .maximum_retry_us = config.maximum_retry_ms * std.time.us_per_ms,
                .maximum_retransmits = config.maximum_retransmits,
                .automatic_allocation_refresh = config.automatic_allocation_refresh,
                .automatic_authentication_retry = config.automatic_authentication_retry,
                .max_inbox_messages = config.max_inbox_messages,
            },
        );
        errdefer client.deinit();
        self.* = .{
            .client = client,
        };
    }

    fn deinit(self: *TurnRuntime) void {
        self.client.deinit();
        self.* = undefined;
    }

    fn start(self: *TurnRuntime, now_us: u64) !void {
        try self.client.startAllocate(now_us);
    }

    fn shutdown(self: *TurnRuntime, now_us: u64) void {
        if (!self.allocationActive()) return;
        self.client.refreshAllocation(now_us, 0) catch {};
    }

    fn receiveAndDispatch(
        self: *TurnRuntime,
        now_us: u64,
    ) !?rivulet_server.TurnUdpReceivedData {
        _ = try self.client.receiveAndDispatch(now_us);
        return self.client.takeReceivedData();
    }

    fn pollTimers(
        self: *TurnRuntime,
        now_us: u64,
    ) !rivulet_server.TurnUdpTimerOutcome {
        return self.client.pollTimers(now_us);
    }

    fn nextTimerDeadlineUs(self: *const TurnRuntime) ?u64 {
        return self.client.nextTimerDeadlineUs();
    }

    fn fileDescriptor(self: *const TurnRuntime) std.posix.fd_t {
        return self.client.fileDescriptor();
    }

    fn allocationActive(self: *const TurnRuntime) bool {
        return self.client.turnClientConst().currentState() == .allocated;
    }

    fn relayedEndpoint(
        self: *const TurnRuntime,
    ) ?rivulet_crypto_transport.webrtc_stun.Endpoint {
        const allocation = self.client.turnClientConst().currentAllocation() orelse
            return null;
        return allocation.relayed_address;
    }

    fn additionalRelayedEndpoint(
        self: *const TurnRuntime,
    ) ?rivulet_crypto_transport.webrtc_stun.Endpoint {
        const allocation = self.client.turnClientConst().currentAllocation() orelse
            return null;
        return allocation.additional_relayed_address;
    }
};

const TurnServerRuntime = struct {
    allocator: std.mem.Allocator,
    server: rivulet_server.TurnUdpServer,
    credentials: []webrtc_turn_server.Credential,
    nonce: []u8,

    fn init(
        self: *TurnServerRuntime,
        allocator: std.mem.Allocator,
        io: std.Io,
        config: rivulet_config.TurnServerConfig,
    ) !void {
        const listen = rivulet_net.Address.parseLiteral(config.listen) catch
            return error.InvalidTurnServerConfig;
        const tcp_listen: ?rivulet_net.Address = if (config.tcp_listen.len == 0)
            null
        else
            rivulet_net.Address.parseLiteral(config.tcp_listen) catch
                return error.InvalidTurnServerConfig;
        const ipv4_relay_address = try parseTurnServerRelayAddress(
            config.ipv4_relay_address,
            .ipv4,
        );
        const ipv6_relay_address = try parseTurnServerRelayAddress(
            config.ipv6_relay_address,
            .ipv6,
        );
        const credentials = try dupeTurnServerRuntimeCredentials(
            allocator,
            config.credentials,
        );
        errdefer freeTurnServerRuntimeCredentials(allocator, credentials);
        const nonce = try createTurnServerNonce(allocator, io, config.nonce);
        errdefer freeTurnServerRuntimeSecret(allocator, nonce);

        var reservation_token_key: [16]u8 = undefined;
        if (config.reservation_token_key_hex.len != 0) {
            const decoded = std.fmt.hexToBytes(
                &reservation_token_key,
                config.reservation_token_key_hex,
            ) catch return error.InvalidTurnServerConfig;
            if (decoded.len != reservation_token_key.len) {
                return error.InvalidTurnServerConfig;
            }
        } else {
            try io.randomSecure(&reservation_token_key);
        }
        defer std.crypto.secureZero(u8, &reservation_token_key);

        const core_config: webrtc_turn_server.Config = .{
            .realm = config.realm,
            .nonce = nonce,
            .software = config.software,
            .credentials = credentials,
            .ipv4_relay_address = ipv4_relay_address,
            .ipv6_relay_address = ipv6_relay_address,
            .relay_port_start = config.relay_port_start,
            .relay_port_end = config.relay_port_end,
            .default_lifetime_seconds = config.default_lifetime_seconds,
            .maximum_lifetime_seconds = config.maximum_lifetime_seconds,
            .maximum_allocations = config.maximum_allocations,
            .maximum_allocations_per_user = config.maximum_allocations_per_user,
            .maximum_permissions_per_allocation = config.maximum_permissions_per_allocation,
            .maximum_channels_per_allocation = config.maximum_channels_per_allocation,
            .reservation_lifetime_seconds = config.reservation_lifetime_seconds,
            .maximum_reservations = config.maximum_reservations,
            .reservation_token_key = reservation_token_key,
            .supports_dont_fragment = config.supports_dont_fragment,
        };
        var server = try rivulet_server.TurnUdpServer.init(
            allocator,
            io,
            .{
                .listen = listen,
                .core = core_config,
                .raw_icmp = config.raw_icmp,
                .maximum_datagram_size = config.maximum_datagram_size,
                .tcp_listen = tcp_listen,
                .maximum_tcp_connections = config.maximum_tcp_connections,
                .maximum_tcp_message_size = config.maximum_tcp_message_size,
            },
        );
        errdefer server.deinit();
        self.* = .{
            .allocator = allocator,
            .server = server,
            .credentials = credentials,
            .nonce = nonce,
        };
    }

    fn deinit(self: *TurnServerRuntime) void {
        self.server.deinit();
        freeTurnServerRuntimeCredentials(self.allocator, self.credentials);
        freeTurnServerRuntimeSecret(self.allocator, self.nonce);
        self.* = undefined;
    }
};

const SipRuntime = struct {
    server: rivulet_server.SipServer,

    fn init(
        self: *SipRuntime,
        allocator: std.mem.Allocator,
        io: std.Io,
        config: rivulet_config.SipConfig,
    ) !void {
        const udp_listen: ?rivulet_net.Address =
            if (config.udp_listen.len == 0)
                null
            else
                rivulet_net.Address.parseLiteral(config.udp_listen) catch
                    return error.InvalidSipConfig;
        const tcp_listen: ?rivulet_net.Address =
            if (config.tcp_listen.len == 0)
                null
            else
                rivulet_net.Address.parseLiteral(config.tcp_listen) catch
                    return error.InvalidSipConfig;
        const credentials = try allocator.alloc(
            rivulet_server.SipCredential,
            config.credentials.len,
        );
        defer allocator.free(credentials);
        for (config.credentials, 0..) |credential, index| {
            credentials[index] = .{
                .username = credential.username,
                .password = credential.password,
            };
        }
        var seed: [32]u8 = undefined;
        try io.randomSecure(&seed);
        defer std.crypto.secureZero(u8, &seed);
        const nonce_ttl_us = std.math.mul(
            u64,
            config.nonce_ttl_seconds,
            std.time.us_per_s,
        ) catch return error.InvalidSipConfig;
        const server = try rivulet_server.SipServer.init(
            allocator,
            io,
            .{
                .endpoint = .{
                    .domain = config.domain,
                    .realm = config.realm,
                    .credentials = credentials,
                    .contact_uri = config.contact_uri,
                    .nonce_ttl_us = nonce_ttl_us,
                    .minimum_expires_seconds = config.minimum_expires_seconds,
                    .default_expires_seconds = config.default_expires_seconds,
                    .maximum_expires_seconds = config.maximum_expires_seconds,
                    .maximum_bindings = config.maximum_bindings,
                    .maximum_bindings_per_aor = config.maximum_bindings_per_aor,
                    .maximum_transactions = config.maximum_transactions,
                    .maximum_dialogs = config.maximum_dialogs,
                    .maximum_nonces = config.maximum_nonces,
                    .maximum_replay_records = config.maximum_replay_records,
                    .maximum_messages = config.maximum_messages,
                },
                .udp_listen = udp_listen,
                .tcp_listen = tcp_listen,
                .maximum_message_size = config.maximum_message_size,
                .maximum_tcp_connections = config.maximum_tcp_connections,
            },
            seed,
        );
        self.* = .{
            .server = server,
        };
    }

    fn deinit(self: *SipRuntime) void {
        self.server.deinit();
        self.* = undefined;
    }
};

const Gb28181Runtime = struct {
    allocator: std.mem.Allocator,
    signaling: rivulet_server.Gb28181Signaling,

    fn init(
        self: *Gb28181Runtime,
        allocator: std.mem.Allocator,
        config: rivulet_config.Gb28181Config,
        sip_domain: []const u8,
    ) !void {
        const keepalive_timeout_us = std.math.mul(
            u64,
            config.keepalive_timeout_seconds,
            std.time.us_per_s,
        ) catch return error.InvalidGb28181Config;
        const signaling = try rivulet_server.Gb28181Signaling.init(
            allocator,
            .{
                .platform_id = config.platform_id,
                .domain = sip_domain,
                .keepalive_timeout_us = keepalive_timeout_us,
                .maximum_devices = config.maximum_devices,
                .maximum_catalog_items_per_device = config.maximum_catalog_items_per_device,
                .maximum_field_bytes = config.maximum_field_bytes,
            },
        );
        self.* = .{ .allocator = allocator, .signaling = signaling };
    }

    fn deinit(self: *Gb28181Runtime) void {
        self.signaling.deinit();
        self.* = undefined;
    }

    fn messageHandler(self: *Gb28181Runtime) rivulet_server.SipMessageHandler {
        return .{
            .context = &self.signaling,
            .handle = handleSipMessage,
        };
    }

    fn handleSipMessage(
        context: *anyopaque,
        message: *const rivulet_server.SipMessageContext,
    ) rivulet_server.SipMessageDecision {
        const signaling: *rivulet_server.Gb28181Signaling =
            @ptrCast(@alignCast(context));
        return signaling.handleSipMessage(message);
    }

    fn pollQueries(
        self: *Gb28181Runtime,
        sip: *rivulet_server.SipServer,
        now_us: u64,
    ) !void {
        var attempts: usize = 0;
        while (attempts < 4) : (attempts += 1) {
            const query = self.signaling.pendingQuery(now_us) orelse break;
            const body = switch (query.kind) {
                .catalog => try rivulet_server.buildGb28181CatalogQuery(
                    self.allocator,
                    &query.device_id,
                    query.sn,
                ),
                .device_info => try rivulet_server.buildGb28181DeviceInfoQuery(
                    self.allocator,
                    &query.device_id,
                    query.sn,
                ),
            };
            defer self.allocator.free(body);
            const result = try sip.sendMessageToRegistered(
                self.signaling.platformId(),
                &query.device_id,
                "Application/MANSCDP+xml",
                body,
                now_us,
            );
            if (result != .queued) break;
            self.signaling.markQuerySent(query, now_us);
        }
    }
};

fn publishGb28181Metrics(
    runtime: *Gb28181Runtime,
    metrics: *rivulet_observability.MetricRegistry,
) void {
    const stats = runtime.signaling.stats();
    metrics.setGauge(
        "rivulet_gb28181_devices",
        "Tracked GB28181 devices.",
        @floatFromInt(stats.devices),
    ) catch {};
    metrics.setGauge(
        "rivulet_gb28181_online_devices",
        "Online GB28181 devices.",
        @floatFromInt(stats.online_devices),
    ) catch {};
    metrics.setGauge(
        "rivulet_gb28181_catalog_items",
        "Stored GB28181 catalog items.",
        @floatFromInt(stats.catalog_items),
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_keepalives_total",
        "Accepted GB28181 Keepalive notifications.",
        stats.keepalives_received,
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_catalog_responses_total",
        "Accepted GB28181 Catalog responses.",
        stats.catalog_responses_received,
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_device_info_responses_total",
        "Accepted GB28181 DeviceInfo responses.",
        stats.device_info_responses_received,
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_catalog_queries_sent_total",
        "GB28181 Catalog queries sent.",
        stats.catalog_queries_sent,
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_device_info_queries_sent_total",
        "GB28181 DeviceInfo queries sent.",
        stats.device_info_queries_sent,
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_rejected_messages_total",
        "Rejected GB28181 MESSAGE requests.",
        stats.rejected_messages,
    ) catch {};
    metrics.setCounter(
        "rivulet_gb28181_offline_transitions_total",
        "GB28181 device keepalive timeout transitions.",
        stats.offline_transitions,
    ) catch {};
}

const OnvifRuntime = struct {
    server: rivulet_server.OnvifServer,

    fn init(
        self: *OnvifRuntime,
        allocator: std.mem.Allocator,
        io: std.Io,
        config: rivulet_config.OnvifConfig,
    ) !void {
        const http_listen = rivulet_net.Address.parseLiteral(
            config.http_listen,
        ) catch return error.InvalidOnvifConfig;
        const discovery_listen: ?rivulet_net.Address =
            if (!config.discovery_enabled or
            config.discovery_listen.len == 0)
                null
            else
                rivulet_net.Address.parseLiteral(
                    config.discovery_listen,
                ) catch return error.InvalidOnvifConfig;
        const discovery_group: ?rivulet_net.Address =
            if (!config.discovery_enabled or
            config.discovery_group.len == 0)
                null
            else
                rivulet_net.Address.parseLiteral(
                    config.discovery_group,
                ) catch return error.InvalidOnvifConfig;
        var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 =
            undefined;
        try io.randomSecure(&seed);
        defer std.crypto.secureZero(u8, &seed);
        const server = try rivulet_server.OnvifServer.init(
            allocator,
            io,
            .{
                .service = .{
                    .advertised_host = config.advertised_host,
                    .http_port = 0,
                    .device_uuid = config.device_uuid,
                    .device_name = config.device_name,
                    .manufacturer = "Rivulet",
                    .model = "Rivulet Media Server",
                    .firmware_version = "0.1.0",
                    .serial_number = "rivulet-0001",
                    .hardware_id = "rivulet",
                    .location = "local",
                    .stream_uri = config.stream_uri,
                    .profile_token = config.profile_token,
                    .profile_name = config.profile_name,
                    .width = config.width,
                    .height = config.height,
                    .frame_rate = config.frame_rate,
                    .bitrate_kbps = config.bitrate_kbps,
                    .gop_length = config.gop_length,
                    .username = config.username,
                    .password = config.password,
                    .realm = config.realm,
                    .nonce_ttl_seconds = config.nonce_ttl_seconds,
                    .replay_ttl_seconds = config.replay_ttl_seconds,
                    .maximum_nonces = config.maximum_nonces,
                    .maximum_replay_records = config.maximum_replay_records,
                    .maximum_message_bytes = config.maximum_message_bytes,
                },
                .http_listen = http_listen,
                .discovery_listen = discovery_listen,
                .discovery_group = discovery_group,
            },
            seed,
        );
        self.* = .{ .server = server };
    }

    fn deinit(self: *OnvifRuntime) void {
        self.server.announceBye() catch {};
        self.server.deinit();
        self.* = undefined;
    }
};

fn publishOnvifMetrics(
    runtime: *OnvifRuntime,
    metrics: *rivulet_observability.MetricRegistry,
) void {
    const stats = runtime.server.stats();
    metrics.setCounter(
        "rivulet_onvif_http_requests_total",
        "ONVIF HTTP requests handled by the transport adapter.",
        stats.http_requests_received,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_soap_requests_total",
        "ONVIF SOAP requests entering the protocol core.",
        stats.onvif.soap_requests,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_discovery_probes_total",
        "ONVIF WS-Discovery Probe requests matched.",
        stats.onvif.discovery_probes,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_discovery_matches_total",
        "ONVIF WS-Discovery ProbeMatches responses generated.",
        stats.onvif.discovery_matches,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_auth_challenges_total",
        "ONVIF HTTP Digest authentication challenges issued.",
        stats.onvif.authentication_challenges,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_auth_failures_total",
        "ONVIF authentication failures.",
        stats.onvif.authentication_failures,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_get_profiles_total",
        "ONVIF GetProfiles responses.",
        stats.onvif.get_profiles,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_get_stream_uri_total",
        "ONVIF GetStreamUri responses.",
        stats.onvif.get_stream_uri,
    ) catch {};
    metrics.setCounter(
        "rivulet_onvif_soap_faults_total",
        "ONVIF SOAP Fault responses.",
        stats.onvif.soap_faults,
    ) catch {};
}

fn parseTurnServerRelayAddress(
    text: []const u8,
    expected_family: webrtc_stun.AddressFamily,
) !?webrtc_stun.Address {
    if (text.len == 0) return null;
    const address = rivulet_net.Address.parseLiteral(text) catch
        return error.InvalidTurnServerConfig;
    if (address.getPort() != 0) return error.InvalidTurnServerConfig;
    return switch (expected_family) {
        .ipv4 => switch (address) {
            .ip4 => |ipv4| blk: {
                if (std.mem.allEqual(u8, &ipv4.bytes, 0)) {
                    return error.InvalidTurnServerConfig;
                }
                break :blk .{ .ipv4 = ipv4.bytes };
            },
            .ip6 => error.InvalidTurnServerConfig,
        },
        .ipv6 => switch (address) {
            .ip6 => |ipv6| blk: {
                if (std.mem.allEqual(u8, &ipv6.bytes, 0)) {
                    return error.InvalidTurnServerConfig;
                }
                break :blk .{ .ipv6 = ipv6.bytes };
            },
            .ip4 => error.InvalidTurnServerConfig,
        },
    };
}

fn dupeTurnServerRuntimeCredentials(
    allocator: std.mem.Allocator,
    source: []const rivulet_config.TurnServerCredential,
) ![]webrtc_turn_server.Credential {
    const credentials = try allocator.alloc(
        webrtc_turn_server.Credential,
        source.len,
    );
    var copied: usize = 0;
    errdefer {
        freeTurnServerRuntimeCredentials(allocator, credentials[0..copied]);
        allocator.free(credentials);
    }
    for (source) |credential| {
        const username = try allocator.dupe(u8, credential.username);
        errdefer allocator.free(username);
        const password = try dupeTurnServerRuntimeSecret(
            allocator,
            credential.password,
        );
        credentials[copied] = .{
            .username = username,
            .password = password,
        };
        copied += 1;
    }
    return credentials;
}

fn dupeTurnServerRuntimeSecret(
    allocator: std.mem.Allocator,
    source: []const u8,
) ![]u8 {
    const copy = try allocator.dupe(u8, source);
    errdefer freeTurnServerRuntimeSecret(allocator, copy);
    return copy;
}

fn freeTurnServerRuntimeCredentials(
    allocator: std.mem.Allocator,
    credentials: []webrtc_turn_server.Credential,
) void {
    for (credentials) |credential| {
        if (credential.username.len != 0) {
            allocator.free(credential.username);
        }
        freeTurnServerRuntimeSecret(allocator, credential.password);
    }
    if (credentials.len != 0) allocator.free(credentials);
}

fn freeTurnServerRuntimeSecret(
    allocator: std.mem.Allocator,
    secret: []const u8,
) void {
    if (secret.len != 0) {
        std.crypto.secureZero(u8, @constCast(secret));
    }
    allocator.free(secret);
}

fn createTurnServerNonce(
    allocator: std.mem.Allocator,
    io: std.Io,
    configured: []const u8,
) ![]u8 {
    if (configured.len != 0) return allocator.dupe(u8, configured);
    var random_bytes: [16]u8 = undefined;
    try io.randomSecure(&random_bytes);
    defer std.crypto.secureZero(u8, &random_bytes);
    const encoded = std.fmt.bytesToHex(random_bytes, .lower);
    return allocator.dupe(u8, &encoded);
}

const WebRtcSessionSlot = struct {
    in_use: bool = false,
    resource_id: rivulet_core.StableId = rivulet_core.StableId.zero,
    ufrag: [24]u8 = undefined,
    ufrag_len: usize = 0,
    password: [36]u8 = undefined,
    password_len: usize = 0,
    prng: std.Random.DefaultPrng = undefined,
};

const WebRtcRejectFactory = struct {
    calls: usize = 0,

    fn interface(self: *WebRtcRejectFactory) rivulet_server.WebRtcUdpSessionFactory {
        return .{
            .context = self,
            .create = create,
        };
    }

    fn create(
        context: *anyopaque,
        _: std.mem.Allocator,
        _: rivulet_net.Address,
        _: u64,
    ) rivulet_server.WebRtcUdpSessionFactoryError!*rivulet_server.WebRtcRegistrySession {
        const self: *WebRtcRejectFactory = @ptrCast(@alignCast(context));
        self.calls += 1;
        return error.InvalidArgument;
    }
};

const WebRtcOfferHandler = struct {
    listener: *rivulet_server.WebRtcUdpListener,
    io: std.Io,
    registry: *rivulet_server.Registry,
    pipelines: *rivulet_server.SrtStreamPipelines,
    slots: []WebRtcSessionSlot,
    certificate_der: []const u8,
    private_key: [32]u8,
    fingerprint: rivulet_crypto_transport.webrtc_sdp.Fingerprint,
    tracks: []const rivulet_media.Track,
    bindings: []const rivulet_crypto_transport.webrtc_rtp.Binding,
    codec_name: []const u8,
    candidates: *const [3]rivulet_crypto_transport.webrtc_sdp.Candidate,
    candidate_count: *const usize,
    cipher_suites: []const u16,
    srtp_profiles: []const u16,
    data_channel_enabled: bool,
    data_channel_sctp_port: u16,
    data_channel_max_message_size: u32,
    data_channel_maximum_channels: usize,
    data_channel_retransmission_timeout_ms: u64,
    data_channel_maximum_retransmits: u8,

    fn interface(self: *WebRtcOfferHandler) rivulet_server.WebRtcOfferHandler {
        return .{
            .context = self,
            .create = create,
        };
    }

    fn findSlot(self: *WebRtcOfferHandler) ?*WebRtcSessionSlot {
        for (self.slots) |*slot| {
            if (slot.in_use and !self.listener.hasResource(slot.resource_id)) {
                slot.in_use = false;
            }
            if (!slot.in_use) return slot;
        }
        return null;
    }

    fn create(
        context: *anyopaque,
        allocator: std.mem.Allocator,
        stream_id: rivulet_core.StableId,
        role: rivulet_crypto_transport.webrtc_signaling.SignalingRole,
        offer_sdp: []const u8,
        now_ns: u64,
    ) rivulet_server.WebRtcHttpSignalingError!rivulet_server.WebRtcOfferedSession {
        const self: *WebRtcOfferHandler = @ptrCast(@alignCast(context));
        const slot = self.findSlot() orelse return error.OutOfCapacity;
        var ufrag_raw: [12]u8 = undefined;
        self.io.randomSecure(&ufrag_raw) catch self.io.random(&ufrag_raw);
        slot.ufrag = std.fmt.bytesToHex(ufrag_raw, .lower);
        slot.ufrag_len = slot.ufrag.len;
        var password_raw: [18]u8 = undefined;
        self.io.randomSecure(&password_raw) catch self.io.random(&password_raw);
        slot.password = std.fmt.bytesToHex(password_raw, .lower);
        slot.password_len = slot.password.len;
        var seed_bytes: [8]u8 = undefined;
        self.io.randomSecure(&seed_bytes) catch self.io.random(&seed_bytes);
        slot.prng = std.Random.DefaultPrng.init(std.mem.readInt(
            u64,
            &seed_bytes,
            .big,
        ));

        var remote = try rivulet_crypto_transport.webrtc_sdp.parseOffer(
            offer_sdp,
            allocator,
        );
        defer remote.deinit(allocator);
        const pipeline = try self.pipelines.acquire(stream_id);
        errdefer self.pipelines.release(stream_id) catch {};
        var local_random: [32]u8 = undefined;
        self.io.randomSecure(&local_random) catch self.io.random(&local_random);
        var ephemeral_seed: [32]u8 = undefined;
        self.io.randomSecure(&ephemeral_seed) catch self.io.random(&ephemeral_seed);
        var cookie_secret: [32]u8 = undefined;
        self.io.randomSecure(&cookie_secret) catch self.io.random(&cookie_secret);
        const now_seconds: i64 = @intCast(std.Io.Clock.real.now(self.io).toSeconds());

        var session_bindings: [1]rivulet_crypto_transport.webrtc_rtp.Binding = .{
            self.bindings[0],
        };
        if (role == .play) {
            const random_ssrc = slot.prng.random().int(u32);
            session_bindings[0].remote_ssrc = if (random_ssrc == 0) 1 else random_ssrc;
        }
        var answer_max_message_size: ?u32 = null;
        var data_channel_config: ?rivulet_crypto_transport.webrtc_datachannel.Config = null;
        if (self.data_channel_enabled) {
            var remote_sctp_port = self.data_channel_sctp_port;
            var effective_max_message_size = self.data_channel_max_message_size;
            if (remote.data_channel) |data_channel| {
                remote_sctp_port = data_channel.sctp_port;
                if (data_channel.max_message_size) |remote_max| {
                    if (remote_max != 0) {
                        effective_max_message_size = @min(
                            effective_max_message_size,
                            remote_max,
                        );
                    }
                }
            }
            answer_max_message_size = effective_max_message_size;
            var local_verification_tag = slot.prng.random().int(u32);
            if (local_verification_tag == 0) local_verification_tag = 1;
            data_channel_config = .{
                .association = .{
                    .role = .server,
                    .local_port = self.data_channel_sctp_port,
                    .remote_port = remote_sctp_port,
                    .local_verification_tag = local_verification_tag,
                    .local_initial_tsn = slot.prng.random().int(u32),
                    .outbound_streams = 1024,
                    .inbound_streams = 1024,
                },
                .dtls_role = .server,
                .maximum_channels = self.data_channel_maximum_channels,
                .data_options = .{
                    .retransmission_timeout_us = self.data_channel_retransmission_timeout_ms * 1000,
                    .maximum_retransmits = self.data_channel_maximum_retransmits,
                },
                .assembler_options = .{
                    .maximum_message_bytes = @intCast(effective_max_message_size),
                    .maximum_streams = self.data_channel_maximum_channels,
                    .maximum_fragments_per_message = 1024,
                },
            };
        }
        const session = try allocator.create(rivulet_server.WebRtcRegistrySession);
        errdefer allocator.destroy(session);
        session.* = try rivulet_server.WebRtcRegistrySession.init(
            allocator,
            slot.prng.random(),
            self.registry,
            .{
                .stream_id = stream_id,
                .media = .{
                    .role = role,
                    .signaling = .{
                        .local_ice_ufrag = slot.ufrag[0..slot.ufrag_len],
                        .local_ice_password = slot.password[0..slot.password_len],
                        .local_fingerprint = self.fingerprint,
                        .local_candidates = self.candidates[0..self.candidate_count.*],
                        .codec_preference = .{
                            .codec = self.codec_name,
                            .kind = .video,
                        },
                        .session_name = "Rivulet WebRTC",
                        .sctp_port = self.data_channel_sctp_port,
                        .max_message_size = answer_max_message_size,
                    },
                    .ice = .{
                        .local_ufrag = slot.ufrag[0..slot.ufrag_len],
                        .local_password = slot.password[0..slot.password_len],
                    },
                    .remote_fingerprint = remote.fingerprint,
                    .producer = pipeline,
                    .tracks = self.tracks,
                    .bindings = &session_bindings,
                },
                .dtls = .{
                    .role = .server,
                    .local_random = local_random,
                    .ephemeral_seed = ephemeral_seed,
                    .cookie_secret = cookie_secret,
                    .cipher_suites = self.cipher_suites,
                    .srtp_profiles = self.srtp_profiles,
                    .local_certificate_der = self.certificate_der,
                    .local_private_key = self.private_key,
                    .expected_peer_fingerprint = rivulet_crypto_transport.webrtc_dtls_srtp
                        .fromSdpFingerprint(remote.fingerprint),
                    .peer_context = "rivulet",
                    .now_unix_seconds = now_seconds,
                },
                .data_channel = data_channel_config,
            },
        );
        errdefer session.deinit();
        const answer = try session.handleOffer(allocator, offer_sdp, now_ns);
        slot.in_use = true;
        slot.resource_id = session.resourceId();
        return .{ .session = session, .answer = answer.answer };
    }
};

const webrtc_subscriber_max_frames: usize = 128;
const webrtc_subscriber_max_bytes: usize = 16 * 1024 * 1024;
const webrtc_gop_cache_frames: usize = 128;
const webrtc_gop_cache_bytes: usize = 8 * 1024 * 1024;

const WebRtcSubscriber = struct {
    address: rivulet_net.Address,
    resource_id: rivulet_core.StableId,
    stream_id: rivulet_core.StableId,
    pipeline: *rivulet_media.Pipeline,
    bridge: rivulet_server.WebRtcSubscriberBridge,
};

const WebRtcRuntime = struct {
    allocator: std.mem.Allocator,
    listener: rivulet_server.WebRtcUdpListener,
    signaling: rivulet_server.WebRtcHttpSignaling,
    handler: WebRtcOfferHandler,
    pipelines: rivulet_server.SrtStreamPipelines,
    reject_factory: WebRtcRejectFactory,
    slots: []WebRtcSessionSlot,
    certificate_der: []u8,
    private_key: [32]u8,
    fingerprint: rivulet_crypto_transport.webrtc_sdp.Fingerprint,
    tracks: [1]rivulet_media.Track,
    bindings: [1]rivulet_crypto_transport.webrtc_rtp.Binding,
    candidates: [3]rivulet_crypto_transport.webrtc_sdp.Candidate,
    host_candidate_present: bool,
    candidate_count: usize,
    turn_client: ?*rivulet_server.TurnUdpClient = null,
    relay_sender: ?rivulet_server.WebRtcRelaySender = null,
    cipher_suites: [1]u16,
    srtp_profiles: [1]u16,
    subscribers: std.ArrayListUnmanaged(*WebRtcSubscriber) = .empty,
    address_scratch: []rivulet_net.Address,

    fn init(
        self: *WebRtcRuntime,
        allocator: std.mem.Allocator,
        io: std.Io,
        registry: *rivulet_server.Registry,
        limits: rivulet_config.LimitsConfig,
        config: rivulet_config.WebRtcConfig,
    ) !void {
        const track_kind = std.meta.stringToEnum(
            rivulet_media.TrackKind,
            config.track_kind,
        ) orelse return error.InvalidWebRtcConfig;
        const codec = std.meta.stringToEnum(
            rivulet_media.Codec,
            config.codec,
        ) orelse return error.InvalidWebRtcConfig;
        const payload_format = std.meta.stringToEnum(
            rivulet_media.PayloadFormat,
            config.payload_format,
        ) orelse return error.InvalidWebRtcConfig;
        const address = try rivulet_net.Address.parseLiteral(config.listen);
        var socket = try rivulet_net.UdpSession.bind(
            io,
            address,
            .{ .high = 0x5752_5443, .low = 1 },
            .{
                .ip6_only = switch (address) {
                    .ip4 => null,
                    .ip6 => false,
                },
            },
        );
        errdefer socket.close(io);
        const local_address = socket.localAddress();
        const candidate_endpoint: ?rivulet_crypto_transport.webrtc_stun.Endpoint =
            if (config.candidate_address.len != 0) blk: {
                const advertised = std.Io.net.IpAddress.parse(
                    config.candidate_address,
                    0,
                ) catch return error.InvalidWebRtcConfig;
                const port = if (config.candidate_port != 0)
                    config.candidate_port
                else
                    local_address.getPort();
                break :blk stunEndpointFromAddress(advertised, port) orelse
                    return error.InvalidWebRtcConfig;
            } else stunEndpointFromAddress(
                local_address,
                if (config.candidate_port != 0)
                    config.candidate_port
                else
                    local_address.getPort(),
            );
        var candidates: [3]rivulet_crypto_transport.webrtc_sdp.Candidate = undefined;
        const candidate_count: usize = if (candidate_endpoint) |endpoint| blk: {
            candidates[0] = .{
                .foundation = "rivulet",
                .priority = 1_000_000,
                .endpoint = sdpEndpointFromStun(endpoint),
                .type = .host,
            };
            break :blk 1;
        } else 0;
        const host_candidate_present = candidate_count == 1;
        const certificate_der = try allocator.alloc(
            u8,
            config.certificate_der_hex.len / 2,
        );
        errdefer allocator.free(certificate_der);
        _ = try std.fmt.hexToBytes(
            certificate_der,
            config.certificate_der_hex,
        );
        var private_key: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&private_key, config.private_key_hex);
        var fingerprint: rivulet_crypto_transport.webrtc_sdp.Fingerprint = .{
            .bytes = undefined,
        };
        std.crypto.hash.sha2.Sha256.hash(
            certificate_der,
            &fingerprint.bytes,
            .{},
        );
        const slots = try allocator.alloc(
            WebRtcSessionSlot,
            config.maximum_sessions,
        );
        errdefer allocator.free(slots);
        for (slots) |*slot| {
            slot.* = .{ .prng = std.Random.DefaultPrng.init(0) };
        }
        var pipelines = try rivulet_server.SrtStreamPipelines.initBounded(
            allocator,
            limits.max_streams,
            limits.max_sessions_per_stream,
            webrtc_gop_cache_frames,
            webrtc_gop_cache_bytes,
        );
        errdefer pipelines.deinit();
        const address_scratch = try allocator.alloc(
            rivulet_net.Address,
            config.maximum_sessions,
        );
        errdefer allocator.free(address_scratch);

        self.* = undefined;
        self.allocator = allocator;
        self.certificate_der = certificate_der;
        self.private_key = private_key;
        self.fingerprint = fingerprint;
        self.slots = slots;
        self.pipelines = pipelines;
        self.subscribers = .empty;
        self.address_scratch = address_scratch;
        self.tracks = .{rivulet_media.Track.init(
            config.track_id,
            track_kind,
            codec,
            payload_format,
            config.clock_rate,
        )};
        self.bindings = .{.{
            .track_id = config.track_id,
            .payload_type = config.payload_type,
            .clock_rate = config.clock_rate,
            .codec = if (codec == .h264) .h264 else .generic,
        }};
        self.candidates = candidates;
        self.host_candidate_present = host_candidate_present;
        self.candidate_count = candidate_count;
        self.turn_client = null;
        self.relay_sender = null;
        self.cipher_suites = .{
            rivulet_crypto_transport.webrtc_dtls_handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        };
        self.srtp_profiles = .{
            rivulet_crypto_transport.webrtc_dtls_handshake.srtp_profile_aes_128_gcm,
        };
        self.reject_factory = .{};
        self.listener = try rivulet_server.WebRtcUdpListener.init(
            allocator,
            io,
            socket,
            self.reject_factory.interface(),
            .{ .maximum_sessions = config.maximum_sessions },
        );
        self.handler = .{
            .listener = &self.listener,
            .io = io,
            .registry = registry,
            .pipelines = &self.pipelines,
            .slots = self.slots,
            .certificate_der = self.certificate_der,
            .private_key = self.private_key,
            .fingerprint = self.fingerprint,
            .tracks = self.tracks[0..],
            .bindings = self.bindings[0..],
            .codec_name = @tagName(codec),
            .candidates = &self.candidates,
            .candidate_count = &self.candidate_count,
            .cipher_suites = self.cipher_suites[0..],
            .srtp_profiles = self.srtp_profiles[0..],
            .data_channel_enabled = config.data_channel_enabled,
            .data_channel_sctp_port = config.data_channel_sctp_port,
            .data_channel_max_message_size = config.data_channel_max_message_size,
            .data_channel_maximum_channels = config.data_channel_maximum_channels,
            .data_channel_retransmission_timeout_ms = config.data_channel_retransmission_timeout_ms,
            .data_channel_maximum_retransmits = config.data_channel_maximum_retransmits,
        };
        self.signaling = rivulet_server.WebRtcHttpSignaling.init(
            &self.listener,
            self.handler.interface(),
        );
    }

    fn deinit(self: *WebRtcRuntime) void {
        while (self.subscribers.items.len != 0) self.removeSubscriberAt(0);
        self.subscribers.deinit(self.allocator);
        self.listener.deinit();
        if (self.relay_sender) |*sender| sender.deinit();
        self.pipelines.deinit();
        self.allocator.free(self.address_scratch);
        self.allocator.free(self.slots);
        self.allocator.free(self.certificate_der);
        self.* = undefined;
    }

    fn setTurnClient(
        self: *WebRtcRuntime,
        turn_client: ?*rivulet_server.TurnUdpClient,
    ) !void {
        if (self.relay_sender) |*sender| {
            sender.deinit();
            self.relay_sender = null;
        }
        self.turn_client = turn_client;
        if (turn_client) |client| {
            self.relay_sender = rivulet_server.WebRtcRelaySender.init(
                self.allocator,
                client,
            );
            if (self.relay_sender) |*sender| {
                self.listener.setRelaySender(sender.sender());
            }
        } else {
            self.listener.setRelaySender(null);
        }
        self.syncTurnRelayCandidate(0);
    }

    fn syncTurnRelayCandidate(self: *WebRtcRuntime, now_us: u64) void {
        self.candidate_count = if (self.host_candidate_present) 1 else 0;
        if (self.turn_client) |turn_client| {
            if (turn_client.turnClientConst().currentAllocation()) |allocation| {
                self.candidates[self.candidate_count] = .{
                    .foundation = "rivulet-relay",
                    .priority = 500_000,
                    .endpoint = sdpEndpointFromStun(
                        allocation.relayed_address,
                    ),
                    .type = .relayed,
                };
                self.candidate_count += 1;
                if (allocation.additional_relayed_address) |additional| {
                    self.candidates[self.candidate_count] = .{
                        .foundation = "rivulet-relay-6",
                        .priority = 400_000,
                        .endpoint = sdpEndpointFromStun(additional),
                        .type = .relayed,
                    };
                    self.candidate_count += 1;
                }
            }
        }
        if (self.relay_sender) |*sender| sender.prune(now_us);
    }

    fn dispatchRelayedData(
        self: *WebRtcRuntime,
        received: *const rivulet_server.TurnUdpReceivedData,
        now_us: u64,
        now_ns: u64,
    ) !void {
        const source = addressFromStunEndpoint(received.peer);
        _ = try self.listener.dispatchRelayedFromSource(
            received.payload,
            source,
            now_us,
            now_ns,
        );
        self.syncTurnRelayCandidate(now_us);
    }

    pub fn publishFrame(
        self: *WebRtcRuntime,
        stream_id: rivulet_core.StableId,
        frame: *const rivulet_media.Frame,
    ) !void {
        const pipeline = try self.pipelines.acquire(stream_id);
        defer self.pipelines.release(stream_id) catch {};
        try pipeline.publish(frame, self.tracks[0..]);
    }

    pub fn pollOutbound(self: *WebRtcRuntime, now_us: u64) !void {
        var index: usize = 0;
        while (index < self.subscribers.items.len) {
            const subscriber = self.subscribers.items[index];
            if (!self.listener.hasResource(subscriber.resource_id)) {
                self.removeSubscriberAt(index);
                continue;
            }
            const session = self.listener.sessionForAddress(subscriber.address) orelse {
                self.removeSubscriberAt(index);
                continue;
            };
            if (!session.resourceId().eql(subscriber.resource_id) or
                session.state != .ready)
            {
                self.removeSubscriberAt(index);
                continue;
            }
            _ = subscriber.bridge.pollTimers(now_us) catch |err| {
                self.removeSubscriberAt(index);
                return err;
            };
            if (subscriber.bridge.takeRemoteKeyframeRequest()) |kind| {
                try self.requestSourceKeyframe(subscriber.stream_id, kind, now_us);
            }
            if (subscriber.bridge.terminated()) {
                self.removeSubscriberAt(index);
                continue;
            }
            var peer_gone = false;
            while (subscriber.bridge.popOutbound()) |frame_value| {
                var frame = frame_value;
                defer frame.deinit(self.allocator);
                for (frame.packets) |wire| {
                    self.listener.sendToPeer(
                        subscriber.address,
                        wire,
                        now_us,
                    ) catch |err| switch (err) {
                        error.UnknownPeer, error.InvalidState => {
                            peer_gone = true;
                            break;
                        },
                        else => return err,
                    };
                }
                if (peer_gone) break;
            }
            if (peer_gone) {
                self.removeSubscriberAt(index);
                continue;
            }
            index += 1;
        }

        const address_count = self.listener.sessionAddresses(self.address_scratch);
        for (self.address_scratch[0..address_count]) |address| {
            const session = self.listener.sessionForAddress(address) orelse continue;
            if (session.role != .consumer or session.state != .ready) continue;
            const transport = session.dtlsTransport() orelse continue;
            if (!transport.dtlsEstablished()) continue;
            if (self.findSubscriber(session.resourceId()) != null) continue;
            const pipeline = self.pipelines.acquire(session.stream_id) catch |err| switch (err) {
                error.OutOfCapacity => continue,
                else => return err,
            };
            errdefer self.pipelines.release(session.stream_id) catch {};
            const subscriber = try self.allocator.create(WebRtcSubscriber);
            errdefer self.allocator.destroy(subscriber);
            subscriber.* = .{
                .address = address,
                .resource_id = session.resourceId(),
                .stream_id = session.stream_id,
                .pipeline = pipeline,
                .bridge = try rivulet_server.WebRtcSubscriberBridge.init(
                    self.allocator,
                    session,
                    pipeline,
                    webrtc_subscriber_max_frames,
                    webrtc_subscriber_max_bytes,
                ),
            };
            errdefer subscriber.bridge.deinit();
            try subscriber.bridge.subscribe();
            try subscriber.bridge.replayCached();
            _ = try subscriber.bridge.pollTimers(now_us);
            try self.subscribers.append(self.allocator, subscriber);
        }

        for (self.subscribers.items) |subscriber| {
            if (!subscriber.bridge.awaitingKeyframe()) continue;
            try self.requestSourceKeyframe(subscriber.stream_id, .pli, now_us);
        }
    }

    fn requestSourceKeyframe(
        self: *WebRtcRuntime,
        stream_id: rivulet_core.StableId,
        kind: rivulet_crypto_transport.webrtc_keyframe.Kind,
        now_us: u64,
    ) !void {
        const address_count = self.listener.sessionAddresses(self.address_scratch);
        for (self.address_scratch[0..address_count]) |address| {
            const session = self.listener.sessionForAddress(address) orelse continue;
            if (session.role != .source or session.state != .ready) continue;
            if (!session.stream_id.eql(stream_id)) continue;
            if (session.primaryRemoteSsrc() == null) continue;
            const transport = session.dtlsTransport() orelse continue;
            if (!transport.dtlsEstablished()) continue;
            try session.requestKeyframe(kind, now_us);
        }
    }

    fn findSubscriber(
        self: *WebRtcRuntime,
        resource_id: rivulet_core.StableId,
    ) ?*WebRtcSubscriber {
        for (self.subscribers.items) |subscriber| {
            if (subscriber.resource_id.eql(resource_id)) return subscriber;
        }
        return null;
    }

    fn removeSubscriberAt(self: *WebRtcRuntime, index: usize) void {
        const subscriber = self.subscribers.items[index];
        subscriber.bridge.deinit();
        self.pipelines.release(subscriber.stream_id) catch {};
        self.allocator.destroy(subscriber);
        _ = self.subscribers.swapRemove(index);
    }
};

fn publishWebRtcMetrics(
    runtime: *WebRtcRuntime,
    metrics: *rivulet_observability.MetricRegistry,
) void {
    const stats = runtime.listener.stats();
    metrics.setGauge(
        "rivulet_webrtc_sessions",
        "Active WebRTC UDP peers.",
        @floatFromInt(stats.sessions),
    ) catch |err| {
        std.debug.print("cannot publish WebRTC session metrics: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_webrtc_pending_sessions",
        "Pending WHIP/WHEP sessions awaiting ICE.",
        @floatFromInt(stats.pending_sessions),
    ) catch |err| {
        std.debug.print("cannot publish WebRTC pending metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_webrtc_datagrams_received_total",
        "WebRTC UDP datagrams received.",
        stats.datagrams_received,
    ) catch |err| {
        std.debug.print("cannot publish WebRTC receive metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_webrtc_datagrams_sent_total",
        "WebRTC UDP datagrams sent.",
        stats.datagrams_sent,
    ) catch |err| {
        std.debug.print("cannot publish WebRTC send metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_webrtc_dtls_retransmissions_total",
        "WebRTC DTLS retransmissions sent.",
        stats.dtls_retransmissions_sent,
    ) catch |err| {
        std.debug.print("cannot publish WebRTC DTLS metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_webrtc_data_channel_datagrams_received_total",
        "WebRTC DataChannel-bearing DTLS datagrams received.",
        stats.data_channel_datagrams_received,
    ) catch |err| {
        std.debug.print("cannot publish WebRTC DataChannel receive metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_webrtc_data_channel_datagrams_sent_total",
        "WebRTC DataChannel DTLS datagrams sent.",
        stats.data_channel_datagrams_sent,
    ) catch |err| {
        std.debug.print("cannot publish WebRTC DataChannel send metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_webrtc_data_channel_messages_received_total",
        "WebRTC DataChannel user messages received.",
        stats.data_channel_messages_received,
    ) catch |err| {
        std.debug.print("cannot publish WebRTC DataChannel message metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_webrtc_data_channel_messages_dropped_total",
        "WebRTC DataChannel messages dropped by the bounded inbox.",
        stats.data_channel_messages_dropped,
    ) catch |err| {
        std.debug.print("cannot publish WebRTC DataChannel drop metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_webrtc_data_channel_retransmissions_total",
        "WebRTC DataChannel retransmissions sent.",
        stats.data_channel_retransmissions_sent,
    ) catch |err| {
        std.debug.print("cannot publish WebRTC DataChannel retry metrics: {t}\n", .{err});
    };
}

fn publishTurnMetrics(
    runtime: *TurnRuntime,
    metrics: *rivulet_observability.MetricRegistry,
) void {
    const client = &runtime.client;
    const turn_client = client.turnClientConst();
    metrics.setGauge(
        "rivulet_turn_allocation_active",
        "Whether the configured TURN allocation is active.",
        @floatFromInt(@intFromBool(turn_client.currentState() == .allocated)),
    ) catch |err| {
        std.debug.print("cannot publish TURN allocation metric: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_turn_pending_requests",
        "TURN requests awaiting a response.",
        @floatFromInt(client.pendingCount()),
    ) catch |err| {
        std.debug.print("cannot publish TURN pending-request metric: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_turn_inbox_messages",
        "Relayed messages currently buffered by the TURN client adapter.",
        @floatFromInt(client.inboxCount()),
    ) catch |err| {
        std.debug.print("cannot publish TURN inbox metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_datagrams_received_total",
        "TURN UDP datagrams received.",
        client.datagrams_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN receive metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_datagrams_sent_total",
        "TURN UDP datagrams sent.",
        client.datagrams_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN send metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_requests_sent_total",
        "TURN requests sent, including authentication retries.",
        client.requests_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN request metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_retransmissions_total",
        "TURN request retransmissions sent.",
        client.retransmissions_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN retransmission metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_challenge_retries_total",
        "TURN requests retried after 401 or 438 challenges.",
        client.challenge_retries,
    ) catch |err| {
        std.debug.print("cannot publish TURN challenge metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_transactions_timed_out_total",
        "TURN requests retired after exhausting retransmissions.",
        client.transactions_timed_out,
    ) catch |err| {
        std.debug.print("cannot publish TURN timeout metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_data_indications_received_total",
        "TURN Data indications accepted into the adapter inbox.",
        client.data_indications_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN data metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_icmp_indications_received_total",
        "TURN ICMP Data indications accepted into the adapter inbox.",
        client.icmp_indications_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN ICMP metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_channel_data_received_total",
        "TURN ChannelData datagrams accepted into the adapter inbox.",
        client.channel_data_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN channel-data metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_inbox_dropped_total",
        "TURN relayed payloads dropped by the bounded inbox.",
        client.inbox_dropped,
    ) catch |err| {
        std.debug.print("cannot publish TURN inbox-drop metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_unknown_datagrams_total",
        "TURN datagrams ignored from unexpected source endpoints.",
        client.unknown_datagrams,
    ) catch |err| {
        std.debug.print("cannot publish TURN unknown-source metrics: {t}\n", .{err});
    };
}

fn publishTurnServerMetrics(
    runtime: *TurnServerRuntime,
    metrics: *rivulet_observability.MetricRegistry,
) void {
    const server = &runtime.server;
    const stats = server.stats();
    metrics.setGauge(
        "rivulet_turn_server_relay_sockets",
        "Pre-bound TURN server relay UDP sockets.",
        @floatFromInt(server.relayCount()),
    ) catch |err| {
        std.debug.print("cannot publish TURN server relay-socket metric: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_turn_server_active_allocations",
        "Active TURN server allocations.",
        @floatFromInt(server.coreConst().allocationCount()),
    ) catch |err| {
        std.debug.print("cannot publish TURN server allocation metric: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_turn_server_active_reservations",
        "Active TURN server port reservations.",
        @floatFromInt(server.coreConst().reservationCount()),
    ) catch |err| {
        std.debug.print("cannot publish TURN server reservation metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_control_datagrams_received_total",
        "TURN server client control datagrams received.",
        stats.control_datagrams_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN server control receive metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_control_responses_sent_total",
        "TURN server client control responses sent.",
        stats.control_responses_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN server control response metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_control_relays_sent_total",
        "TURN server application datagrams relayed to peers.",
        stats.control_relays_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN server control relay metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_control_datagrams_ignored_total",
        "TURN server client datagrams ignored.",
        stats.control_datagrams_ignored,
    ) catch |err| {
        std.debug.print("cannot publish TURN server ignored-control metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_relay_datagrams_received_total",
        "TURN server peer datagrams received on relay sockets.",
        stats.relay_datagrams_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN server relay receive metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_relay_client_messages_sent_total",
        "TURN server relayed Data indications and ChannelData sent to clients.",
        stats.relay_client_messages_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN server relay send metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_relay_datagrams_ignored_total",
        "TURN server peer datagrams ignored.",
        stats.relay_datagrams_ignored,
    ) catch |err| {
        std.debug.print("cannot publish TURN server ignored-relay metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_icmp_errors_received_total",
        "TURN server ICMP error packets received.",
        stats.icmp_errors_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN server ICMP receive metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_icmp_errors_dispatched_total",
        "TURN server ICMP error Data indications dispatched to clients.",
        stats.icmp_errors_dispatched,
    ) catch |err| {
        std.debug.print("cannot publish TURN server ICMP dispatch metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_icmp_errors_ignored_total",
        "TURN server malformed or unauthorized ICMP errors ignored.",
        stats.icmp_errors_ignored,
    ) catch |err| {
        std.debug.print("cannot publish TURN server ignored-ICMP metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_allocations_expired_total",
        "TURN server allocations removed by expiry.",
        stats.allocations_expired,
    ) catch |err| {
        std.debug.print("cannot publish TURN server expired-allocation metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_permissions_expired_total",
        "TURN server permissions removed by expiry.",
        stats.permissions_expired,
    ) catch |err| {
        std.debug.print("cannot publish TURN server expired-permission metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_channels_expired_total",
        "TURN server channels removed by expiry.",
        stats.channels_expired,
    ) catch |err| {
        std.debug.print("cannot publish TURN server expired-channel metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_reservations_expired_total",
        "TURN server port reservations removed by expiry.",
        stats.reservations_expired,
    ) catch |err| {
        std.debug.print("cannot publish TURN server expired-reservation metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_dont_fragment_toggles_total",
        "TURN server relay socket DF flag transitions.",
        stats.dont_fragment_toggles,
    ) catch |err| {
        std.debug.print("cannot publish TURN server DF-toggle metric: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_turn_server_tcp_connections_active",
        "Active TURN server TCP connections.",
        @floatFromInt(server.tcpConnectionCount()),
    ) catch |err| {
        std.debug.print("cannot publish TURN server TCP active metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_tcp_connections_accepted_total",
        "TURN server TCP connections accepted.",
        stats.tcp_connections_accepted,
    ) catch |err| {
        std.debug.print("cannot publish TURN server TCP accept metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_tcp_connections_closed_total",
        "TURN server TCP connections closed.",
        stats.tcp_connections_closed,
    ) catch |err| {
        std.debug.print("cannot publish TURN server TCP close metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_tcp_messages_received_total",
        "TURN server framed TCP messages received.",
        stats.tcp_messages_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN server TCP receive metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_tcp_messages_sent_total",
        "TURN server framed TCP messages sent.",
        stats.tcp_messages_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN server TCP send metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_tcp_protocol_errors_total",
        "TURN server malformed TCP frames rejected.",
        stats.tcp_protocol_errors,
    ) catch |err| {
        std.debug.print("cannot publish TURN server TCP error metric: {t}\n", .{err});
    };
}

const SrtListenerMetricsContext = struct {
    fn refresh(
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

fn handleShutdownSignal(_: std.posix.SIG) callconv(.c) void {
    signal_shutdown.store(true, .release);
}

fn installShutdownHandlers() void {
    if (builtin.os.tag == .windows) return;
    const action: std.posix.Sigaction = .{
        .handler = .{ .handler = handleShutdownSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.INT, &action, null);
    std.posix.sigaction(.TERM, &action, null);
}

fn readMonotonicNs(io: std.Io) u64 {
    const nanoseconds = std.Io.Clock.awake.now(io).nanoseconds;
    if (nanoseconds <= 0) return 0;
    return @intCast(@min(nanoseconds, @as(i96, std.math.maxInt(u64))));
}

fn pollMetricsPersistence(
    runtime: *MetricsPersistenceRuntime,
    metrics: *rivulet_observability.MetricRegistry,
) void {
    const now_ns = readMonotonicNs(runtime.io);
    _ = runtime.pollPersistence(now_ns) catch |err| {
        std.debug.print("metric history save failed: {t}\n", .{err});
    };
    runtime.publishMetrics(metrics) catch |err| {
        std.debug.print("cannot publish metric history save status: {t}\n", .{err});
    };
}

fn publishSrtMetrics(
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

const ServiceReadiness = struct {
    control: bool = false,
    srt: bool = false,
    webrtc: bool = false,
    sip_udp: bool = false,
    sip_tcp_listener: bool = false,
    turn: bool = false,
    turn_server_control: bool = false,
    turn_server_raw_ipv4: bool = false,
    turn_server_raw_ipv6: bool = false,
    turn_server_tcp: bool = false,
    onvif_http: bool = false,
    onvif_discovery: bool = false,
};

fn pollServiceReadiness(
    control_transport: ?*rivulet_server.ControlTransport,
    srt_listener: ?*rivulet_server.SrtUdpListener,
    webrtc_listener: ?*rivulet_server.WebRtcUdpListener,
    sip_server: ?*rivulet_server.SipServer,
    turn_client: ?*rivulet_server.TurnUdpClient,
    turn_server: ?*rivulet_server.TurnUdpServer,
    onvif_server: ?*rivulet_server.OnvifServer,
    turn_server_relays: []bool,
    turn_server_tcp_connections: []bool,
    sip_tcp_connections: []bool,
    timeout_ms: i32,
) !ServiceReadiness {
    var descriptors: [
        12 +
            rivulet_server.max_sip_tcp_connections +
            rivulet_server.max_turn_relay_sockets +
            rivulet_server.max_turn_tcp_connections
    ]std.posix.pollfd = undefined;
    var count: usize = 0;
    var control_index: ?usize = null;
    var srt_index: ?usize = null;
    var webrtc_index: ?usize = null;
    var sip_udp_index: ?usize = null;
    var sip_tcp_listener_index: ?usize = null;
    var sip_tcp_start: usize = 0;
    var sip_tcp_count: usize = 0;
    var turn_index: ?usize = null;
    var turn_server_control_index: ?usize = null;
    var turn_server_relay_start: usize = 0;
    var turn_server_relay_count: usize = 0;
    var turn_server_raw_ipv4_index: ?usize = null;
    var turn_server_raw_ipv6_index: ?usize = null;
    var turn_server_tcp_index: ?usize = null;
    var turn_server_tcp_start: usize = 0;
    var turn_server_tcp_count: usize = 0;
    var onvif_http_index: ?usize = null;
    var onvif_discovery_index: ?usize = null;
    for (turn_server_relays) |*ready| ready.* = false;
    for (turn_server_tcp_connections) |*ready| ready.* = false;
    for (sip_tcp_connections) |*ready| ready.* = false;
    if (control_transport) |transport| {
        control_index = count;
        descriptors[count] = .{
            .fd = transport.fileDescriptor(),
            .events = std.posix.POLL.IN,
            .revents = 0,
        };
        count += 1;
    }
    if (srt_listener) |listener| {
        srt_index = count;
        descriptors[count] = .{
            .fd = listener.fileDescriptor(),
            .events = std.posix.POLL.IN,
            .revents = 0,
        };
        count += 1;
    }
    if (webrtc_listener) |listener| {
        webrtc_index = count;
        descriptors[count] = .{
            .fd = listener.fileDescriptor(),
            .events = std.posix.POLL.IN,
            .revents = 0,
        };
        count += 1;
    }
    if (sip_server) |server| {
        if (server.udpFileDescriptor()) |fd| {
            sip_udp_index = count;
            descriptors[count] = .{
                .fd = fd,
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
            count += 1;
        }
        if (server.tcpListenerFileDescriptor()) |fd| {
            sip_tcp_listener_index = count;
            descriptors[count] = .{
                .fd = fd,
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
            count += 1;
        }
        sip_tcp_count = server.tcpConnectionCount();
        if (sip_tcp_connections.len < sip_tcp_count) {
            return error.InvalidArgument;
        }
        sip_tcp_start = count;
        for (0..sip_tcp_count) |connection_index| {
            const fd = server.tcpConnectionFileDescriptor(
                connection_index,
            ) orelse return error.InvalidArgument;
            descriptors[count] = .{
                .fd = fd,
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
            count += 1;
        }
    }
    if (turn_client) |client| {
        turn_index = count;
        descriptors[count] = .{
            .fd = client.fileDescriptor(),
            .events = std.posix.POLL.IN,
            .revents = 0,
        };
        count += 1;
    }
    if (turn_server) |server| {
        const relay_count = server.relayCount();
        if (turn_server_relays.len < relay_count) return error.InvalidArgument;
        const tcp_count = server.tcpConnectionCount();
        if (turn_server_tcp_connections.len < tcp_count) {
            return error.InvalidArgument;
        }
        turn_server_control_index = count;
        turn_server_relay_start = count + 1;
        turn_server_relay_count = relay_count;
        const filled = try server.fillPollDescriptors(descriptors[count..]);
        var raw_index = count + 1 + relay_count;
        if (server.rawIcmpFileDescriptor(.ipv4) != null) {
            turn_server_raw_ipv4_index = raw_index;
            raw_index += 1;
        }
        if (server.rawIcmpFileDescriptor(.ipv6) != null) {
            turn_server_raw_ipv6_index = raw_index;
            raw_index += 1;
        }
        if (server.tcpListenerFileDescriptor() != null) {
            turn_server_tcp_index = raw_index;
            raw_index += 1;
        }
        turn_server_tcp_start = raw_index;
        turn_server_tcp_count = tcp_count;
        count += filled;
    }
    if (onvif_server) |server| {
        onvif_http_index = count;
        descriptors[count] = .{
            .fd = server.httpFileDescriptor(),
            .events = std.posix.POLL.IN,
            .revents = 0,
        };
        count += 1;
        if (server.discoveryFileDescriptor()) |fd| {
            onvif_discovery_index = count;
            descriptors[count] = .{
                .fd = fd,
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
            count += 1;
        }
    }
    if (count == 0) return error.NoServices;
    const ready = try std.posix.poll(descriptors[0..count], timeout_ms);
    if (ready == 0) return .{};
    const readiness: ServiceReadiness = .{
        .control = if (control_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .srt = if (srt_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .webrtc = if (webrtc_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .sip_udp = if (sip_udp_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .sip_tcp_listener = if (sip_tcp_listener_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .turn = if (turn_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .turn_server_control = if (turn_server_control_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .turn_server_raw_ipv4 = if (turn_server_raw_ipv4_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .turn_server_raw_ipv6 = if (turn_server_raw_ipv6_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .turn_server_tcp = if (turn_server_tcp_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .onvif_http = if (onvif_http_index) |index|
            descriptors[index].revents != 0
        else
            false,
        .onvif_discovery = if (onvif_discovery_index) |index|
            descriptors[index].revents != 0
        else
            false,
    };
    for (0..turn_server_relay_count) |relay_index| {
        turn_server_relays[relay_index] =
            descriptors[turn_server_relay_start + relay_index].revents != 0;
    }
    for (0..turn_server_tcp_count) |connection_index| {
        turn_server_tcp_connections[connection_index] =
            descriptors[turn_server_tcp_start + connection_index].revents != 0;
    }
    for (0..sip_tcp_count) |connection_index| {
        sip_tcp_connections[connection_index] =
            descriptors[sip_tcp_start + connection_index].revents != 0;
    }
    return readiness;
}

fn earliestDeadline(a: ?u64, b: ?u64) ?u64 {
    if (a == null) return b;
    if (b == null) return a;
    return @min(a.?, b.?);
}

fn stunEndpointFromAddress(
    address: rivulet_net.Address,
    port: u16,
) ?rivulet_crypto_transport.webrtc_stun.Endpoint {
    return switch (address) {
        .ip4 => |ip4| if (ip4.bytes[0] == 0 and
            ip4.bytes[1] == 0 and
            ip4.bytes[2] == 0 and
            ip4.bytes[3] == 0)
            null
        else
            .{
                .address = .{ .ipv4 = ip4.bytes },
                .port = port,
            },
        .ip6 => |ip6| blk: {
            var unspecified = true;
            for (ip6.bytes) |byte| {
                if (byte != 0) {
                    unspecified = false;
                    break;
                }
            }
            if (unspecified) break :blk null;
            break :blk .{
                .address = .{ .ipv6 = ip6.bytes },
                .port = port,
            };
        },
    };
}

fn addressFromStunEndpoint(
    endpoint: rivulet_crypto_transport.webrtc_stun.Endpoint,
) rivulet_net.Address {
    return switch (endpoint.address) {
        .ipv4 => |bytes| .{ .ip4 = .{ .bytes = bytes, .port = endpoint.port } },
        .ipv6 => |bytes| .{ .ip6 = .{ .bytes = bytes, .port = endpoint.port } },
    };
}

fn sdpEndpointFromStun(
    endpoint: rivulet_crypto_transport.webrtc_stun.Endpoint,
) rivulet_crypto_transport.webrtc_sdp.Endpoint {
    return .{
        .address = sdpAddressFromStun(endpoint.address),
        .port = endpoint.port,
    };
}

fn sdpAddressFromStun(
    address: rivulet_crypto_transport.webrtc_stun.Address,
) rivulet_crypto_transport.webrtc_sdp.Address {
    return switch (address) {
        .ipv4 => |bytes| .{ .ipv4 = bytes },
        .ipv6 => |bytes| .{ .ipv6 = bytes },
    };
}

fn boundedPollTimeoutMs(
    deadline_ns: ?u64,
    now_ns: u64,
    maximum_ms: i32,
) i32 {
    if (deadline_ns == null or maximum_ms <= 0) return maximum_ms;
    const deadline = deadline_ns.?;
    if (deadline <= now_ns) return 0;
    const delta_ns = deadline - now_ns;
    const delta_ms = @divCeil(delta_ns, std.time.ns_per_ms);
    return @intCast(@min(@as(u64, @intCast(maximum_ms)), delta_ms));
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
    defer args.deinit();

    var config_path: ?[]const u8 = null;
    var serve = false;
    var serve_once = false;
    while (args.next()) |argument| {
        if (std.mem.eql(u8, argument, "--help") or std.mem.eql(u8, argument, "-h")) {
            std.debug.print("{s}", .{usage});
            return;
        }
        if (std.mem.eql(u8, argument, "--version")) {
            std.debug.print("Rivulet Media Server {s}\n", .{rivulet_core.version});
            return;
        }
        if (std.mem.eql(u8, argument, "--print-config-example")) {
            std.debug.print("{s}\n", .{rivulet_config.example_json});
            return;
        }
        if (std.mem.eql(u8, argument, "--config")) {
            config_path = null;
            continue;
        }
        if (std.mem.eql(u8, argument, "--serve-once")) {
            serve_once = true;
            continue;
        }
        if (std.mem.eql(u8, argument, "--serve")) {
            serve = true;
            continue;
        }
        if (config_path == null and argument.len > 0 and argument[0] != '-') {
            config_path = argument;
            continue;
        }
        std.debug.print("unknown or misplaced argument: {s}\n\n{s}", .{ argument, usage });
        std.process.exit(2);
    }

    if ((!serve and !serve_once) or config_path == null) {
        std.debug.print("{s}", .{usage});
        if ((serve or serve_once) and config_path == null) std.process.exit(2);
        return;
    }

    const config_text = std.Io.Dir.cwd().readFileAlloc(init.io, config_path.?, allocator, .limited(1024 * 1024)) catch |err| {
        std.debug.print("cannot read config {s}: {t}\n", .{ config_path.?, err });
        std.process.exit(2);
    };
    defer allocator.free(config_text);

    var config = rivulet_config.parse(allocator, config_text) catch |err| {
        std.debug.print("invalid config {s}: {t}\n", .{ config_path.?, err });
        std.process.exit(2);
    };
    defer config.deinit();

    if (!config.control.enabled and
        !config.srt.enabled and
        !config.webrtc.enabled and
        !config.turn.enabled and
        !config.turn_server.enabled and
        !config.sip.enabled and
        !config.onvif.enabled)
    {
        std.debug.print(
            "control API, SRT, WebRTC, TURN, SIP and ONVIF services " ++
                "are all disabled\n",
            .{},
        );
        return;
    }
    if (serve_once and !config.control.enabled) {
        std.debug.print("--serve-once requires control.enabled\n", .{});
        std.process.exit(2);
    }

    var prng = std.Random.DefaultPrng.init(0x524956554c4554);
    var events = rivulet_observability.EventBus.init(allocator, config.limits.event_history, prng.random());
    defer events.deinit();
    var metrics = rivulet_observability.MetricRegistry.init(allocator);
    defer metrics.deinit();
    var registry = rivulet_server.Registry.init(
        allocator,
        config.limits.max_streams,
        config.limits.max_sessions_per_stream,
        config.limits.max_tracks_per_stream,
        prng.random(),
        &events,
    );
    defer registry.deinit();
    try metrics.setGauge(
        "rivulet_metric_history_persistence_enabled",
        "Whether metric-history file persistence is enabled.",
        @floatFromInt(@intFromBool(config.metrics_history.enabled)),
    );
    var persistence: ?*MetricsPersistenceRuntime = null;
    defer if (persistence) |runtime| {
        runtime.deinit();
        allocator.destroy(runtime);
    };
    if (config.metrics_history.enabled) {
        const runtime = try allocator.create(MetricsPersistenceRuntime);
        errdefer allocator.destroy(runtime);
        try runtime.init(
            allocator,
            init.io,
            &events,
            config.metrics_history,
            readMonotonicNs(init.io),
        );
        persistence = runtime;
        if (runtime.restored_generation) |generation| {
            std.debug.print(
                "restored metric history from generation {d}\n",
                .{generation},
            );
        }
        try runtime.publishMetrics(&metrics);
    }
    try metrics.setGauge(
        "rivulet_srt_enabled",
        "Whether the SRT UDP listener is enabled.",
        @floatFromInt(@intFromBool(config.srt.enabled)),
    );
    var srt_runtime: ?*SrtRuntime = null;
    defer if (srt_runtime) |runtime| {
        runtime.deinit();
        allocator.destroy(runtime);
    };
    if (config.srt.enabled) {
        const runtime = try allocator.create(SrtRuntime);
        errdefer allocator.destroy(runtime);
        try runtime.init(
            allocator,
            init.io,
            &registry,
            config.srt,
        );
        srt_runtime = runtime;
        publishSrtMetrics(runtime, &metrics);
        std.debug.print(
            "SRT UDP listener on {f}\n",
            .{runtime.listener.localAddress()},
        );
    }
    try metrics.setGauge(
        "rivulet_webrtc_enabled",
        "Whether the WebRTC UDP listener and WHIP/WHEP routes are enabled.",
        @floatFromInt(@intFromBool(config.webrtc.enabled)),
    );
    var webrtc_runtime: ?*WebRtcRuntime = null;
    defer if (webrtc_runtime) |runtime| {
        runtime.deinit();
        allocator.destroy(runtime);
    };
    if (config.webrtc.enabled) {
        const runtime = try allocator.create(WebRtcRuntime);
        errdefer allocator.destroy(runtime);
        try runtime.init(
            allocator,
            init.io,
            &registry,
            config.limits,
            config.webrtc,
        );
        webrtc_runtime = runtime;
        publishWebRtcMetrics(runtime, &metrics);
        std.debug.print(
            "WebRTC UDP listener on {f}\n",
            .{runtime.listener.localAddress()},
        );
    }
    var turn_random = std.Random.DefaultPrng.init(0x5455524e);
    try metrics.setGauge(
        "rivulet_turn_enabled",
        "Whether the external TURN UDP client runtime is enabled.",
        @floatFromInt(@intFromBool(config.turn.enabled)),
    );
    var turn_runtime: ?*TurnRuntime = null;
    defer if (turn_runtime) |runtime| {
        runtime.deinit();
        allocator.destroy(runtime);
    };
    if (config.turn.enabled) {
        const runtime = try allocator.create(TurnRuntime);
        errdefer allocator.destroy(runtime);
        try runtime.init(
            allocator,
            init.io,
            config.turn,
            turn_random.random(),
        );
        errdefer runtime.deinit();
        const now_ns = readMonotonicNs(init.io);
        try runtime.start(@divTrunc(now_ns, std.time.ns_per_us));
        turn_runtime = runtime;
        publishTurnMetrics(runtime, &metrics);
        std.debug.print(
            "TURN UDP client targeting {f}\n",
            .{runtime.client.serverAddress()},
        );
    }
    if (webrtc_runtime) |webrtc| {
        if (turn_runtime) |turn| {
            try webrtc.setTurnClient(&turn.client);
        }
    }
    try metrics.setGauge(
        "rivulet_turn_server_enabled",
        "Whether the TURN UDP relay server is enabled.",
        @floatFromInt(@intFromBool(config.turn_server.enabled)),
    );
    var turn_server_runtime: ?*TurnServerRuntime = null;
    defer if (turn_server_runtime) |runtime| {
        runtime.deinit();
        allocator.destroy(runtime);
    };
    if (config.turn_server.enabled) {
        const runtime = try allocator.create(TurnServerRuntime);
        errdefer allocator.destroy(runtime);
        try runtime.init(
            allocator,
            init.io,
            config.turn_server,
        );
        errdefer runtime.deinit();
        turn_server_runtime = runtime;
        publishTurnServerMetrics(runtime, &metrics);
        std.debug.print(
            "TURN UDP server listening on {f}\n",
            .{runtime.server.controlAddress()},
        );
    }
    try metrics.setGauge(
        "rivulet_sip_enabled",
        "Whether the SIP service is enabled.",
        @floatFromInt(@intFromBool(config.sip.enabled)),
    );
    var sip_runtime: ?*SipRuntime = null;
    defer if (sip_runtime) |runtime| {
        runtime.deinit();
        allocator.destroy(runtime);
    };
    if (config.sip.enabled) {
        const runtime = try allocator.create(SipRuntime);
        errdefer allocator.destroy(runtime);
        try runtime.init(allocator, init.io, config.sip);
        sip_runtime = runtime;
        if (runtime.server.udpAddress()) |address| {
            std.debug.print("SIP UDP listener on {f}\n", .{address});
        }
        if (runtime.server.tcpAddress()) |address| {
            std.debug.print("SIP TCP listener on {f}\n", .{address});
        }
    }
    try metrics.setGauge(
        "rivulet_gb28181_enabled",
        "Whether GB28181 signaling is enabled.",
        @floatFromInt(@intFromBool(config.gb28181.enabled)),
    );
    var gb28181_runtime: ?*Gb28181Runtime = null;
    defer if (gb28181_runtime) |runtime| {
        runtime.deinit();
        allocator.destroy(runtime);
    };
    if (config.gb28181.enabled) {
        const sip = sip_runtime orelse return error.InvalidState;
        const runtime = try allocator.create(Gb28181Runtime);
        errdefer allocator.destroy(runtime);
        try runtime.init(
            allocator,
            config.gb28181,
            config.sip.domain,
        );
        errdefer runtime.deinit();
        sip.server.setMessageHandler(runtime.messageHandler());
        sip.server.setAllowRegisteredMessageWithoutAuth(true);
        gb28181_runtime = runtime;
        publishGb28181Metrics(runtime, &metrics);
        std.debug.print(
            "GB28181 signaling enabled for platform {s}\n",
            .{config.gb28181.platform_id},
        );
    }
    try metrics.setGauge(
        "rivulet_onvif_enabled",
        "Whether the ONVIF server and WS-Discovery listener are enabled.",
        @floatFromInt(@intFromBool(config.onvif.enabled)),
    );
    var onvif_runtime: ?*OnvifRuntime = null;
    defer if (onvif_runtime) |runtime| {
        runtime.deinit();
        allocator.destroy(runtime);
    };
    if (config.onvif.enabled) {
        const runtime = try allocator.create(OnvifRuntime);
        errdefer allocator.destroy(runtime);
        try runtime.init(allocator, init.io, config.onvif);
        errdefer runtime.deinit();
        runtime.server.announceHello() catch |err| {
            std.debug.print(
                "ONVIF WS-Discovery Hello failed: {t}\n",
                .{err},
            );
        };
        onvif_runtime = runtime;
        publishOnvifMetrics(runtime, &metrics);
        std.debug.print(
            "ONVIF HTTP listener on {f}\n",
            .{runtime.server.httpAddress()},
        );
        if (runtime.server.discoveryAddress()) |address| {
            std.debug.print(
                "ONVIF WS-Discovery listener on {f}\n",
                .{address},
            );
        }
    }
    var control = rivulet_server.ControlServer.init(allocator, &config, &registry, &events, &metrics);
    if (persistence) |runtime| control.setMetricsHistory(&runtime.history, runtime.clock());
    if (srt_runtime) |runtime| {
        control.setProtocolMetrics(runtime.listener.protocolMetrics());
        control.setListenerMetrics(runtime, SrtListenerMetricsContext.refresh);
    }
    if (webrtc_runtime) |runtime| {
        control.setWebRtcSignaling(&runtime.signaling);
    }

    var control_transport: ?*rivulet_server.ControlTransport = null;
    defer if (control_transport) |transport| {
        transport.close();
        allocator.destroy(transport);
    };
    if (config.control.enabled) {
        const address = rivulet_net.Address.parseLiteral(config.control.listen) catch {
            std.debug.print(
                "invalid control listen address: {s}\n",
                .{config.control.listen},
            );
            std.process.exit(2);
        };
        const transport = try allocator.create(rivulet_server.ControlTransport);
        errdefer allocator.destroy(transport);
        transport.* = rivulet_server.ControlTransport.listen(
            allocator,
            init.io,
            address,
            &control,
        ) catch |err| {
            std.debug.print("cannot listen on {s}: {t}\n", .{
                config.control.listen,
                err,
            });
            std.process.exit(2);
        };
        control_transport = transport;
        std.debug.print(
            "Rivulet Control API v0 listening on {f}\n",
            .{transport.localAddress()},
        );
    }
    if (serve_once) {
        const transport = control_transport orelse return error.InvalidState;
        const status = try transport.serveOnce();
        std.debug.print("served request with status {d}; exiting\n", .{status});
        return;
    }
    installShutdownHandlers();
    std.debug.print("ready; send SIGTERM/SIGINT to stop\n", .{});
    const srt_peer_timeout_ns = std.math.mul(
        u64,
        config.srt.peer_timeout_ms,
        std.time.ns_per_ms,
    ) catch std.math.maxInt(u64);
    const srt_listener = if (srt_runtime) |runtime| &runtime.listener else null;
    const webrtc_peer_timeout_ns = std.math.mul(
        u64,
        config.webrtc.peer_timeout_ms,
        std.time.ns_per_ms,
    ) catch std.math.maxInt(u64);
    const webrtc_listener = if (webrtc_runtime) |runtime|
        &runtime.listener
    else
        null;
    var turn_server_relays: [rivulet_server.max_turn_relay_sockets]bool =
        @splat(false);
    var turn_server_tcp_connections: [
        rivulet_server.max_turn_tcp_connections
    ]bool = @splat(false);
    var sip_tcp_connections: [
        rivulet_server.max_sip_tcp_connections
    ]bool = @splat(false);
    while (!control.isShutdownRequested() and !signal_shutdown.load(.acquire)) {
        const now_ns = readMonotonicNs(init.io);
        const now_us = @divTrunc(now_ns, std.time.ns_per_us);
        const srt_deadline_ns = if (srt_listener) |listener|
            listener.nextTimerDeadlineNs(now_us, now_ns, srt_peer_timeout_ns)
        else
            null;
        const webrtc_deadline_ns = if (webrtc_listener) |listener|
            listener.nextTimerDeadlineNs(
                now_us,
                now_ns,
                webrtc_peer_timeout_ns,
            )
        else
            null;
        const turn_deadline_ns: ?u64 = if (turn_runtime) |runtime| blk: {
            const deadline_us = runtime.nextTimerDeadlineUs() orelse break :blk null;
            break :blk std.math.mul(
                u64,
                deadline_us,
                std.time.ns_per_us,
            ) catch std.math.maxInt(u64);
        } else null;
        const turn_server_deadline_ns: ?u64 =
            if (turn_server_runtime) |runtime| blk: {
                const deadline_us = runtime.server.nextTimerDeadlineUs() orelse
                    break :blk null;
                break :blk std.math.mul(
                    u64,
                    deadline_us,
                    std.time.ns_per_us,
                ) catch std.math.maxInt(u64);
            } else null;
        const sip_deadline_ns: ?u64 = if (sip_runtime) |runtime| blk: {
            const deadline_us = runtime.server.nextTimerDeadlineUs() orelse
                break :blk null;
            break :blk std.math.mul(
                u64,
                deadline_us,
                std.time.ns_per_us,
            ) catch std.math.maxInt(u64);
        } else null;
        const gb28181_deadline_ns: ?u64 =
            if (gb28181_runtime) |runtime| blk: {
                const deadline_us = runtime.signaling
                    .nextTimerDeadlineUs() orelse break :blk null;
                break :blk std.math.mul(
                    u64,
                    deadline_us,
                    std.time.ns_per_us,
                ) catch std.math.maxInt(u64);
            } else null;
        const onvif_deadline_ns: ?u64 =
            if (onvif_runtime) |runtime| blk: {
                const deadline_us = runtime.server
                    .nextTimerDeadlineUs() orelse break :blk null;
                break :blk std.math.mul(
                    u64,
                    deadline_us,
                    std.time.ns_per_us,
                ) catch std.math.maxInt(u64);
            } else null;
        const service_deadline_ns = earliestDeadline(
            earliestDeadline(srt_deadline_ns, webrtc_deadline_ns),
            earliestDeadline(
                earliestDeadline(turn_deadline_ns, turn_server_deadline_ns),
                earliestDeadline(
                    earliestDeadline(sip_deadline_ns, gb28181_deadline_ns),
                    onvif_deadline_ns,
                ),
            ),
        );
        const readiness = pollServiceReadiness(
            control_transport,
            srt_listener,
            webrtc_listener,
            if (sip_runtime) |runtime| &runtime.server else null,
            if (turn_runtime) |runtime| &runtime.client else null,
            if (turn_server_runtime) |runtime| &runtime.server else null,
            if (onvif_runtime) |runtime| &runtime.server else null,
            &turn_server_relays,
            &turn_server_tcp_connections,
            &sip_tcp_connections,
            boundedPollTimeoutMs(service_deadline_ns, now_ns, 250),
        ) catch |err| {
            std.debug.print("service readiness poll failed: {t}\n", .{err});
            break;
        };
        if (srt_runtime) |runtime| {
            if (readiness.srt) {
                _ = runtime.listener.receiveAndDispatchBatch(
                    now_us,
                    now_ns,
                    config.srt.receive_batch_max,
                ) catch |err| {
                    std.debug.print("SRT receive failed: {t}\n", .{err});
                };
            }
            _ = runtime.listener.pollTimers(
                now_us,
                now_ns,
                srt_peer_timeout_ns,
            ) catch |err| {
                std.debug.print("SRT timer processing failed: {t}\n", .{err});
            };
            publishSrtMetrics(runtime, &metrics);
        }
        if (webrtc_runtime) |runtime| {
            if (readiness.webrtc) {
                _ = runtime.listener.receiveAndDispatchBatch(
                    now_us,
                    now_ns,
                    config.webrtc.receive_batch_max,
                ) catch |err| {
                    std.debug.print("WebRTC receive failed: {t}\n", .{err});
                };
            }
            _ = runtime.listener.pollTimers(
                now_us,
                now_ns,
                webrtc_peer_timeout_ns,
            ) catch |err| {
                std.debug.print("WebRTC timer processing failed: {t}\n", .{err});
            };
            runtime.pollOutbound(now_us) catch |err| {
                std.debug.print("WebRTC outbound delivery failed: {t}\n", .{err});
            };
            publishWebRtcMetrics(runtime, &metrics);
        }
        if (sip_runtime) |runtime| {
            if (readiness.sip_udp) {
                _ = runtime.server.receiveAndDispatchUdp(
                    now_us,
                ) catch |err| {
                    std.debug.print("SIP UDP receive failed: {t}\n", .{err});
                };
            }
            if (readiness.sip_tcp_listener) {
                _ = runtime.server.acceptTcpConnection() catch |err| {
                    std.debug.print("SIP TCP accept failed: {t}\n", .{err});
                };
            }
            var tcp_index = runtime.server.tcpConnectionCount();
            while (tcp_index > 0) {
                tcp_index -= 1;
                if (!sip_tcp_connections[tcp_index]) continue;
                _ = runtime.server.receiveAndDispatchTcp(
                    tcp_index,
                    now_us,
                ) catch |err| {
                    std.debug.print(
                        "SIP TCP receive failed: {t}\n",
                        .{err},
                    );
                    if (tcp_index < runtime.server.tcpConnectionCount()) {
                        runtime.server.closeTcpConnection(tcp_index);
                    }
                };
            }
            runtime.server.pollTimers(now_us) catch |err| {
                std.debug.print("SIP timer processing failed: {t}\n", .{err});
            };
        }
        if (gb28181_runtime) |runtime| {
            runtime.signaling.poll(now_us);
            if (sip_runtime) |sip| {
                runtime.pollQueries(&sip.server, now_us) catch |err| {
                    std.debug.print(
                        "GB28181 query dispatch failed: {t}\n",
                        .{err},
                    );
                };
            }
            publishGb28181Metrics(runtime, &metrics);
        }
        if (onvif_runtime) |runtime| {
            if (readiness.onvif_http) {
                _ = runtime.server.serveOnce(now_us) catch |err| {
                    std.debug.print(
                        "ONVIF HTTP receive failed: {t}\n",
                        .{err},
                    );
                };
            }
            if (readiness.onvif_discovery) {
                _ = runtime.server.receiveDiscovery() catch |err| {
                    std.debug.print(
                        "ONVIF discovery receive failed: {t}\n",
                        .{err},
                    );
                };
            }
            runtime.server.pollTimers(now_us);
            publishOnvifMetrics(runtime, &metrics);
        }
        if (turn_runtime) |runtime| {
            if (readiness.turn) {
                const received_optional = runtime.receiveAndDispatch(
                    now_us,
                ) catch |err| blk: {
                    std.debug.print("TURN receive failed: {t}\n", .{err});
                    break :blk null;
                };
                if (received_optional) |received_value| {
                    var received = received_value;
                    defer received.deinit(allocator);
                    if (webrtc_runtime != null and received.icmp == null) {
                        const webrtc = webrtc_runtime.?;
                        webrtc.dispatchRelayedData(
                            &received,
                            now_us,
                            now_ns,
                        ) catch |err| {
                            std.debug.print(
                                "WebRTC relayed dispatch failed: {t}\n",
                                .{err},
                            );
                        };
                    }
                }
            }
            _ = runtime.pollTimers(now_us) catch |err| {
                std.debug.print("TURN timer processing failed: {t}\n", .{err});
            };
            if (webrtc_runtime) |webrtc| {
                webrtc.syncTurnRelayCandidate(now_us);
            }
            publishTurnMetrics(runtime, &metrics);
        }
        if (turn_server_runtime) |runtime| {
            if (readiness.turn_server_tcp) {
                _ = runtime.server.acceptTcpConnection() catch |err| {
                    std.debug.print(
                        "TURN server TCP accept failed: {t}\n",
                        .{err},
                    );
                };
            }
            if (readiness.turn_server_control) {
                _ = runtime.server.receiveAndDispatchControl(
                    now_us,
                ) catch |err| {
                    std.debug.print(
                        "TURN server control receive failed: {t}\n",
                        .{err},
                    );
                };
            }
            for (0..runtime.server.relayCount()) |relay_index| {
                if (!turn_server_relays[relay_index]) continue;
                _ = runtime.server.receiveAndDispatchRelay(
                    relay_index,
                    now_us,
                ) catch |err| {
                    std.debug.print(
                        "TURN server relay receive failed: {t}\n",
                        .{err},
                    );
                };
            }
            if (readiness.turn_server_raw_ipv4) {
                _ = runtime.server.receiveAndDispatchRawIcmp(
                    .ipv4,
                    now_us,
                ) catch |err| {
                    std.debug.print(
                        "TURN server raw IPv4 ICMP receive failed: {t}\n",
                        .{err},
                    );
                };
            }
            if (readiness.turn_server_raw_ipv6) {
                _ = runtime.server.receiveAndDispatchRawIcmp(
                    .ipv6,
                    now_us,
                ) catch |err| {
                    std.debug.print(
                        "TURN server raw IPv6 ICMP receive failed: {t}\n",
                        .{err},
                    );
                };
            }
            var tcp_index = runtime.server.tcpConnectionCount();
            while (tcp_index > 0) {
                tcp_index -= 1;
                if (!turn_server_tcp_connections[tcp_index]) continue;
                _ = runtime.server.receiveAndDispatchTcp(
                    tcp_index,
                    now_us,
                ) catch |err| {
                    std.debug.print(
                        "TURN server TCP receive failed: {t}\n",
                        .{err},
                    );
                    runtime.server.closeTcpConnection(tcp_index);
                };
            }
            _ = runtime.server.pollTimers(now_us);
            publishTurnServerMetrics(runtime, &metrics);
        }
        if (readiness.control) {
            const transport = control_transport orelse continue;
            const status = transport.serveOnce() catch |err| {
                std.debug.print("request failed: {t}\n", .{err});
                continue;
            };
            std.debug.print("served request with status {d}\n", .{status});
        }
        if (persistence) |runtime| pollMetricsPersistence(runtime, &metrics);
    }
    if (srt_runtime) |runtime| {
        const now_ns = readMonotonicNs(init.io);
        _ = runtime.listener.closeAll(.{
            .now_us = now_ns / std.time.ns_per_us,
            .now_ns = now_ns,
        }) catch |err| {
            std.debug.print("SRT listener close failed: {t}\n", .{err});
        };
        publishSrtMetrics(runtime, &metrics);
    }
    if (webrtc_runtime) |runtime| {
        const now_ns = readMonotonicNs(init.io);
        _ = runtime.listener.closeAll(now_ns) catch |err| {
            std.debug.print("WebRTC listener close failed: {t}\n", .{err});
        };
        publishWebRtcMetrics(runtime, &metrics);
    }
    if (turn_runtime) |runtime| {
        const now_ns = readMonotonicNs(init.io);
        runtime.shutdown(@divTrunc(now_ns, std.time.ns_per_us));
        publishTurnMetrics(runtime, &metrics);
    }
    if (turn_server_runtime) |runtime| {
        publishTurnServerMetrics(runtime, &metrics);
    }
    if (persistence) |runtime| {
        runtime.store.save(&runtime.history) catch |err| {
            std.debug.print("final metric history save failed: {t}\n", .{err});
        };
    }
    std.debug.print("shutdown complete\n", .{});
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

test "rivulet CLI exposes current module phases" {
    try std.testing.expectEqualStrings("0.1.0-phase1", rivulet_core.version);
    try std.testing.expectEqualStrings("0.2.0-phase2", rivulet_server.version);
}

test "bounded poll timeout follows SRT timer deadlines" {
    const now_ns: u64 = 1_000_000;
    try std.testing.expectEqual(@as(i32, 250), boundedPollTimeoutMs(null, now_ns, 250));
    try std.testing.expectEqual(@as(i32, 0), boundedPollTimeoutMs(now_ns - 1, now_ns, 250));
    try std.testing.expectEqual(@as(i32, 0), boundedPollTimeoutMs(now_ns, now_ns, 250));
    try std.testing.expectEqual(@as(i32, 1), boundedPollTimeoutMs(now_ns + 1, now_ns, 250));
    try std.testing.expectEqual(
        @as(i32, 10),
        boundedPollTimeoutMs(now_ns + 10 * std.time.ns_per_ms, now_ns, 250),
    );
    try std.testing.expectEqual(
        @as(i32, 250),
        boundedPollTimeoutMs(now_ns + 500 * std.time.ns_per_ms, now_ns, 250),
    );
}

test "metric history capacity states cover snapshot and byte thresholds" {
    try std.testing.expectEqual(
        CapacityState.ok,
        evaluateCapacityState(10, 100, 10, 100, 80, 95),
    );
    try std.testing.expectEqual(
        CapacityState.warning,
        evaluateCapacityState(80, 100, 10, 100, 80, 95),
    );
    try std.testing.expectEqual(
        CapacityState.warning,
        evaluateCapacityState(10, 100, 80, 100, 80, 95),
    );
    try std.testing.expectEqual(
        CapacityState.critical,
        evaluateCapacityState(95, 100, 10, 100, 80, 95),
    );
    try std.testing.expectEqual(
        CapacityState.critical,
        evaluateCapacityState(10, 100, 100, 100, 80, 95),
    );
}

test "metric history capacity transitions select warning, critical and recovery events" {
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, null),
        capacityTransitionEvent(.ok, .ok),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, .metric_history_capacity_warning),
        capacityTransitionEvent(.ok, .warning),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, .metric_history_capacity_critical),
        capacityTransitionEvent(.warning, .critical),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, .metric_history_capacity_recovered),
        capacityTransitionEvent(.critical, .warning),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, .metric_history_capacity_recovered),
        capacityTransitionEvent(.warning, .ok),
    );
}

test "metric history persistence transitions select failure and recovery events" {
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, .metric_history_save_failed),
        persistenceTransitionEvent(false, false),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, null),
        persistenceTransitionEvent(true, false),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, .metric_history_save_recovered),
        persistenceTransitionEvent(true, true),
    );
    try std.testing.expectEqual(
        @as(?rivulet_observability.EventType, null),
        persistenceTransitionEvent(false, true),
    );
}

test "configured TURN runtime allocates, refreshes and publishes metrics" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 1, .low = 1 },
        .{},
    );
    defer server_socket.close(io);
    var server_text_buffer: [64]u8 = undefined;
    const server_text = try std.fmt.bufPrint(
        &server_text_buffer,
        "{f}",
        .{server_socket.localAddress()},
    );

    const stun = rivulet_crypto_transport.webrtc_stun;
    const turn = rivulet_crypto_transport.webrtc_turn;
    var random = std.Random.DefaultPrng.init(0x5455524e);
    var runtime: TurnRuntime = undefined;
    try runtime.init(allocator, io, .{
        .enabled = true,
        .server = server_text,
        .bind = "127.0.0.1:0",
        .address_family = "ipv6",
        .username = "user",
        .password = "pass",
        .initial_retry_ms = 100,
        .maximum_retry_ms = 200,
        .maximum_retransmits = 2,
    }, random.random());
    defer runtime.deinit();

    try runtime.start(1_000_000);
    var first_request = try server_socket.receive(io, allocator, 65_535);
    defer first_request.packet.release();
    const first_message = try stun.parseExact(first_request.packet.bytes());
    const first_family_attribute =
        (try first_message.find(turn.attribute_requested_address_family)) orelse
        return error.TestExpectedAttribute;
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        try turn.parseAddressFamily(first_family_attribute.value),
    );
    const unauthorized = try buildTurnRuntimeTestErrorResponse(
        allocator,
        first_message.transaction_id,
        .allocate,
        401,
        "Unauthorized",
        "realm",
        "nonce-1",
    );
    defer allocator.free(unauthorized);
    try server_socket.send(io, first_request.source, unauthorized);
    _ = try runtime.receiveAndDispatch(1_100_000);

    var second_request = try server_socket.receive(io, allocator, 65_535);
    defer second_request.packet.release();
    const second_message = try stun.parseExact(second_request.packet.bytes());
    const key = turn.deriveLongTermCredentialKey("user", "realm", "pass");
    try second_message.validateMessageIntegrity(&key);
    const relayed: stun.Endpoint = .{
        .address = .{ .ipv6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        } },
        .port = 49_152,
    };
    const allocate_success = try buildTurnRuntimeTestAllocateSuccess(
        allocator,
        second_message.transaction_id,
        &key,
        relayed,
        600,
    );
    defer allocator.free(allocate_success);
    try server_socket.send(io, second_request.source, allocate_success);
    _ = try runtime.receiveAndDispatch(1_200_000);
    try std.testing.expect(runtime.allocationActive());
    try std.testing.expectEqual(@as(u16, 49_152), runtime.relayedEndpoint().?.port);
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        runtime.relayedEndpoint().?.address.family(),
    );
    const refresh_at_us: u64 = 1_200_000 + 300_000_000;
    try std.testing.expectEqual(
        @as(?u64, refresh_at_us),
        runtime.nextTimerDeadlineUs(),
    );

    _ = try runtime.pollTimers(refresh_at_us);
    var refresh_request = try server_socket.receive(io, allocator, 65_535);
    defer refresh_request.packet.release();
    const refresh_message = try stun.parseExact(refresh_request.packet.bytes());
    try std.testing.expectEqual(stun.Method.refresh, refresh_message.method);
    const refresh_success = try buildTurnRuntimeTestRefreshSuccess(
        allocator,
        refresh_message.transaction_id,
        &key,
        600,
    );
    defer allocator.free(refresh_success);
    try server_socket.send(io, refresh_request.source, refresh_success);
    _ = try runtime.receiveAndDispatch(refresh_at_us + 100);
    try std.testing.expectEqual(
        @as(?u64, refresh_at_us + 100 + 300_000_000),
        runtime.nextTimerDeadlineUs(),
    );

    var metrics = rivulet_observability.MetricRegistry.init(allocator);
    defer metrics.deinit();
    publishTurnMetrics(&runtime, &metrics);
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("rivulet_turn_allocation_active").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("rivulet_turn_challenge_retries_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 3),
        metrics.value("rivulet_turn_requests_sent_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 0),
        metrics.value("rivulet_turn_pending_requests").?,
    );
    try std.testing.expectEqual(
        @as(f64, 0),
        metrics.value("rivulet_turn_icmp_indications_received_total").?,
    );
}

test "configured TURN runtime requests and records dual address allocation" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 1, .low = 3 },
        .{},
    );
    defer server_socket.close(io);
    var server_text_buffer: [64]u8 = undefined;
    const server_text = try std.fmt.bufPrint(
        &server_text_buffer,
        "{f}",
        .{server_socket.localAddress()},
    );

    const stun = rivulet_crypto_transport.webrtc_stun;
    const turn = rivulet_crypto_transport.webrtc_turn;
    var random = std.Random.DefaultPrng.init(0x5455524e);
    var runtime: TurnRuntime = undefined;
    try runtime.init(allocator, io, .{
        .enabled = true,
        .server = server_text,
        .bind = "127.0.0.1:0",
        .additional_address_family = "ipv6",
        .username = "user",
        .password = "pass",
        .realm = "realm",
        .nonce = "nonce",
        .initial_retry_ms = 100,
        .maximum_retry_ms = 200,
        .maximum_retransmits = 2,
    }, random.random());
    defer runtime.deinit();

    try runtime.start(1_000_000);
    var request = try server_socket.receive(io, allocator, 65_535);
    defer request.packet.release();
    const request_message = try stun.parseExact(request.packet.bytes());
    const additional_attribute = (try request_message.find(
        turn.attribute_additional_address_family,
    )) orelse return error.TestExpectedAttribute;
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        try turn.parseAddressFamily(additional_attribute.value),
    );
    try std.testing.expect(
        !(try request_message.has(turn.attribute_requested_address_family)),
    );
    const key = turn.deriveLongTermCredentialKey("user", "realm", "pass");
    try request_message.validateMessageIntegrity(&key);

    const ipv4_relayed: stun.Endpoint = .{
        .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .port = 49_152,
    };
    const ipv6_relayed: stun.Endpoint = .{
        .address = .{ .ipv6 = .{
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        } },
        .port = 49_153,
    };
    const allocate_success = try buildTurnRuntimeTestDualAllocateSuccess(
        allocator,
        request_message.transaction_id,
        &key,
        ipv4_relayed,
        ipv6_relayed,
        600,
    );
    defer allocator.free(allocate_success);
    try server_socket.send(io, request.source, allocate_success);
    _ = try runtime.receiveAndDispatch(1_100_000);
    try std.testing.expect(runtime.allocationActive());
    try std.testing.expectEqual(
        @as(u16, 49_152),
        runtime.relayedEndpoint().?.port,
    );
    try std.testing.expectEqual(
        @as(u16, 49_153),
        runtime.additionalRelayedEndpoint().?.port,
    );
    try std.testing.expectEqual(
        stun.AddressFamily.ipv6,
        runtime.additionalRelayedEndpoint().?.address.family(),
    );
}

test "configured TURN server runtime allocates relays and publishes metrics" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var credentials = [_]rivulet_config.TurnServerCredential{.{
        .username = "server-user",
        .password = "server-pass",
    }};
    var runtime: TurnServerRuntime = undefined;
    var initialized = false;
    var attempt: usize = 0;
    while (attempt < 64) : (attempt += 1) {
        const relay_port_start: u16 = @intCast(50_000 + attempt * 4);
        runtime.init(
            allocator,
            io,
            .{
                .enabled = true,
                .listen = "127.0.0.1:0",
                .realm = "rivulet-test",
                .nonce = "",
                .software = "Rivulet Test TURN",
                .credentials = &credentials,
                .ipv4_relay_address = "127.0.0.1",
                .ipv6_relay_address = "",
                .relay_port_start = relay_port_start,
                .relay_port_end = relay_port_start + 3,
                .maximum_allocations = 16,
                .maximum_allocations_per_user = 4,
                .maximum_permissions_per_allocation = 4,
                .maximum_channels_per_allocation = 4,
                .maximum_reservations = 8,
                .supports_dont_fragment = false,
                .tcp_listen = "127.0.0.1:0",
            },
        ) catch |err| {
            if (err == error.AddressInUse) continue;
            return err;
        };
        initialized = true;
        break;
    }
    if (!initialized) return error.AddressInUse;
    defer runtime.deinit();

    try std.testing.expectEqual(@as(usize, 4), runtime.server.relayCount());
    try std.testing.expectEqual(@as(usize, 32), runtime.nonce.len);
    try std.testing.expect(
        runtime.credentials[0].password.ptr != credentials[0].password.ptr,
    );
    const reservation_token_key =
        runtime.server.coreConst().config.reservation_token_key;
    try std.testing.expect(!std.mem.allEqual(
        u8,
        &reservation_token_key,
        0,
    ));

    const control_address = runtime.server.controlAddress();
    const server_endpoint = stunEndpointFromAddress(
        control_address,
        control_address.getPort(),
    ) orelse return error.TestExpectedServerAddress;
    const client_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5553_5256, .low = 1 },
        .{},
    );
    var client_random = std.Random.DefaultPrng.init(0x5553_5257);
    var client = try rivulet_server.TurnUdpClient.init(
        allocator,
        io,
        client_socket,
        client_random.random(),
        .{
            .server = server_endpoint,
            .username = "server-user",
            .password = "server-pass",
            .requested_lifetime_seconds = 600,
        },
    );
    defer client.deinit();

    var turn_server_relays: [rivulet_server.max_turn_relay_sockets]bool =
        @splat(false);
    var turn_server_tcp_connections: [
        rivulet_server.max_turn_tcp_connections
    ]bool = @splat(false);
    var sip_tcp_connections: [
        rivulet_server.max_sip_tcp_connections
    ]bool = @splat(false);
    try client.startAllocate(1_000_000);
    const first_readiness = try pollServiceReadiness(
        null,
        null,
        null,
        null,
        null,
        &runtime.server,
        null,
        &turn_server_relays,
        &turn_server_tcp_connections,
        &sip_tcp_connections,
        50,
    );
    try std.testing.expect(first_readiness.turn_server_control);
    try std.testing.expectEqual(
        rivulet_server.TurnUdpServerControlOutcome.responded,
        try runtime.server.receiveAndDispatchControl(1_000_100),
    );
    try std.testing.expectEqual(
        rivulet_server.TurnUdpDispatchOutcome.challenge_retried,
        try client.receiveAndDispatch(1_000_200),
    );
    try std.testing.expectEqual(
        rivulet_server.TurnUdpServerControlOutcome.responded,
        try runtime.server.receiveAndDispatchControl(1_000_300),
    );
    try std.testing.expectEqual(
        rivulet_server.TurnUdpDispatchOutcome.allocated,
        try client.receiveAndDispatch(1_000_400),
    );
    const tcp_address = runtime.server.tcpAddress() orelse
        return error.TestExpectedTurnTcpAddress;
    var tcp_connection = try rivulet_net.TcpSession.connect(
        io,
        tcp_address,
        .{ .high = 0x5553_5259, .low = 1 },
    );
    defer tcp_connection.close(io);
    const accept_readiness = try pollServiceReadiness(
        null,
        null,
        null,
        null,
        null,
        &runtime.server,
        null,
        &turn_server_relays,
        &turn_server_tcp_connections,
        &sip_tcp_connections,
        50,
    );
    try std.testing.expect(accept_readiness.turn_server_tcp);
    try std.testing.expect(try runtime.server.acceptTcpConnection());
    try tcp_connection.writeAll(io, &.{0});
    const connection_readiness = try pollServiceReadiness(
        null,
        null,
        null,
        null,
        null,
        &runtime.server,
        null,
        &turn_server_relays,
        &turn_server_tcp_connections,
        &sip_tcp_connections,
        50,
    );
    try std.testing.expect(!connection_readiness.turn_server_tcp);
    try std.testing.expect(turn_server_tcp_connections[0]);
    try std.testing.expect(
        try runtime.server.receiveAndDispatchTcp(0, 1_000_500),
    );
    try std.testing.expect(
        client.turnClientConst().currentState() == .allocated,
    );
    const allocation = client.turnClientConst().currentAllocation() orelse
        return error.TestExpectedAllocation;
    const relayed = allocation.relayed_address;

    var relay_index: ?usize = null;
    for (0..runtime.server.relayCount()) |index| {
        const endpoint = runtime.server.relayEndpoint(index) orelse continue;
        if (endpoint.port == relayed.port and endpoint.address.eql(relayed.address)) {
            relay_index = index;
            break;
        }
    }
    const active_relay_index = relay_index orelse
        return error.TestExpectedRelaySocket;

    var peer_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5553_5258, .low = 2 },
        .{},
    );
    defer peer_socket.close(io);
    const peer_address = peer_socket.localAddress();
    const peer_endpoint = stunEndpointFromAddress(
        peer_address,
        peer_address.getPort(),
    ) orelse return error.TestExpectedPeerAddress;

    try client.createPermission(2_000_000, peer_endpoint);
    try std.testing.expectEqual(
        rivulet_server.TurnUdpServerControlOutcome.responded,
        try runtime.server.receiveAndDispatchControl(2_000_100),
    );
    try std.testing.expectEqual(
        rivulet_server.TurnUdpDispatchOutcome.permission_created,
        try client.receiveAndDispatch(2_000_200),
    );

    try client.sendData(2_100_000, peer_endpoint, "server ping");
    try std.testing.expectEqual(
        rivulet_server.TurnUdpServerControlOutcome.relayed_to_peer,
        try runtime.server.receiveAndDispatchControl(2_100_100),
    );
    var peer_packet = try peer_socket.receive(io, allocator, 65_535);
    defer peer_packet.packet.release();
    try std.testing.expectEqualStrings("server ping", peer_packet.packet.bytes());
    try std.testing.expectEqual(relayed.port, peer_packet.source.getPort());

    try peer_socket.send(io, addressFromStunEndpoint(relayed), "server pong");
    const relay_readiness = try pollServiceReadiness(
        null,
        null,
        null,
        null,
        null,
        &runtime.server,
        null,
        &turn_server_relays,
        &turn_server_tcp_connections,
        &sip_tcp_connections,
        50,
    );
    try std.testing.expect(!relay_readiness.turn_server_control);
    try std.testing.expect(turn_server_relays[active_relay_index]);
    try std.testing.expectEqual(
        rivulet_server.TurnUdpServerRelayOutcome.relayed_to_client,
        try runtime.server.receiveAndDispatchRelay(
            active_relay_index,
            2_200_000,
        ),
    );
    try std.testing.expectEqual(
        rivulet_server.TurnUdpDispatchOutcome.data,
        try client.receiveAndDispatch(2_200_100),
    );
    var received = client.takeReceivedData() orelse
        return error.TestExpectedReceivedData;
    defer received.deinit(allocator);
    try std.testing.expectEqualStrings("server pong", received.payload);

    var metrics = rivulet_observability.MetricRegistry.init(allocator);
    defer metrics.deinit();
    publishTurnServerMetrics(&runtime, &metrics);
    try std.testing.expectEqual(
        @as(f64, 4),
        metrics.value("rivulet_turn_server_relay_sockets").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("rivulet_turn_server_active_allocations").?,
    );
    try std.testing.expectEqual(
        @as(f64, 0),
        metrics.value("rivulet_turn_server_active_reservations").?,
    );
    try std.testing.expectEqual(
        @as(f64, 4),
        metrics.value(
            "rivulet_turn_server_control_datagrams_received_total",
        ).?,
    );
    try std.testing.expectEqual(
        @as(f64, 3),
        metrics.value("rivulet_turn_server_control_responses_sent_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("rivulet_turn_server_control_relays_sent_total").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value(
            "rivulet_turn_server_relay_datagrams_received_total",
        ).?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value(
            "rivulet_turn_server_relay_client_messages_sent_total",
        ).?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        metrics.value("rivulet_turn_server_tcp_connections_active").?,
    );
}

fn buildTurnRuntimeTestErrorResponse(
    allocator: std.mem.Allocator,
    transaction_id: [rivulet_crypto_transport.webrtc_stun.transaction_id_length]u8,
    method: rivulet_crypto_transport.webrtc_stun.Method,
    code: u16,
    reason: []const u8,
    realm: ?[]const u8,
    nonce: ?[]const u8,
) ![]u8 {
    const stun = rivulet_crypto_transport.webrtc_stun;
    var builder = try stun.Builder.init(
        allocator,
        .error_response,
        method,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addErrorCode(code, reason);
    if (realm) |value| try builder.addText(stun.attribute_realm, value);
    if (nonce) |value| try builder.addText(stun.attribute_nonce, value);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildTurnRuntimeTestAllocateSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [rivulet_crypto_transport.webrtc_stun.transaction_id_length]u8,
    key: []const u8,
    relayed: rivulet_crypto_transport.webrtc_stun.Endpoint,
    lifetime: u32,
) ![]u8 {
    const stun = rivulet_crypto_transport.webrtc_stun;
    const turn = rivulet_crypto_transport.webrtc_turn;
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .allocate,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(turn.attribute_xor_relayed_address, relayed);
    const lifetime_value = turn.encodeLifetime(lifetime);
    try builder.addAttribute(turn.attribute_lifetime, &lifetime_value);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildTurnRuntimeTestDualAllocateSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [rivulet_crypto_transport.webrtc_stun.transaction_id_length]u8,
    key: []const u8,
    ipv4_relayed: rivulet_crypto_transport.webrtc_stun.Endpoint,
    ipv6_relayed: rivulet_crypto_transport.webrtc_stun.Endpoint,
    lifetime: u32,
) ![]u8 {
    const stun = rivulet_crypto_transport.webrtc_stun;
    const turn = rivulet_crypto_transport.webrtc_turn;
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .allocate,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(turn.attribute_xor_relayed_address, ipv4_relayed);
    try builder.addXorAddress(turn.attribute_xor_relayed_address, ipv6_relayed);
    const lifetime_value = turn.encodeLifetime(lifetime);
    try builder.addAttribute(turn.attribute_lifetime, &lifetime_value);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildTurnRuntimeTestRefreshSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [rivulet_crypto_transport.webrtc_stun.transaction_id_length]u8,
    key: []const u8,
    lifetime: u32,
) ![]u8 {
    const stun = rivulet_crypto_transport.webrtc_stun;
    const turn = rivulet_crypto_transport.webrtc_turn;
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .refresh,
        transaction_id,
    );
    defer builder.deinit();
    const lifetime_value = turn.encodeLifetime(lifetime);
    try builder.addAttribute(turn.attribute_lifetime, &lifetime_value);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

const webrtc_runtime_test_certificate_hex =
    "3082012c3081d4020900a59883e2b2b9348b300a06082a8648ce3d040302301e311c301a06035504030c13526976756c65742057656252544320546573743020170d3236313232303036303832355a180f32303534303530373036303832355a301e311c301a06035504030c13526976756c65742057656252544320546573743059301306072a8648ce3d020106082a8648ce3d03010703420004645a0bb74230298063cbba3b2b3585c3f5362e4678e84868b7d04ae875b02eb3c6acfb4dc89b5fb30d5fdec5eeba1143c15630c529b5f0105fcea694ce5893ec300a06082a8648ce3d040302034700304402206baa4ad5099d2b479ae7e99a487b0c5b3b39c9c82e920782d0e6563c4e0c4ae702206e00641d2fd655eff2363a1baa327e2efa8e20aadbd8dd85336684963607cbd2";
const webrtc_runtime_test_private_key_hex =
    "a2f21dcf5e7e8ac50333766999c1fd714e3df15f28dc0943e23150e5e7d60252";

const TurnLoopbackChannelBinding = struct {
    channel: u16,
    peer: webrtc_stun.Endpoint,
};

const TurnLoopbackOutbound = struct {
    peer: webrtc_stun.Endpoint,
    payload: []u8,
    channel: ?u16 = null,

    fn deinit(self: *TurnLoopbackOutbound, allocator: std.mem.Allocator) void {
        allocator.free(self.payload);
        self.* = undefined;
    }
};

const TurnLoopbackServer = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: rivulet_net.UdpSession,
    key: [16]u8,
    relayed: webrtc_stun.Endpoint,
    client_address: ?rivulet_net.Address = null,
    next_indication: u8 = 1,
    channel_bindings: std.ArrayListUnmanaged(TurnLoopbackChannelBinding) = .empty,

    fn init(allocator: std.mem.Allocator, io: std.Io) !TurnLoopbackServer {
        var socket = try rivulet_net.UdpSession.bind(
            io,
            .{ .ip4 = .loopback(0) },
            .{ .high = 0x5455_524e, .low = 0x20 },
            .{},
        );
        errdefer socket.close(io);
        return .{
            .allocator = allocator,
            .io = io,
            .socket = socket,
            .key = webrtc_turn.deriveLongTermCredentialKey(
                "user",
                "realm",
                "pass",
            ),
            .relayed = .{
                .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
                .port = 49_152,
            },
        };
    }

    fn deinit(self: *TurnLoopbackServer) void {
        self.channel_bindings.deinit(self.allocator);
        self.socket.close(self.io);
        self.* = undefined;
    }

    fn localAddress(self: *const TurnLoopbackServer) rivulet_net.Address {
        return self.socket.localAddress();
    }

    fn endpoint(self: *const TurnLoopbackServer) webrtc_stun.Endpoint {
        const address = self.socket.localAddress();
        return stunEndpointFromAddress(address, address.getPort()) orelse unreachable;
    }

    fn respondAllocate(self: *TurnLoopbackServer) !void {
        var received = try self.socket.receive(
            self.io,
            self.allocator,
            65_535,
        );
        defer received.packet.release();
        const message = try webrtc_stun.parseExact(received.packet.bytes());
        try std.testing.expectEqual(webrtc_stun.Method.allocate, message.method);
        try message.validateMessageIntegrity(&self.key);
        self.client_address = received.source;
        const reply = try buildTurnLoopbackAllocateSuccess(
            self.allocator,
            message.transaction_id,
            &self.key,
            self.relayed,
            600,
        );
        defer self.allocator.free(reply);
        try self.socket.send(self.io, received.source, reply);
    }

    fn processOne(self: *TurnLoopbackServer) !?TurnLoopbackOutbound {
        var received = try self.socket.receive(
            self.io,
            self.allocator,
            65_535,
        );
        defer received.packet.release();
        const bytes = received.packet.bytes();
        if (bytes.len != 0 and (bytes[0] & 0xC0) == 0x40) {
            const channel_data = try webrtc_turn.parseChannelDataExact(bytes);
            const peer = self.peerForChannel(channel_data.channel) orelse
                return error.ChannelNotBound;
            const payload = try self.allocator.dupe(u8, channel_data.data);
            return .{
                .peer = peer,
                .payload = payload,
                .channel = channel_data.channel,
            };
        }
        const message = try webrtc_stun.parseExact(bytes);
        switch (message.method) {
            .create_permission => {
                try message.validateMessageIntegrity(&self.key);
                const reply = try buildTurnLoopbackSimpleSuccess(
                    self.allocator,
                    message.transaction_id,
                    .create_permission,
                    &self.key,
                );
                defer self.allocator.free(reply);
                try self.socket.send(self.io, received.source, reply);
                return null;
            },
            .channel_bind => {
                try message.validateMessageIntegrity(&self.key);
                const channel_attribute = (try message.find(
                    webrtc_turn.attribute_channel_number,
                )) orelse return error.MissingAttribute;
                const channel = try webrtc_turn.parseChannelNumber(
                    channel_attribute.value,
                );
                const peer_attribute = (try message.find(
                    webrtc_turn.attribute_xor_peer_address,
                )) orelse return error.MissingAttribute;
                const peer = try webrtc_turn.parseXorPeerAddress(
                    peer_attribute.value,
                    message.transaction_id,
                );
                try self.recordChannelBinding(channel, peer);
                const reply = try buildTurnLoopbackSimpleSuccess(
                    self.allocator,
                    message.transaction_id,
                    .channel_bind,
                    &self.key,
                );
                defer self.allocator.free(reply);
                try self.socket.send(self.io, received.source, reply);
                return null;
            },
            .send => {
                const peer_attribute =
                    (try message.find(webrtc_turn.attribute_xor_peer_address)) orelse
                    return error.MissingAttribute;
                const data_attribute =
                    (try message.find(webrtc_turn.attribute_data)) orelse
                    return error.MissingAttribute;
                const peer = try webrtc_turn.parseXorPeerAddress(
                    peer_attribute.value,
                    message.transaction_id,
                );
                const payload = try self.allocator.dupe(u8, data_attribute.value);
                return .{ .peer = peer, .payload = payload };
            },
            else => return error.UnexpectedMessage,
        }
    }

    fn nextOutbound(self: *TurnLoopbackServer) !TurnLoopbackOutbound {
        while (true) {
            if (try self.processOne()) |outbound| return outbound;
        }
    }

    fn deliver(
        self: *TurnLoopbackServer,
        peer: webrtc_stun.Endpoint,
        payload: []const u8,
    ) !void {
        const client_address = self.client_address orelse
            return error.PeerNotEstablished;
        if (self.channelForPeer(peer)) |channel| {
            const wire = try webrtc_turn.encodeChannelData(
                self.allocator,
                channel,
                payload,
            );
            defer self.allocator.free(wire);
            try self.socket.send(self.io, client_address, wire);
            return;
        }
        var transaction: [webrtc_stun.transaction_id_length]u8 = @splat(0);
        transaction[0] = 0x80;
        transaction[transaction.len - 1] = self.next_indication;
        self.next_indication +%= 1;
        const wire = try buildTurnLoopbackDataIndication(
            self.allocator,
            transaction,
            peer,
            payload,
            &self.key,
        );
        defer self.allocator.free(wire);
        try self.socket.send(self.io, client_address, wire);
    }

    fn channelForPeer(
        self: *const TurnLoopbackServer,
        peer: webrtc_stun.Endpoint,
    ) ?u16 {
        for (self.channel_bindings.items) |binding| {
            if (turnLoopbackEndpointsEqual(binding.peer, peer)) {
                return binding.channel;
            }
        }
        return null;
    }

    fn peerForChannel(
        self: *const TurnLoopbackServer,
        channel: u16,
    ) ?webrtc_stun.Endpoint {
        for (self.channel_bindings.items) |binding| {
            if (binding.channel == channel) return binding.peer;
        }
        return null;
    }

    fn recordChannelBinding(
        self: *TurnLoopbackServer,
        channel: u16,
        peer: webrtc_stun.Endpoint,
    ) !void {
        for (self.channel_bindings.items) |*binding| {
            if (binding.channel == channel) {
                binding.peer = peer;
                return;
            }
        }
        try self.channel_bindings.append(self.allocator, .{
            .channel = channel,
            .peer = peer,
        });
    }
};

fn turnLoopbackEndpointsEqual(
    left: webrtc_stun.Endpoint,
    right: webrtc_stun.Endpoint,
) bool {
    return left.port == right.port and left.address.eql(right.address);
}

fn buildTurnLoopbackAllocateSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [webrtc_stun.transaction_id_length]u8,
    key: []const u8,
    relayed: webrtc_stun.Endpoint,
    lifetime: u32,
) ![]u8 {
    var builder = try webrtc_stun.Builder.init(
        allocator,
        .success_response,
        .allocate,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(
        webrtc_turn.attribute_xor_relayed_address,
        relayed,
    );
    const lifetime_value = webrtc_turn.encodeLifetime(lifetime);
    try builder.addAttribute(webrtc_turn.attribute_lifetime, &lifetime_value);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildTurnLoopbackSimpleSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [webrtc_stun.transaction_id_length]u8,
    method: webrtc_stun.Method,
    key: []const u8,
) ![]u8 {
    var builder = try webrtc_stun.Builder.init(
        allocator,
        .success_response,
        method,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildTurnLoopbackDataIndication(
    allocator: std.mem.Allocator,
    transaction_id: [webrtc_stun.transaction_id_length]u8,
    peer: webrtc_stun.Endpoint,
    payload: []const u8,
    key: []const u8,
) ![]u8 {
    var builder = try webrtc_stun.Builder.init(
        allocator,
        .indication,
        .data,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(webrtc_turn.attribute_xor_peer_address, peer);
    try builder.addAttribute(webrtc_turn.attribute_data, payload);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn pumpTurnLoopback(
    allocator: std.mem.Allocator,
    turn_runtime: *TurnRuntime,
    webrtc_runtime: *WebRtcRuntime,
    now_us: u64,
) !void {
    const received_optional = try turn_runtime.receiveAndDispatch(now_us);
    if (received_optional) |received_value| {
        var received = received_value;
        defer received.deinit(allocator);
        try webrtc_runtime.dispatchRelayedData(
            &received,
            now_us,
            now_us * std.time.ns_per_us,
        );
    }
}

test "configured WebRTC runtime relays ICE DTLS and SRTP over TURN" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var event_random = std.Random.DefaultPrng.init(7701);
    var events = rivulet_observability.EventBus.init(
        allocator,
        32,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(7702);
    var registry = rivulet_server.Registry.init(
        allocator,
        4,
        4,
        4,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = rivulet_media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "webrtc-turn-relay",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = registry.streamByKey(&stream_key).?.id;

    var turn_server = try TurnLoopbackServer.init(allocator, io);
    defer turn_server.deinit();
    var turn_server_text_buffer: [64]u8 = undefined;
    const turn_server_text = try std.fmt.bufPrint(
        &turn_server_text_buffer,
        "{f}",
        .{turn_server.localAddress()},
    );
    var turn_random = std.Random.DefaultPrng.init(7703);
    var turn_runtime: TurnRuntime = undefined;
    try turn_runtime.init(allocator, io, .{
        .enabled = true,
        .server = turn_server_text,
        .bind = "127.0.0.1:0",
        .username = "user",
        .password = "pass",
        .realm = "realm",
        .nonce = "nonce",
        .requested_lifetime_seconds = 600,
        .initial_retry_ms = 100,
        .maximum_retry_ms = 200,
        .maximum_retransmits = 2,
    }, turn_random.random());
    defer turn_runtime.deinit();
    try turn_runtime.start(1_000_000);
    try turn_server.respondAllocate();
    _ = try turn_runtime.receiveAndDispatch(1_100_000);
    try std.testing.expect(turn_runtime.allocationActive());

    const runtime = try allocator.create(WebRtcRuntime);
    runtime.init(
        allocator,
        io,
        &registry,
        .{},
        .{
            .enabled = true,
            .listen = "127.0.0.1:0",
            .maximum_sessions = 2,
            .receive_batch_max = 4,
            .peer_timeout_ms = 10_000,
            .certificate_der_hex = webrtc_runtime_test_certificate_hex,
            .private_key_hex = webrtc_runtime_test_private_key_hex,
        },
    ) catch |err| {
        allocator.destroy(runtime);
        return err;
    };
    defer {
        runtime.deinit();
        allocator.destroy(runtime);
    }
    try runtime.setTurnClient(&turn_runtime.client);
    try std.testing.expectEqual(@as(usize, 2), runtime.candidate_count);
    try std.testing.expectEqual(
        rivulet_crypto_transport.webrtc_sdp.CandidateType.relayed,
        runtime.candidates[1].type,
    );
    const relayed_endpoint = runtime.candidates[1].endpoint;
    try std.testing.expectEqual(turn_server.relayed.port, relayed_endpoint.port);
    try std.testing.expect(relayed_endpoint.address.eql(
        sdpAddressFromStun(turn_server.relayed.address),
    ));

    const observed_pipeline = try runtime.pipelines.acquire(stream_id);
    defer runtime.pipelines.release(stream_id) catch {};
    var observed_consumer_state = WebRtcRuntimeTestConsumer{};
    var observed_consumer = observed_consumer_state.consumer();
    try observed_pipeline.subscribe(&observed_consumer);

    var certificate_buffer: [1024]u8 = undefined;
    const certificate = std.fmt.hexToBytes(
        &certificate_buffer,
        webrtc_runtime_test_certificate_hex,
    ) catch return error.InvalidTestVector;
    const private_key = try webrtcRuntimeTestDecodeFixed(
        32,
        webrtc_runtime_test_private_key_hex,
    );
    var fingerprint: rivulet_crypto_transport.webrtc_sdp.Fingerprint = .{
        .bytes = undefined,
    };
    std.crypto.hash.sha2.Sha256.hash(
        certificate,
        &fingerprint.bytes,
        .{},
    );
    const suites = [_]u16{
        rivulet_crypto_transport.webrtc_dtls_handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
    };
    const profiles = [_]u16{
        rivulet_crypto_transport.webrtc_dtls_handshake.srtp_profile_aes_128_gcm,
    };
    const tracks = [_]rivulet_media.Track{
        rivulet_media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]rivulet_crypto_transport.webrtc_rtp.Binding{
        .{
            .track_id = 1,
            .payload_type = 96,
            .clock_rate = 90_000,
            .codec = .h264,
        },
    };

    const client_ufrag = "client+turn/ufrag";
    const client_password = "clientturnpassword";
    const offer = try buildWebRtcRuntimeTestOffer(
        allocator,
        fingerprint,
        client_ufrag,
        client_password,
        "sendonly",
    );
    defer allocator.free(offer);
    var resource = try runtime.signaling.handleOffer(
        allocator,
        stream_id,
        .publish,
        offer,
        2_000_000,
    );
    defer resource.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(
        u8,
        resource.answer,
        "typ relay generation 0\r\n",
    ) != null);
    var answer = try rivulet_crypto_transport.webrtc_sdp.parseOffer(
        resource.answer,
        allocator,
    );
    defer answer.deinit(allocator);

    var client_pipeline = rivulet_media.Pipeline.init(allocator, 8);
    defer client_pipeline.deinit();
    const server_offer = try buildWebRtcRuntimeTestOffer(
        allocator,
        runtime.fingerprint,
        answer.ice_ufrag,
        answer.ice_password,
        "sendrecv",
    );
    defer allocator.free(server_offer);
    var client_random = std.Random.DefaultPrng.init(7704);
    var client = try rivulet_crypto_transport.webrtc_dtls_transport.WebRtcDtlsTransport.init(
        allocator,
        client_random.random(),
        .{
            .media = .{
                .role = .play,
                .signaling = .{
                    .local_ice_ufrag = client_ufrag,
                    .local_ice_password = client_password,
                    .local_fingerprint = fingerprint,
                    .session_name = "Rivulet TURN Relay Client",
                },
                .ice = .{
                    .local_ufrag = client_ufrag,
                    .local_password = client_password,
                },
                .remote_fingerprint = runtime.fingerprint,
                .producer = &client_pipeline,
                .tracks = &tracks,
                .bindings = &bindings,
            },
            .dtls = .{
                .role = .client,
                .local_random = webrtcRuntimeTestSequence(
                    0x20,
                    rivulet_crypto_transport.webrtc_dtls_handshake.random_length,
                ),
                .ephemeral_seed = webrtcRuntimeTestSequence(0x60, 32),
                .cookie_secret = webrtcRuntimeTestSequence(
                    0x90,
                    rivulet_crypto_transport.webrtc_dtls_hello.cookie_length,
                ),
                .cipher_suites = &suites,
                .srtp_profiles = &profiles,
                .local_certificate_der = certificate,
                .local_private_key = private_key,
                .expected_peer_fingerprint = rivulet_crypto_transport.webrtc_dtls_srtp
                    .fromSdpFingerprint(runtime.fingerprint),
                .peer_context = "rivulet_turn.client",
                .now_unix_seconds = 1_800_000_000,
            },
        },
    );
    defer client.deinit();
    var client_answer = try client.handleOffer(allocator, server_offer);
    defer client_answer.deinit(allocator);

    const client_username = try allocator.print(
        "{s}:{s}",
        .{ client_ufrag, answer.ice_ufrag },
    );
    defer allocator.free(client_username);
    const client_binding_wire = try buildWebRtcRuntimeTestBindingRequest(
        allocator,
        webrtcRuntimeTestTransaction(1),
        client_username,
        client_password,
        true,
    );
    defer allocator.free(client_binding_wire);
    var client_binding = try client.handleBindingRequest(
        client_binding_wire,
        turn_server.relayed,
        1_200,
    );
    defer client_binding.deinit(allocator);
    try std.testing.expect(client_binding.nominated);

    const server_username = try allocator.print(
        "{s}:{s}",
        .{ answer.ice_ufrag, client_ufrag },
    );
    defer allocator.free(server_username);
    const server_binding_wire = try buildWebRtcRuntimeTestBindingRequest(
        allocator,
        webrtcRuntimeTestTransaction(2),
        server_username,
        answer.ice_password,
        true,
    );
    defer allocator.free(server_binding_wire);
    const remote_peer: webrtc_stun.Endpoint = .{
        .address = .{ .ipv4 = .{ 198, 51, 100, 7 } },
        .port = 50_000,
    };

    try turn_server.deliver(remote_peer, server_binding_wire);
    try pumpTurnLoopback(allocator, &turn_runtime, runtime, 2_100_000);
    try std.testing.expect((try turn_server.processOne()) == null);
    try pumpTurnLoopback(allocator, &turn_runtime, runtime, 2_200_000);
    try turn_server.deliver(remote_peer, server_binding_wire);
    try pumpTurnLoopback(allocator, &turn_runtime, runtime, 2_300_000);
    var binding_outbound = try turn_server.nextOutbound();
    defer binding_outbound.deinit(allocator);
    const binding_response = try webrtc_stun.parseExact(
        binding_outbound.payload,
    );
    try std.testing.expectEqual(
        webrtc_stun.MessageClass.success_response,
        binding_response.class,
    );
    try std.testing.expect(binding_outbound.channel == null);
    try pumpTurnLoopback(allocator, &turn_runtime, runtime, 2_350_000);
    try std.testing.expectEqual(
        @as(usize, 1),
        turn_server.channel_bindings.items.len,
    );

    var client_start = try client.startDtls();
    defer client_start.deinit(allocator);
    try turn_server.deliver(remote_peer, client_start.datagram.?);
    try pumpTurnLoopback(allocator, &turn_runtime, runtime, 2_400_000);
    try std.testing.expect(turn_runtime.client.channel_data_received > 0);
    var hvr_outbound = try turn_server.nextOutbound();
    defer hvr_outbound.deinit(allocator);
    try std.testing.expect(hvr_outbound.channel != null);
    var client_hvr = try client.handleDatagram(
        hvr_outbound.payload,
        2_400_100,
    );
    defer client_hvr.deinit(allocator);
    try std.testing.expect(client_hvr == .dtls);
    try turn_server.deliver(remote_peer, client_hvr.dtls.datagram.?);
    try pumpTurnLoopback(allocator, &turn_runtime, runtime, 2_400_200);
    var server_flight_outbound = try turn_server.nextOutbound();
    defer server_flight_outbound.deinit(allocator);
    try std.testing.expect(server_flight_outbound.channel != null);
    var client_flight = try client.handleDatagram(
        server_flight_outbound.payload,
        2_400_300,
    );
    defer client_flight.deinit(allocator);
    try std.testing.expect(client_flight == .dtls);
    try turn_server.deliver(remote_peer, client_flight.dtls.datagram.?);
    try pumpTurnLoopback(allocator, &turn_runtime, runtime, 2_400_400);
    var server_final_outbound = try turn_server.nextOutbound();
    defer server_final_outbound.deinit(allocator);
    try std.testing.expect(server_final_outbound.channel != null);
    var client_done = try client.handleDatagram(
        server_final_outbound.payload,
        2_400_500,
    );
    defer client_done.deinit(allocator);
    try std.testing.expect(client_done == .dtls);
    try std.testing.expect(client_done.dtls.completed);
    try std.testing.expect(client.dtlsEstablished());

    const client_rtp = try client.mediaSession().protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = true,
            .payload_type = 96,
            .sequence = 1,
            .timestamp = 90_000,
            .ssrc = 0x1234_5678,
            .payload = &.{ 0x65, 0xaa, 0xbb },
        },
    );
    defer allocator.free(client_rtp);
    try turn_server.deliver(remote_peer, client_rtp);
    try pumpTurnLoopback(allocator, &turn_runtime, runtime, 2_500_000);
    try std.testing.expectEqual(@as(usize, 1), observed_consumer_state.frames);
    try std.testing.expect(observed_consumer_state.last_keyframe);

    const remote_address = addressFromStunEndpoint(remote_peer);
    const server_session = runtime.listener.sessionForAddress(remote_address) orelse
        return error.TestExpectedSession;
    const server_rtp = try server_session.protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = true,
            .payload_type = 96,
            .sequence = 2,
            .timestamp = 93_000,
            .ssrc = 0x1234_5678,
            .payload = "server relayed media",
        },
    );
    defer allocator.free(server_rtp);
    try runtime.listener.sendToPeer(remote_address, server_rtp, 2_600_000);
    var server_rtp_outbound = try turn_server.nextOutbound();
    defer server_rtp_outbound.deinit(allocator);
    try std.testing.expect(server_rtp_outbound.channel != null);
    var client_incoming = try client.handleDatagram(
        server_rtp_outbound.payload,
        2_600_100,
    );
    defer client_incoming.deinit(allocator);
    try std.testing.expect(client_incoming == .media);
    try std.testing.expectEqual(
        rivulet_crypto_transport.webrtc_session.IncomingOutcome.rtp_published,
        client_incoming.media,
    );

    try std.testing.expect(try runtime.listener.closeSession(
        resource.resource_id,
        2_700_000,
    ));
}

test "configured WebRTC runtime accepts WHIP offer and registers pending session" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var event_random = std.Random.DefaultPrng.init(7401);
    var events = rivulet_observability.EventBus.init(
        allocator,
        16,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(7402);
    var registry = rivulet_server.Registry.init(
        allocator,
        4,
        4,
        4,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = rivulet_media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "webrtc-cli",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = registry.streamByKey(&stream_key).?.id;

    const runtime = try allocator.create(WebRtcRuntime);
    runtime.init(
        allocator,
        io,
        &registry,
        .{},
        .{
            .enabled = true,
            .listen = "127.0.0.1:0",
            .maximum_sessions = 2,
            .data_channel_enabled = true,
            .data_channel_sctp_port = 5001,
            .data_channel_max_message_size = 65_536,
            .data_channel_maximum_channels = 8,
            .data_channel_retransmission_timeout_ms = 250,
            .data_channel_maximum_retransmits = 3,
            .receive_batch_max = 4,
            .peer_timeout_ms = 1_000,
            .certificate_der_hex = webrtc_runtime_test_certificate_hex,
            .private_key_hex = webrtc_runtime_test_private_key_hex,
        },
    ) catch |err| {
        allocator.destroy(runtime);
        return err;
    };
    defer {
        runtime.deinit();
        allocator.destroy(runtime);
    }
    const dummy_turn_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5455_524e, .low = 2 },
        .{},
    );
    var dummy_turn_random = std.Random.DefaultPrng.init(0x5455524e);
    var dummy_turn = try rivulet_server.TurnUdpClient.init(
        allocator,
        io,
        dummy_turn_socket,
        dummy_turn_random.random(),
        .{
            .server = .{
                .address = .{ .ipv4 = .{ 127, 0, 0, 1 } },
                .port = 3478,
            },
            .username = "user",
            .password = "pass",
        },
    );
    defer dummy_turn.deinit();
    dummy_turn.turn.state = .allocated;
    dummy_turn.turn.allocation = .{
        .relayed_address = .{
            .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
            .port = 49_152,
        },
        .additional_relayed_address = .{
            .address = .{ .ipv6 = .{
                0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
            } },
            .port = 49_153,
        },
        .lifetime_seconds = 600,
        .expires_at_us = 1_000_000_000,
    };
    try runtime.setTurnClient(&dummy_turn);
    try std.testing.expectEqual(@as(usize, 3), runtime.candidate_count);
    try std.testing.expectEqual(
        rivulet_crypto_transport.webrtc_sdp.CandidateType.relayed,
        runtime.candidates[1].type,
    );
    try std.testing.expectEqual(
        rivulet_crypto_transport.webrtc_sdp.CandidateType.relayed,
        runtime.candidates[2].type,
    );
    try std.testing.expect(runtime.handler.data_channel_enabled);
    try std.testing.expectEqual(@as(u16, 5001), runtime.handler.data_channel_sctp_port);
    try std.testing.expectEqual(
        @as(u32, 65_536),
        runtime.handler.data_channel_max_message_size,
    );
    try std.testing.expectEqual(@as(usize, 8), runtime.handler.data_channel_maximum_channels);
    try std.testing.expectEqual(
        @as(u64, 250),
        runtime.handler.data_channel_retransmission_timeout_ms,
    );
    try std.testing.expectEqual(@as(u8, 3), runtime.handler.data_channel_maximum_retransmits);

    const offer =
        "v=0\r\n" ++
        "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
        "s=WebRTC\r\n" ++
        "t=0 0\r\n" ++
        "a=ice-ufrag:remoteufrag\r\n" ++
        "a=ice-pwd:remoteicepassword\r\n" ++
        "a=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\n" ++
        "a=setup:actpass\r\n" ++
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=mid:0\r\n" ++
        "a=sendrecv\r\n" ++
        "a=rtcp-mux\r\n" ++
        "a=rtpmap:96 H264/90000\r\n";
    var result = try runtime.signaling.handleOffer(
        allocator,
        stream_id,
        .publish,
        offer,
        100,
    );
    defer result.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(
        u8,
        result.answer,
        "a=candidate:rivulet 1 udp 1000000 127.0.0.1 ",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        result.answer,
        " typ host generation 0\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        result.answer,
        "a=end-of-candidates\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        result.answer,
        "a=candidate:rivulet-relay 1 udp 500000 192.0.2.10 49152 typ relay generation 0\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        result.answer,
        "a=candidate:rivulet-relay-6 1 udp 400000 " ++
            "2001:0db8:0000:0000:0000:0000:0000:0010 49153 typ relay " ++
            "generation 0\r\n",
    ) != null);
    try std.testing.expectEqual(@as(usize, 1), runtime.listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 1), registry.sessionCount());
    try std.testing.expect(runtime.listener.hasResource(result.resource_id));
    try std.testing.expect(try runtime.listener.closeSession(result.resource_id, 200));
    try std.testing.expectEqual(@as(usize, 0), runtime.listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());

    const browser_offer =
        "v=0\r\n" ++
        "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
        "s=WebRTC\r\n" ++
        "t=0 0\r\n" ++
        "m=video 9 UDP/TLS/RTP/SAVPF 96 97 102\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=ice-ufrag:remoteufrag\r\n" ++
        "a=ice-pwd:remoteicepassword\r\n" ++
        "a=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\n" ++
        "a=setup:actpass\r\n" ++
        "a=mid:0\r\n" ++
        "a=sendrecv\r\n" ++
        "a=rtcp-mux\r\n" ++
        "a=rtpmap:96 VP8/90000\r\n" ++
        "a=rtpmap:97 VP9/90000\r\n" ++
        "a=rtpmap:102 H264/90000\r\n" ++
        "a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1\r\n";
    var browser_result = try runtime.signaling.handleOffer(
        allocator,
        stream_id,
        .publish,
        browser_offer,
        250,
    );
    defer browser_result.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(
        u8,
        browser_result.answer,
        "m=video 9 UDP/TLS/RTP/SAVPF 102\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        browser_result.answer,
        "a=rtpmap:102 H264/90000\r\n",
    ) != null);
    try std.testing.expect(try runtime.listener.closeSession(
        browser_result.resource_id,
        275,
    ));

    const data_channel_offer =
        "v=0\r\n" ++
        "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
        "s=WebRTC DataChannel\r\n" ++
        "t=0 0\r\n" ++
        "a=ice-ufrag:remoteufrag\r\n" ++
        "a=ice-pwd:remoteicepassword\r\n" ++
        "a=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\n" ++
        "a=setup:actpass\r\n" ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=mid:data-0\r\n" ++
        "a=sctp-port:5000\r\n" ++
        "a=max-message-size:262144\r\n";
    var data_channel_result = try runtime.signaling.handleOffer(
        allocator,
        stream_id,
        .publish,
        data_channel_offer,
        300,
    );
    defer data_channel_result.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(
        u8,
        data_channel_result.answer,
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        data_channel_result.answer,
        "a=sctp-port:5001\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        data_channel_result.answer,
        "a=max-message-size:65536\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, data_channel_result.answer, "m=video") == null);
    var data_channel_answer = try rivulet_crypto_transport.webrtc_sdp.parseOffer(
        data_channel_result.answer,
        allocator,
    );
    defer data_channel_answer.deinit(allocator);
    var data_channel_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5752_5503, .low = 3 },
        .{},
    );
    defer data_channel_socket.close(io);
    const data_channel_username = try allocator.print(
        "{s}:remoteufrag",
        .{data_channel_answer.ice_ufrag},
    );
    defer allocator.free(data_channel_username);
    const data_channel_binding_wire = try buildWebRtcRuntimeTestBindingRequest(
        allocator,
        webrtcRuntimeTestTransaction(5),
        data_channel_username,
        data_channel_answer.ice_password,
        true,
    );
    defer allocator.free(data_channel_binding_wire);
    try data_channel_socket.send(
        io,
        runtime.listener.localAddress(),
        data_channel_binding_wire,
    );
    _ = try runtime.listener.receiveAndDispatch(
        3_000_000,
        3_000_000 * std.time.ns_per_us,
    );
    var data_channel_stun_response = try data_channel_socket.receive(
        io,
        allocator,
        65_535,
    );
    defer data_channel_stun_response.packet.release();
    const data_channel_session = runtime.listener.sessionForAddress(
        data_channel_socket.localAddress(),
    ) orelse return error.TestExpectedDataChannelSession;
    try std.testing.expect(data_channel_session.dataChannelNegotiated());
    try std.testing.expect(
        data_channel_session.dtlsTransport().?.dataChannelStats() != null,
    );
    var runtime_metrics = rivulet_observability.MetricRegistry.init(allocator);
    defer runtime_metrics.deinit();
    publishWebRtcMetrics(runtime, &runtime_metrics);
    try std.testing.expectEqual(
        @as(f64, 1),
        runtime_metrics.value("rivulet_webrtc_sessions").?,
    );
    try std.testing.expectEqual(
        @as(f64, 0),
        runtime_metrics.value(
            "rivulet_webrtc_data_channel_datagrams_received_total",
        ).?,
    );
    try std.testing.expect(
        runtime_metrics.value(
            "rivulet_webrtc_data_channel_datagrams_sent_total",
        ) != null,
    );
    try std.testing.expect(
        runtime_metrics.value(
            "rivulet_webrtc_data_channel_messages_received_total",
        ) != null,
    );
    try std.testing.expect(
        runtime_metrics.value(
            "rivulet_webrtc_data_channel_messages_dropped_total",
        ) != null,
    );
    try std.testing.expect(
        runtime_metrics.value(
            "rivulet_webrtc_data_channel_retransmissions_total",
        ) != null,
    );
    try std.testing.expect(try runtime.listener.closeSession(
        data_channel_result.resource_id,
        3_000_100,
    ));

    {
        const wildcard_runtime = try allocator.create(WebRtcRuntime);
        errdefer allocator.destroy(wildcard_runtime);
        try wildcard_runtime.init(
            allocator,
            io,
            &registry,
            .{},
            .{
                .enabled = true,
                .listen = "0.0.0.0:0",
                .candidate_address = "127.0.0.1",
                .candidate_port = 50_000,
                .maximum_sessions = 2,
                .certificate_der_hex = webrtc_runtime_test_certificate_hex,
                .private_key_hex = webrtc_runtime_test_private_key_hex,
            },
        );
        defer {
            wildcard_runtime.deinit();
            allocator.destroy(wildcard_runtime);
        }
        var wildcard_result = try wildcard_runtime.signaling.handleOffer(
            allocator,
            stream_id,
            .publish,
            offer,
            300,
        );
        defer wildcard_result.deinit(allocator);
        try std.testing.expect(std.mem.indexOf(
            u8,
            wildcard_result.answer,
            "a=candidate:rivulet 1 udp 1000000 127.0.0.1 50000 typ host generation 0\r\n",
        ) != null);
        try std.testing.expect(try wildcard_runtime.listener.closeSession(
            wildcard_result.resource_id,
            400,
        ));
    }
}

fn webrtcRuntimeTestSequence(start: u8, comptime length: usize) [length]u8 {
    var output: [length]u8 = undefined;
    for (&output, 0..) |*byte, index| {
        byte.* = start +% @as(u8, @intCast(index));
    }
    return output;
}

fn webrtcRuntimeTestDecodeFixed(comptime length: usize, hex: []const u8) ![length]u8 {
    var buffer: [length]u8 = undefined;
    const decoded = std.fmt.hexToBytes(&buffer, hex) catch return error.InvalidTestVector;
    if (decoded.len != length) return error.InvalidTestVector;
    return buffer;
}

fn webrtcRuntimeTestTransaction(
    value: u8,
) [rivulet_crypto_transport.webrtc_stun.transaction_id_length]u8 {
    var transaction: [rivulet_crypto_transport.webrtc_stun.transaction_id_length]u8 = @splat(value);
    transaction[0] = value;
    transaction[transaction.len - 1] = value +% 1;
    return transaction;
}

fn buildWebRtcRuntimeTestOffer(
    allocator: std.mem.Allocator,
    fingerprint: rivulet_crypto_transport.webrtc_sdp.Fingerprint,
    ufrag: []const u8,
    password: []const u8,
    direction: []const u8,
) ![]u8 {
    const fingerprint_text = try fingerprint.format(allocator);
    defer allocator.free(fingerprint_text);
    return allocator.print(
        "v=0\r\n" ++
            "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
            "s=Rivulet WebRTC Test\r\n" ++
            "t=0 0\r\n" ++
            "a=ice-ufrag:{s}\r\n" ++
            "a=ice-pwd:{s}\r\n" ++
            "a=fingerprint:sha-256 {s}\r\n" ++
            "a=setup:actpass\r\n" ++
            "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
            "c=IN IP4 0.0.0.0\r\n" ++
            "a=mid:0\r\n" ++
            "a={s}\r\n" ++
            "a=rtcp-mux\r\n" ++
            "a=rtpmap:96 H264/90000\r\n" ++
            "a=fmtp:96 level-asymmetry-allowed=1;packetization-mode=1\r\n",
        .{ ufrag, password, fingerprint_text, direction },
    );
}

fn buildWebRtcRuntimeTestBindingRequest(
    allocator: std.mem.Allocator,
    transaction_id: [rivulet_crypto_transport.webrtc_stun.transaction_id_length]u8,
    username: []const u8,
    password: []const u8,
    use_candidate: bool,
) ![]u8 {
    const stun = rivulet_crypto_transport.webrtc_stun;
    var builder = try stun.Builder.init(allocator, .request, .binding, transaction_id);
    defer builder.deinit();
    try builder.addText(stun.attribute_username, username);
    var priority: [4]u8 = undefined;
    std.mem.writeInt(u32, &priority, 1_234_567, .big);
    try builder.addAttribute(stun.attribute_priority, &priority);
    var tie_breaker: [8]u8 = undefined;
    std.mem.writeInt(u64, &tie_breaker, 0x1234_5678_9abc_def0, .big);
    try builder.addAttribute(stun.attribute_ice_controlling, &tie_breaker);
    if (use_candidate) try builder.addAttribute(stun.attribute_use_candidate, &.{});
    try builder.addText(stun.attribute_software, "Rivulet Test");
    try builder.addMessageIntegrity(password);
    try builder.addFingerprint();
    return builder.finish();
}

fn completeWebRtcRuntimeTestDtlsHandshake(
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: *rivulet_net.UdpSession,
    listener: *rivulet_server.WebRtcUdpListener,
    listener_address: rivulet_net.Address,
    client: *rivulet_crypto_transport.webrtc_dtls_transport.WebRtcDtlsTransport,
    base_us: u64,
) !void {
    var client_start = try client.startDtls();
    defer client_start.deinit(allocator);
    const client_hello = client_start.datagram orelse return error.TestExpectedDatagram;
    try socket.send(io, listener_address, client_hello);
    _ = try listener.receiveAndDispatch(
        base_us,
        base_us * std.time.ns_per_us,
    );

    var hvr = try socket.receive(io, allocator, 65_535);
    defer hvr.packet.release();
    var second_hello = try client.handleDatagram(
        hvr.packet.bytes(),
        base_us + 100,
    );
    defer second_hello.deinit(allocator);
    try std.testing.expect(second_hello == .dtls);
    try socket.send(io, listener_address, second_hello.dtls.datagram.?);
    _ = try listener.receiveAndDispatch(
        base_us + 200,
        (base_us + 200) * std.time.ns_per_us,
    );

    var server_flight = try socket.receive(io, allocator, 65_535);
    defer server_flight.packet.release();
    var client_flight = try client.handleDatagram(
        server_flight.packet.bytes(),
        base_us + 300,
    );
    defer client_flight.deinit(allocator);
    try std.testing.expect(client_flight == .dtls);
    try socket.send(io, listener_address, client_flight.dtls.datagram.?);
    _ = try listener.receiveAndDispatch(
        base_us + 400,
        (base_us + 400) * std.time.ns_per_us,
    );

    var server_finished = try socket.receive(io, allocator, 65_535);
    defer server_finished.packet.release();
    var done = try client.handleDatagram(
        server_finished.packet.bytes(),
        base_us + 500,
    );
    defer done.deinit(allocator);
    try std.testing.expect(done == .dtls);
    try std.testing.expect(done.dtls.completed);
    try std.testing.expect(client.dtlsEstablished());
}

const WebRtcRuntimeTestConsumer = struct {
    frames: usize = 0,
    last_keyframe: bool = false,
    last_len: usize = 0,
    last: [64]u8 = undefined,

    fn consumer(self: *WebRtcRuntimeTestConsumer) rivulet_media.Consumer {
        return .{
            .id = 1,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = acceptsTrack,
                .onFrame = onFrame,
            },
        };
    }

    fn acceptsTrack(_: *anyopaque, track: *const rivulet_media.Track) bool {
        return track.id == 1;
    }

    fn onFrame(pointer: *anyopaque, frame: *const rivulet_media.Frame) rivulet_core.Error!void {
        const self: *WebRtcRuntimeTestConsumer = @ptrCast(@alignCast(pointer));
        self.frames += 1;
        self.last_keyframe = frame.flags.keyframe;
        self.last_len = @min(frame.bytes().len, self.last.len);
        @memcpy(self.last[0..self.last_len], frame.bytes()[0..self.last_len]);
    }
};

test "configured WebRTC runtime loops WHIP H264 media to WHEP subscriber" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var event_random = std.Random.DefaultPrng.init(7601);
    var events = rivulet_observability.EventBus.init(
        allocator,
        32,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(7602);
    var registry = rivulet_server.Registry.init(
        allocator,
        8,
        8,
        8,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = rivulet_media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "webrtc-loopback",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = registry.streamByKey(&stream_key).?.id;

    const runtime = try allocator.create(WebRtcRuntime);
    errdefer allocator.destroy(runtime);
    try runtime.init(
        allocator,
        io,
        &registry,
        .{},
        .{
            .enabled = true,
            .listen = "127.0.0.1:0",
            .maximum_sessions = 4,
            .receive_batch_max = 8,
            .peer_timeout_ms = 10_000,
            .certificate_der_hex = webrtc_runtime_test_certificate_hex,
            .private_key_hex = webrtc_runtime_test_private_key_hex,
        },
    );
    defer {
        runtime.deinit();
        allocator.destroy(runtime);
    }
    try std.testing.expectEqual(@as(usize, 1), runtime.candidate_count);
    const cache_stats = runtime.pipelines.cacheStats();
    try std.testing.expectEqual(webrtc_gop_cache_frames, cache_stats.maximum_gop_frames);
    try std.testing.expectEqual(webrtc_gop_cache_bytes, cache_stats.maximum_gop_bytes);
    const listener_port = runtime.candidates[0].endpoint.port;
    const listener_address: rivulet_net.Address = .{ .ip4 = .loopback(listener_port) };
    const listener_endpoint: rivulet_crypto_transport.webrtc_stun.Endpoint = .{
        .address = .{ .ipv4 = .{ 127, 0, 0, 1 } },
        .port = listener_port,
    };

    var certificate_buffer: [1024]u8 = undefined;
    const certificate = std.fmt.hexToBytes(
        &certificate_buffer,
        webrtc_runtime_test_certificate_hex,
    ) catch return error.InvalidTestVector;
    const private_key = try webrtcRuntimeTestDecodeFixed(
        32,
        webrtc_runtime_test_private_key_hex,
    );
    var fingerprint: rivulet_crypto_transport.webrtc_sdp.Fingerprint = .{
        .bytes = undefined,
    };
    std.crypto.hash.sha2.Sha256.hash(
        certificate,
        &fingerprint.bytes,
        .{},
    );
    try std.testing.expect(fingerprint.eql(runtime.fingerprint));

    const suites = [_]u16{
        rivulet_crypto_transport.webrtc_dtls_handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
    };
    const profiles = [_]u16{
        rivulet_crypto_transport.webrtc_dtls_handshake.srtp_profile_aes_128_gcm,
    };
    const tracks = [_]rivulet_media.Track{
        rivulet_media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]rivulet_crypto_transport.webrtc_rtp.Binding{
        .{
            .track_id = 1,
            .payload_type = 96,
            .clock_rate = 90_000,
            .codec = .h264,
        },
    };

    const pub_client_ufrag = "client+pub/ufrag";
    const pub_client_password = "clientpubpassword";
    const sub_client_ufrag = "client+sub/ufrag";
    const sub_client_password = "clientsubpassword";
    const pub_offer = try buildWebRtcRuntimeTestOffer(
        allocator,
        fingerprint,
        pub_client_ufrag,
        pub_client_password,
        "sendonly",
    );
    defer allocator.free(pub_offer);
    const sub_offer = try buildWebRtcRuntimeTestOffer(
        allocator,
        fingerprint,
        sub_client_ufrag,
        sub_client_password,
        "recvonly",
    );
    defer allocator.free(sub_offer);

    var pub_resource = try runtime.signaling.handleOffer(
        allocator,
        stream_id,
        .publish,
        pub_offer,
        1_000,
    );
    defer pub_resource.deinit(allocator);
    var sub_resource = try runtime.signaling.handleOffer(
        allocator,
        stream_id,
        .play,
        sub_offer,
        1_100,
    );
    defer sub_resource.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(u8, pub_resource.answer, "a=recvonly\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, sub_resource.answer, "a=sendonly\r\n") != null);
    try std.testing.expectEqual(@as(usize, 2), runtime.listener.pendingSessionCount());

    var pub_answer = try rivulet_crypto_transport.webrtc_sdp.parseOffer(
        pub_resource.answer,
        allocator,
    );
    defer pub_answer.deinit(allocator);
    var sub_answer = try rivulet_crypto_transport.webrtc_sdp.parseOffer(
        sub_resource.answer,
        allocator,
    );
    defer sub_answer.deinit(allocator);

    var pub_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5752_5501, .low = 1 },
        .{},
    );
    defer pub_socket.close(io);
    var sub_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5752_5502, .low = 2 },
        .{},
    );
    defer sub_socket.close(io);
    const pub_client_address = pub_socket.localAddress();
    const sub_client_address = sub_socket.localAddress();

    var pub_pipeline = rivulet_media.Pipeline.init(allocator, 8);
    defer pub_pipeline.deinit();
    var sub_pipeline = rivulet_media.Pipeline.init(allocator, 8);
    defer sub_pipeline.deinit();
    var sub_consumer_state: WebRtcRuntimeTestConsumer = .{};
    var sub_consumer = sub_consumer_state.consumer();
    try sub_pipeline.subscribe(&sub_consumer);

    const pub_server_offer = try buildWebRtcRuntimeTestOffer(
        allocator,
        runtime.fingerprint,
        pub_answer.ice_ufrag,
        pub_answer.ice_password,
        "sendrecv",
    );
    defer allocator.free(pub_server_offer);
    const sub_server_offer = try buildWebRtcRuntimeTestOffer(
        allocator,
        runtime.fingerprint,
        sub_answer.ice_ufrag,
        sub_answer.ice_password,
        "sendrecv",
    );
    defer allocator.free(sub_server_offer);

    var pub_client_random = std.Random.DefaultPrng.init(7603);
    var pub_client = try rivulet_crypto_transport.webrtc_dtls_transport.WebRtcDtlsTransport.init(
        allocator,
        pub_client_random.random(),
        .{
            .media = .{
                .role = .play,
                .signaling = .{
                    .local_ice_ufrag = pub_client_ufrag,
                    .local_ice_password = pub_client_password,
                    .local_fingerprint = fingerprint,
                    .session_name = "Rivulet Test Publisher",
                },
                .ice = .{
                    .local_ufrag = pub_client_ufrag,
                    .local_password = pub_client_password,
                },
                .remote_fingerprint = runtime.fingerprint,
                .producer = &pub_pipeline,
                .tracks = &tracks,
                .bindings = &bindings,
            },
            .dtls = .{
                .role = .client,
                .local_random = webrtcRuntimeTestSequence(
                    0x20,
                    rivulet_crypto_transport.webrtc_dtls_handshake.random_length,
                ),
                .ephemeral_seed = webrtcRuntimeTestSequence(0x60, 32),
                .cookie_secret = webrtcRuntimeTestSequence(
                    0x90,
                    rivulet_crypto_transport.webrtc_dtls_hello.cookie_length,
                ),
                .cipher_suites = &suites,
                .srtp_profiles = &profiles,
                .local_certificate_der = certificate,
                .local_private_key = private_key,
                .expected_peer_fingerprint = rivulet_crypto_transport.webrtc_dtls_srtp
                    .fromSdpFingerprint(runtime.fingerprint),
                .peer_context = "rivulet-pub-client",
                .now_unix_seconds = 1_800_000_000,
            },
        },
    );
    defer pub_client.deinit();
    var pub_client_answer = try pub_client.handleOffer(allocator, pub_server_offer);
    defer pub_client_answer.deinit(allocator);

    var sub_client_random = std.Random.DefaultPrng.init(7604);
    var sub_client = try rivulet_crypto_transport.webrtc_dtls_transport.WebRtcDtlsTransport.init(
        allocator,
        sub_client_random.random(),
        .{
            .media = .{
                .role = .play,
                .signaling = .{
                    .local_ice_ufrag = sub_client_ufrag,
                    .local_ice_password = sub_client_password,
                    .local_fingerprint = fingerprint,
                    .session_name = "Rivulet Test Subscriber",
                },
                .ice = .{
                    .local_ufrag = sub_client_ufrag,
                    .local_password = sub_client_password,
                },
                .remote_fingerprint = runtime.fingerprint,
                .producer = &sub_pipeline,
                .tracks = &tracks,
                .bindings = &bindings,
            },
            .dtls = .{
                .role = .client,
                .local_random = webrtcRuntimeTestSequence(
                    0x30,
                    rivulet_crypto_transport.webrtc_dtls_handshake.random_length,
                ),
                .ephemeral_seed = webrtcRuntimeTestSequence(0x70, 32),
                .cookie_secret = webrtcRuntimeTestSequence(
                    0xa0,
                    rivulet_crypto_transport.webrtc_dtls_hello.cookie_length,
                ),
                .cipher_suites = &suites,
                .srtp_profiles = &profiles,
                .local_certificate_der = certificate,
                .local_private_key = private_key,
                .expected_peer_fingerprint = rivulet_crypto_transport.webrtc_dtls_srtp
                    .fromSdpFingerprint(runtime.fingerprint),
                .peer_context = "rivulet-sub-client",
                .now_unix_seconds = 1_800_000_000,
            },
        },
    );
    defer sub_client.deinit();
    var sub_client_answer = try sub_client.handleOffer(allocator, sub_server_offer);
    defer sub_client_answer.deinit(allocator);

    const pub_client_username = try allocator.print(
        "{s}:{s}",
        .{ pub_client_ufrag, pub_answer.ice_ufrag },
    );
    defer allocator.free(pub_client_username);
    const pub_client_binding_wire = try buildWebRtcRuntimeTestBindingRequest(
        allocator,
        webrtcRuntimeTestTransaction(1),
        pub_client_username,
        pub_client_password,
        true,
    );
    defer allocator.free(pub_client_binding_wire);
    var pub_client_binding = try pub_client.handleBindingRequest(
        pub_client_binding_wire,
        listener_endpoint,
        1_200,
    );
    defer pub_client_binding.deinit(allocator);

    const sub_client_username = try allocator.print(
        "{s}:{s}",
        .{ sub_client_ufrag, sub_answer.ice_ufrag },
    );
    defer allocator.free(sub_client_username);
    const sub_client_binding_wire = try buildWebRtcRuntimeTestBindingRequest(
        allocator,
        webrtcRuntimeTestTransaction(2),
        sub_client_username,
        sub_client_password,
        true,
    );
    defer allocator.free(sub_client_binding_wire);
    var sub_client_binding = try sub_client.handleBindingRequest(
        sub_client_binding_wire,
        listener_endpoint,
        1_300,
    );
    defer sub_client_binding.deinit(allocator);

    const pub_server_username = try allocator.print(
        "{s}:{s}",
        .{ pub_answer.ice_ufrag, pub_client_ufrag },
    );
    defer allocator.free(pub_server_username);
    const pub_server_binding_wire = try buildWebRtcRuntimeTestBindingRequest(
        allocator,
        webrtcRuntimeTestTransaction(3),
        pub_server_username,
        pub_answer.ice_password,
        true,
    );
    defer allocator.free(pub_server_binding_wire);
    try pub_socket.send(io, listener_address, pub_server_binding_wire);
    _ = try runtime.listener.receiveAndDispatch(
        2_000_000,
        2_000_000 * std.time.ns_per_us,
    );
    var pub_stun_response = try pub_socket.receive(io, allocator, 65_535);
    defer pub_stun_response.packet.release();

    try completeWebRtcRuntimeTestDtlsHandshake(
        allocator,
        io,
        &pub_socket,
        &runtime.listener,
        listener_address,
        &pub_client,
        2_100_000,
    );

    const padding_rtp = try pub_client.mediaSession().protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = false,
            .payload_type = 96,
            .sequence = 40,
            .timestamp = 12_345,
            .ssrc = 0x1234_5678,
            .payload = &.{},
            .padding_bytes = 4,
        },
    );
    defer allocator.free(padding_rtp);
    try pub_socket.send(io, listener_address, padding_rtp);
    _ = try runtime.listener.receiveAndDispatch(
        2_200_000,
        2_200_000 * std.time.ns_per_us,
    );

    const keyframe_rtp = try pub_client.mediaSession().protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = true,
            .payload_type = 96,
            .sequence = 41,
            .timestamp = 90_000,
            .ssrc = 0x1234_5678,
            .payload = &.{ 0x65, 0xaa, 0xbb },
        },
    );
    defer allocator.free(keyframe_rtp);
    try pub_socket.send(io, listener_address, keyframe_rtp);
    _ = try runtime.listener.receiveAndDispatch(
        2_300_000,
        2_300_000 * std.time.ns_per_us,
    );

    const cached_p_rtp = try pub_client.mediaSession().protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = true,
            .payload_type = 96,
            .sequence = 42,
            .timestamp = 93_000,
            .ssrc = 0x1234_5678,
            .payload = &.{ 0x41, 0xaa, 0xbb },
        },
    );
    defer allocator.free(cached_p_rtp);
    try pub_socket.send(io, listener_address, cached_p_rtp);
    _ = try runtime.listener.receiveAndDispatch(
        2_400_000,
        2_400_000 * std.time.ns_per_us,
    );
    try std.testing.expectEqual(@as(usize, 0), runtime.subscribers.items.len);
    const populated_cache = runtime.pipelines.cacheStats();
    try std.testing.expectEqual(@as(usize, 1), populated_cache.cached_pipelines);
    try std.testing.expectEqual(@as(usize, 2), populated_cache.cached_frames);

    const sub_server_username = try allocator.print(
        "{s}:{s}",
        .{ sub_answer.ice_ufrag, sub_client_ufrag },
    );
    defer allocator.free(sub_server_username);
    const sub_server_binding_wire = try buildWebRtcRuntimeTestBindingRequest(
        allocator,
        webrtcRuntimeTestTransaction(4),
        sub_server_username,
        sub_answer.ice_password,
        true,
    );
    defer allocator.free(sub_server_binding_wire);
    try sub_socket.send(io, listener_address, sub_server_binding_wire);
    _ = try runtime.listener.receiveAndDispatch(
        2_500_000,
        2_500_000 * std.time.ns_per_us,
    );
    var sub_stun_response = try sub_socket.receive(io, allocator, 65_535);
    defer sub_stun_response.packet.release();

    try std.testing.expectEqual(@as(usize, 0), runtime.listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 2), runtime.listener.sessionCount());
    try std.testing.expectEqual(
        rivulet_server.WebRtcRegistrySessionState.ready,
        runtime.listener.sessionForAddress(pub_client_address).?.state,
    );
    try std.testing.expectEqual(
        rivulet_server.WebRtcRegistrySessionState.ready,
        runtime.listener.sessionForAddress(sub_client_address).?.state,
    );

    try completeWebRtcRuntimeTestDtlsHandshake(
        allocator,
        io,
        &sub_socket,
        &runtime.listener,
        listener_address,
        &sub_client,
        3_000_000,
    );
    try runtime.pollOutbound(3_600_000);
    try std.testing.expectEqual(@as(usize, 1), runtime.subscribers.items.len);
    try std.testing.expect(!runtime.subscribers.items[0].bridge.awaitingKeyframe());
    try std.testing.expectEqual(
        @as(usize, 2),
        runtime.subscribers.items[0].bridge.queuedFrames(),
    );

    try runtime.pollOutbound(3_700_000);
    var outbound_keyframe = try sub_socket.receive(io, allocator, 65_535);
    defer outbound_keyframe.packet.release();
    var incoming_keyframe = try sub_client.handleDatagram(
        outbound_keyframe.packet.bytes(),
        3_700_100,
    );
    defer incoming_keyframe.deinit(allocator);
    try std.testing.expect(incoming_keyframe == .media);
    try std.testing.expectEqual(
        rivulet_crypto_transport.webrtc_session.IncomingOutcome.rtp_keyframe,
        incoming_keyframe.media,
    );
    try std.testing.expectEqual(@as(usize, 1), sub_consumer_state.frames);
    try std.testing.expect(sub_consumer_state.last_keyframe);
    try std.testing.expectEqual(@as(usize, 7), sub_consumer_state.last_len);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x65, 0xaa, 0xbb },
        sub_consumer_state.last[0..7],
    );

    var outbound_p = try sub_socket.receive(io, allocator, 65_535);
    defer outbound_p.packet.release();
    var incoming_p = try sub_client.handleDatagram(
        outbound_p.packet.bytes(),
        3_700_200,
    );
    defer incoming_p.deinit(allocator);
    try std.testing.expect(incoming_p == .media);
    try std.testing.expectEqual(
        rivulet_crypto_transport.webrtc_session.IncomingOutcome.rtp_published,
        incoming_p.media,
    );
    try std.testing.expectEqual(@as(usize, 2), sub_consumer_state.frames);
    try std.testing.expect(!sub_consumer_state.last_keyframe);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x41, 0xaa, 0xbb },
        sub_consumer_state.last[0..7],
    );

    const live_p_rtp = try pub_client.mediaSession().protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = true,
            .payload_type = 96,
            .sequence = 43,
            .timestamp = 96_000,
            .ssrc = 0x1234_5678,
            .payload = &.{ 0x41, 0xaa, 0xbb },
        },
    );
    defer allocator.free(live_p_rtp);
    try pub_socket.send(io, listener_address, live_p_rtp);
    _ = try runtime.listener.receiveAndDispatch(
        4_000_000,
        4_000_000 * std.time.ns_per_us,
    );
    try runtime.pollOutbound(4_100_000);
    var outbound_live = try sub_socket.receive(io, allocator, 65_535);
    defer outbound_live.packet.release();
    var incoming_live = try sub_client.handleDatagram(
        outbound_live.packet.bytes(),
        4_100_100,
    );
    defer incoming_live.deinit(allocator);
    try std.testing.expect(incoming_live == .media);
    try std.testing.expectEqual(
        rivulet_crypto_transport.webrtc_session.IncomingOutcome.rtp_published,
        incoming_live.media,
    );
    try std.testing.expectEqual(@as(usize, 3), sub_consumer_state.frames);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 1, 0x41, 0xaa, 0xbb },
        sub_consumer_state.last[0..7],
    );

    const server_whep_ssrc = sub_client.mediaSession().primaryRemoteSsrc().?;
    const client_pli = try sub_client.mediaSession().protectPli(
        allocator,
        0x9999_9999,
        server_whep_ssrc,
    );
    defer allocator.free(client_pli);
    try sub_socket.send(io, listener_address, client_pli);
    _ = try runtime.listener.receiveAndDispatch(
        4_200_000,
        4_200_000 * std.time.ns_per_us,
    );
    try runtime.pollOutbound(4_300_000);
    const pli_timers = try runtime.listener.pollTimers(
        4_300_000,
        4_300_000 * std.time.ns_per_us,
        0,
    );
    try std.testing.expect(pli_timers.keyframe_requests_due >= 1);
    var forwarded_pli = try pub_socket.receive(io, allocator, 65_535);
    defer forwarded_pli.packet.release();
    var publisher_pli = try pub_client.handleDatagram(
        forwarded_pli.packet.bytes(),
        4_300_100,
    );
    defer publisher_pli.deinit(allocator);
    try std.testing.expect(publisher_pli == .media);
    try std.testing.expect(publisher_pli.media.feedback == .pli);
    try std.testing.expectEqual(
        @as(?rivulet_crypto_transport.webrtc_keyframe.Kind, .pli),
        pub_client.mediaSession().takeRemoteKeyframeRequest(),
    );

    const client_fir = try sub_client.mediaSession().protectFir(
        allocator,
        0x9999_9999,
        server_whep_ssrc,
        7,
    );
    defer allocator.free(client_fir);
    try sub_socket.send(io, listener_address, client_fir);
    _ = try runtime.listener.receiveAndDispatch(
        4_600_000,
        4_600_000 * std.time.ns_per_us,
    );
    try runtime.pollOutbound(4_700_000);
    const fir_timers = try runtime.listener.pollTimers(
        4_700_000,
        4_700_000 * std.time.ns_per_us,
        0,
    );
    try std.testing.expect(fir_timers.keyframe_requests_due >= 1);
    var forwarded_fir = try pub_socket.receive(io, allocator, 65_535);
    defer forwarded_fir.packet.release();
    var publisher_fir = try pub_client.handleDatagram(
        forwarded_fir.packet.bytes(),
        4_700_100,
    );
    defer publisher_fir.deinit(allocator);
    try std.testing.expect(publisher_fir == .media);
    try std.testing.expect(publisher_fir.media.feedback == .fir);
    try std.testing.expectEqual(
        @as(?rivulet_crypto_transport.webrtc_keyframe.Kind, .fir),
        pub_client.mediaSession().takeRemoteKeyframeRequest(),
    );
}
