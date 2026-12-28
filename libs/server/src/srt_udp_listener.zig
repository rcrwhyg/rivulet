const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const crypto = @import("rivulet-crypto-transport");
const registry_mod = @import("registry.zig");
const metrics_source = @import("metrics_source.zig");
const peer_mod = @import("srt_udp_peer.zig");
const session_mod = @import("srt_media_session.zig");
const subscriber_mod = @import("srt_subscriber.zig");
const pipelines_mod = @import("srt_stream_pipelines.zig");
const rivulet_srt = @import("rivulet_srt");

pub const Address = net.Address;
pub const DispatchOutcome = peer_mod.DispatchOutcome;

pub const BatchOutcome = struct {
    datagrams: usize = 0,
    handshake_progress: usize = 0,
    established: usize = 0,
    data: usize = 0,
    control: usize = 0,
    ignored: usize = 0,
};

pub const TimerOutcome = struct {
    retransmissions: usize = 0,
    retransmission_bytes: usize = 0,
    gap_packets_abandoned: u64 = 0,
    keepalives: usize = 0,
    delayed_acks: usize = 0,
    expired_peers: usize = 0,
    subscriber_frames: usize = 0,
    subscriber_packets: usize = 0,
    subscriber_pacing_stalls: usize = 0,
};

pub const CloseOptions = struct {
    now_us: u64,
    now_ns: u64,
};

pub const CloseOutcome = struct {
    peers_closed: usize = 0,
    shutdowns_sent: usize = 0,
};

pub const SubscriberStats = struct {
    frames_enqueued: u64 = 0,
    frames_sent: u64 = 0,
    frames_dropped: u64 = 0,
    frames_before_keyframe: u64 = 0,
    source_restarts: u64 = 0,
    restart_frames_discarded: u64 = 0,
    packets_sent: u64 = 0,
    pacing_stalls: u64 = 0,
};

pub const CacheStats = pipelines_mod.SrtStreamPipelines.CacheStats;

pub const Options = struct {
    maximum_sessions: usize = 256,
    maximum_subscriber_frames: usize = 1_024,
    maximum_gop_cache_frames: usize = 128,
    maximum_gop_cache_bytes: usize = 16 * 1024 * 1024,
    maximum_subscriber_payload_bytes: usize = 16 * 1024 * 1024,
    maximum_subscriber_packets_per_poll: usize = 64,
    maximum_subscriber_bytes_per_poll: usize = 256 * 1024,
    maximum_total_subscriber_packets_per_poll: usize = 256,
    maximum_total_subscriber_bytes_per_poll: usize = 1024 * 1024,
    maximum_retransmission_bytes_per_poll: usize = 256 * 1024,

    pub fn validate(self: *const Options) error{InvalidArgument}!void {
        if (self.maximum_sessions == 0 or self.maximum_sessions > 1_024) {
            return error.InvalidArgument;
        }
        if (self.maximum_subscriber_frames == 0 or
            self.maximum_subscriber_frames > 16_384)
        {
            return error.InvalidArgument;
        }
        if (self.maximum_gop_cache_frames > 16_384) {
            return error.InvalidArgument;
        }
        if (self.maximum_gop_cache_bytes >
            pipelines_mod.SrtStreamPipelines.maximum_gop_bytes_limit)
        {
            return error.InvalidArgument;
        }
        if (self.maximum_subscriber_payload_bytes == 0 or
            self.maximum_subscriber_payload_bytes > 256 * 1024 * 1024)
        {
            return error.InvalidArgument;
        }
        if (self.maximum_subscriber_packets_per_poll == 0 or
            self.maximum_subscriber_packets_per_poll > 1_024)
        {
            return error.InvalidArgument;
        }
        if (self.maximum_subscriber_bytes_per_poll < rivulet_srt.framing.max_mtu or
            self.maximum_subscriber_bytes_per_poll > 64 * 1024 * 1024)
        {
            return error.InvalidArgument;
        }
        if (self.maximum_total_subscriber_packets_per_poll == 0 or
            self.maximum_total_subscriber_packets_per_poll > 65_536)
        {
            return error.InvalidArgument;
        }
        if (self.maximum_total_subscriber_bytes_per_poll < rivulet_srt.framing.max_mtu or
            self.maximum_total_subscriber_bytes_per_poll > 64 * 1024 * 1024)
        {
            return error.InvalidArgument;
        }
        if (self.maximum_retransmission_bytes_per_poll < rivulet_srt.framing.max_mtu or
            self.maximum_retransmission_bytes_per_poll > 64 * 1024 * 1024)
        {
            return error.InvalidArgument;
        }
    }
};

const Peer = struct {
    address: Address,
    session: session_mod.SrtMediaServerSession,
    local_socket_id: u32,
    stream_id: ?core.StableId = null,
    last_activity_ns: u64,
    subscriber: ?subscriber_mod.SrtSubscriberBridge = null,
    pending_subscriber_frame: ?crypto.srt_session.OutboundFrame = null,
    pending_subscriber_packet: usize = 0,
};

/// A bounded multi-peer SRT UDP listener. Sessions remain sans-I/O state
/// machines; this adapter owns the socket, peer map, routing and timer polling.
/// IPv4 and IPv6 peers use the same four-word SRT address representation.
pub const SrtUdpListener = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: net.UdpSession,
    registry: *registry_mod.Registry,
    producer: *media.Pipeline,
    stream_pipelines: pipelines_mod.SrtStreamPipelines,
    protocol_metrics: metrics_source.ProtocolMetricsRegistry,
    listener_config: rivulet_srt.handshake.ListenerConfig,
    media_options: session_mod.MediaOptions,
    maximum_sessions: usize,
    maximum_subscriber_frames: usize,
    maximum_gop_cache_frames: usize,
    maximum_gop_cache_bytes: usize,
    maximum_subscriber_payload_bytes: usize,
    maximum_subscriber_packets_per_poll: usize,
    maximum_subscriber_bytes_per_poll: usize,
    maximum_total_subscriber_packets_per_poll: usize,
    maximum_total_subscriber_bytes_per_poll: usize,
    maximum_retransmission_bytes_per_poll: usize,
    socket_id_cursor: u32,
    timer_peer_cursor: usize = 0,
    peers: std.ArrayListUnmanaged(*Peer) = .empty,
    datagrams_received: u64 = 0,
    datagrams_sent: u64 = 0,
    ignored_datagrams: u64 = 0,
    shutdowns_received: u64 = 0,
    peer_errors_received: u64 = 0,
    timer_polls: u64 = 0,
    retransmissions_sent: u64 = 0,
    retransmission_bytes_sent: u64 = 0,
    gap_packets_abandoned: u64 = 0,
    keepalives_sent: u64 = 0,
    delayed_acks_sent: u64 = 0,
    expired_peers: u64 = 0,
    retired_subscriber_frames_enqueued: u64 = 0,
    retired_subscriber_frames_dropped: u64 = 0,
    retired_subscriber_frames_before_keyframe: u64 = 0,
    retired_subscriber_source_restarts: u64 = 0,
    retired_subscriber_restart_frames_discarded: u64 = 0,
    subscriber_frames_sent: u64 = 0,
    subscriber_packets_sent: u64 = 0,
    subscriber_pacing_stalls: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        socket: net.UdpSession,
        registry: *registry_mod.Registry,
        producer: *media.Pipeline,
        listener_config: rivulet_srt.handshake.ListenerConfig,
        media_options: session_mod.MediaOptions,
        options: Options,
    ) error{InvalidArgument}!SrtUdpListener {
        try options.validate();
        var protocol_metrics = metrics_source.ProtocolMetricsRegistry.init(
            allocator,
            options.maximum_sessions,
        );
        errdefer protocol_metrics.deinit();
        var stream_pipelines = try pipelines_mod.SrtStreamPipelines.initBounded(
            allocator,
            options.maximum_sessions,
            options.maximum_sessions,
            options.maximum_gop_cache_frames,
            options.maximum_gop_cache_bytes,
        );
        errdefer stream_pipelines.deinit();
        return .{
            .allocator = allocator,
            .io = io,
            .socket = socket,
            .registry = registry,
            .producer = producer,
            .stream_pipelines = stream_pipelines,
            .protocol_metrics = protocol_metrics,
            .listener_config = listener_config,
            .media_options = media_options,
            .maximum_sessions = options.maximum_sessions,
            .maximum_subscriber_frames = options.maximum_subscriber_frames,
            .maximum_gop_cache_frames = options.maximum_gop_cache_frames,
            .maximum_gop_cache_bytes = options.maximum_gop_cache_bytes,
            .maximum_subscriber_payload_bytes = options.maximum_subscriber_payload_bytes,
            .maximum_subscriber_packets_per_poll = options.maximum_subscriber_packets_per_poll,
            .maximum_subscriber_bytes_per_poll = options.maximum_subscriber_bytes_per_poll,
            .maximum_total_subscriber_packets_per_poll = options.maximum_total_subscriber_packets_per_poll,
            .maximum_total_subscriber_bytes_per_poll = options.maximum_total_subscriber_bytes_per_poll,
            .maximum_retransmission_bytes_per_poll = options.maximum_retransmission_bytes_per_poll,
            .socket_id_cursor = listener_config.local_socket_id,
        };
    }

    pub fn deinit(self: *SrtUdpListener) void {
        for (self.peers.items) |peer| {
            self.deinitPeerResources(peer);
            peer.session.deinit();
            self.allocator.destroy(peer);
        }
        self.peers.deinit(self.allocator);
        self.protocol_metrics.deinit();
        self.stream_pipelines.deinit();
        self.socket.close(self.io);
        self.* = undefined;
    }

    pub fn localAddress(self: *const SrtUdpListener) Address {
        return self.socket.localAddress();
    }

    pub fn fileDescriptor(self: *const SrtUdpListener) std.posix.fd_t {
        return self.socket.socket.handle;
    }

    pub fn sessionCount(self: *const SrtUdpListener) usize {
        return self.peers.items.len;
    }

    pub fn protocolMetrics(self: *SrtUdpListener) *metrics_source.ProtocolMetricsRegistry {
        return &self.protocol_metrics;
    }

    pub fn protocolMetricSourceCount(self: *const SrtUdpListener) usize {
        return self.protocol_metrics.count();
    }

    pub fn nextTimerDeadlineNs(
        self: *const SrtUdpListener,
        now_us: u64,
        now_ns: u64,
        peer_timeout_ns: u64,
    ) ?u64 {
        var earliest: ?u64 = null;
        for (self.peers.items) |peer| {
            if (peer_timeout_ns != 0) {
                const timeout_at = std.math.add(
                    u64,
                    peer.last_activity_ns,
                    peer_timeout_ns,
                ) catch std.math.maxInt(u64);
                if (earliest == null or timeout_at < earliest.?) {
                    earliest = timeout_at;
                }
            }
            if (peer.session.nextTimerDeadlineUs()) |deadline_us| {
                const delta_us = deadline_us -| now_us;
                const delta_ns = std.math.mul(
                    u64,
                    delta_us,
                    std.time.ns_per_us,
                ) catch std.math.maxInt(u64);
                const deadline_ns = std.math.add(
                    u64,
                    now_ns,
                    delta_ns,
                ) catch std.math.maxInt(u64);
                if (earliest == null or deadline_ns < earliest.?) {
                    earliest = deadline_ns;
                }
            }
        }
        return earliest;
    }

    pub fn subscriberStats(self: *const SrtUdpListener) SubscriberStats {
        var stats: SubscriberStats = .{
            .frames_enqueued = self.retired_subscriber_frames_enqueued,
            .frames_sent = self.subscriber_frames_sent,
            .frames_dropped = self.retired_subscriber_frames_dropped,
            .frames_before_keyframe = self.retired_subscriber_frames_before_keyframe,
            .source_restarts = self.retired_subscriber_source_restarts,
            .restart_frames_discarded = self.retired_subscriber_restart_frames_discarded,
            .packets_sent = self.subscriber_packets_sent,
            .pacing_stalls = self.subscriber_pacing_stalls,
        };
        for (self.peers.items) |peer| {
            if (peer.subscriber) |*bridge| {
                stats.frames_enqueued += bridge.frames_enqueued;
                stats.frames_dropped += bridge.frames_rejected;
                stats.frames_before_keyframe += bridge.frames_before_keyframe;
                stats.source_restarts += bridge.source_restarts;
                stats.restart_frames_discarded +=
                    bridge.restart_frames_discarded;
            }
        }
        return stats;
    }

    pub fn cacheStats(self: *const SrtUdpListener) CacheStats {
        return self.stream_pipelines.cacheStats();
    }

    pub fn closeAll(self: *SrtUdpListener, options: CloseOptions) !CloseOutcome {
        var outcome: CloseOutcome = .{};
        while (self.peers.items.len != 0) {
            const peer = self.peers.items[0];
            if (peer.session.state == .established or peer.session.state == .live) {
                const shutdown = peer.session.renderShutdown(
                    self.allocator,
                    options.now_us,
                ) catch |err| {
                    self.destroyPeerAt(0, options.now_ns) catch |cleanup_err| return cleanup_err;
                    return err;
                };
                if (shutdown) |wire| {
                    const send_result = self.send(peer.address, wire);
                    self.allocator.free(wire);
                    send_result catch |err| {
                        self.destroyPeerAt(0, options.now_ns) catch |cleanup_err| return cleanup_err;
                        return err;
                    };
                    outcome.shutdowns_sent += 1;
                }
            }
            try self.destroyPeerAt(0, options.now_ns);
            outcome.peers_closed += 1;
        }
        return outcome;
    }

    pub fn sessionSocketIds(self: *const SrtUdpListener, output: []u32) usize {
        var written: usize = 0;
        for (self.peers.items) |peer| {
            if (written >= output.len) break;
            output[written] = peer.local_socket_id;
            written += 1;
        }
        return written;
    }

    pub fn receiveAndDispatch(
        self: *SrtUdpListener,
        now_us: u64,
        now_ns: u64,
    ) !DispatchOutcome {
        var received = try self.socket.receive(
            self.io,
            self.allocator,
            65_535,
        );
        defer received.packet.release();
        return self.dispatchReceived(&received, now_us, now_ns);
    }

    pub fn receiveAndDispatchTimeout(
        self: *SrtUdpListener,
        now_us: u64,
        now_ns: u64,
        timeout: std.Io.Timeout,
    ) !?DispatchOutcome {
        var received = self.socket.receiveTimeout(
            self.io,
            self.allocator,
            65_535,
            timeout,
        ) catch |err| switch (err) {
            error.Timeout => return null,
            else => return err,
        };
        defer received.packet.release();
        return try self.dispatchReceived(&received, now_us, now_ns);
    }

    pub fn receiveAndDispatchBatch(
        self: *SrtUdpListener,
        now_us: u64,
        now_ns: u64,
        maximum_datagrams: usize,
    ) !BatchOutcome {
        if (maximum_datagrams == 0) return error.InvalidArgument;
        var outcome: BatchOutcome = .{};
        const first = try self.receiveAndDispatch(now_us, now_ns);
        outcome.datagrams += 1;
        countDispatchOutcome(&outcome, first);
        var index: usize = 1;
        while (index < maximum_datagrams) : (index += 1) {
            const dispatched = try self.receiveAndDispatchTimeout(
                now_us,
                now_ns,
                .{ .duration = .{
                    .raw = .fromNanoseconds(0),
                    .clock = .awake,
                } },
            ) orelse break;
            outcome.datagrams += 1;
            countDispatchOutcome(&outcome, dispatched);
        }
        return outcome;
    }

    fn dispatchReceived(
        self: *SrtUdpListener,
        received: *net.ReceivedPacket,
        now_us: u64,
        now_ns: u64,
    ) !DispatchOutcome {
        self.datagrams_received += 1;

        const peer = self.findPeer(&received.source) orelse
            try self.createPeer(received.source, now_ns);
        const outcome = self.dispatchPeer(
            peer,
            received.packet.bytes(),
            received.source,
            now_us,
            now_ns,
        ) catch |err| {
            self.removePeer(peer.address, now_ns) catch |cleanup_err| {
                return cleanup_err;
            };
            return err;
        };
        if (outcome == .ignored) {
            self.ignored_datagrams += 1;
        } else {
            peer.last_activity_ns = now_ns;
        }
        if (peer.session.state == .failed or
            peer.session.state == .closed or
            peer.session.shutdownReceived() or
            peer.session.peerErrorReceived() != null)
        {
            try self.removePeer(peer.address, now_ns);
        }
        return outcome;
    }

    pub fn pollTimers(
        self: *SrtUdpListener,
        now_us: u64,
        now_ns: u64,
        peer_timeout_ns: u64,
    ) !TimerOutcome {
        var outcome: TimerOutcome = .{};
        var expire_index: usize = 0;
        while (expire_index < self.peers.items.len) {
            const peer = self.peers.items[expire_index];
            if (peer_timeout_ns != 0 and
                now_ns -| peer.last_activity_ns >= peer_timeout_ns)
            {
                try self.destroyPeerAt(expire_index, now_ns);
                outcome.expired_peers += 1;
                continue;
            }
            expire_index += 1;
        }
        if (self.peers.items.len == 0) {
            self.timer_peer_cursor = 0;
            self.recordTimerOutcome(outcome);
            return outcome;
        }

        self.timer_peer_cursor %= self.peers.items.len;
        const start = self.timer_peer_cursor;
        var remaining_retransmission_bytes = self.maximum_retransmission_bytes_per_poll;
        var remaining_subscriber_packets = self.maximum_total_subscriber_packets_per_poll;
        var remaining_subscriber_bytes = self.maximum_total_subscriber_bytes_per_poll;
        var next_cursor_override: ?usize = null;
        var offset: usize = 0;
        while (offset < self.peers.items.len) : (offset += 1) {
            const index = (start + offset) % self.peers.items.len;
            const peer = self.peers.items[index];
            const destination = peer.address;
            if (peer.session.state == .established or peer.session.state == .live) {
                const delivery = try peer.session.pollDeliveryDetailed(now_us);
                outcome.gap_packets_abandoned += delivery.gap_packets_abandoned;
                if (remaining_retransmission_bytes != 0) {
                    var retransmissions = try peer.session.pollRetransmissionsPaced(
                        self.allocator,
                        now_us,
                        remaining_retransmission_bytes,
                    );
                    defer retransmissions.deinit(self.allocator);
                    for (retransmissions.packets) |wire| {
                        try self.send(destination, wire);
                        remaining_retransmission_bytes -|= wire.len;
                        outcome.retransmission_bytes += wire.len;
                    }
                    if (remaining_retransmission_bytes == 0) {
                        next_cursor_override = (index + 1) % self.peers.items.len;
                    }
                    outcome.retransmissions += retransmissions.packets.len;
                }
                if (try peer.session.pollKeepalive(self.allocator, now_us)) |wire| {
                    defer self.allocator.free(wire);
                    try self.send(destination, wire);
                    outcome.keepalives += 1;
                }
                if (try peer.session.pollAck(self.allocator, now_us)) |wire| {
                    defer self.allocator.free(wire);
                    try self.send(destination, wire);
                    outcome.delayed_acks += 1;
                }
                if (remaining_subscriber_packets != 0 and remaining_subscriber_bytes != 0) {
                    try self.sendSubscriberFrames(
                        peer,
                        &outcome,
                        now_us,
                        &remaining_subscriber_packets,
                        &remaining_subscriber_bytes,
                    );
                    if (remaining_subscriber_packets == 0 or remaining_subscriber_bytes == 0) {
                        next_cursor_override = (index + 1) % self.peers.items.len;
                    }
                }
            }
        }
        if (next_cursor_override) |next_cursor| {
            self.timer_peer_cursor = next_cursor;
        } else {
            self.timer_peer_cursor = (start + 1) % self.peers.items.len;
        }
        self.recordTimerOutcome(outcome);
        return outcome;
    }

    fn recordTimerOutcome(self: *SrtUdpListener, outcome: TimerOutcome) void {
        self.timer_polls += 1;
        self.retransmissions_sent += outcome.retransmissions;
        self.retransmission_bytes_sent += outcome.retransmission_bytes;
        self.gap_packets_abandoned += outcome.gap_packets_abandoned;
        self.keepalives_sent += outcome.keepalives;
        self.delayed_acks_sent += outcome.delayed_acks;
        self.expired_peers += outcome.expired_peers;
    }

    fn dispatchPeer(
        self: *SrtUdpListener,
        peer: *Peer,
        input: []const u8,
        source: Address,
        now_us: u64,
        now_ns: u64,
    ) !DispatchOutcome {
        const peer_words = peer_mod.addressWords(peer.address);
        return switch (peer.session.state) {
            .listening => blk: {
                var handshake = try peer.session.handleHandshake(
                    self.allocator,
                    input,
                    peer_words,
                    @as(u64, @intCast(@divFloor(
                        std.Io.Clock.real.now(self.io).toSeconds(),
                        60,
                    ))),
                    now_ns,
                );
                defer handshake.deinit(self.allocator);
                try self.send(source, handshake.wire);
                if (handshake.established) {
                    peer.stream_id = peer.session.streamId() orelse
                        return error.InvalidState;
                    try peer.session.registerMetrics(&self.protocol_metrics);
                    try self.attachSubscriber(peer);
                    break :blk .established;
                }
                break :blk .handshake_progress;
            },
            .established, .live => blk: {
                var incoming = try peer.session.handleDatagram(
                    self.allocator,
                    input,
                    now_us,
                    now_ns,
                );
                switch (incoming) {
                    .data => |data| {
                        if (data.ack_wire) |wire| {
                            defer self.allocator.free(wire);
                            try self.send(source, wire);
                        }
                        break :blk .data;
                    },
                    .retransmitted => |*batch| {
                        defer batch.deinit(self.allocator);
                        for (batch.packets) |wire| try self.send(source, wire);
                        break :blk .control;
                    },
                    .shutdown => {
                        self.shutdowns_received += 1;
                        break :blk .control;
                    },
                    .peer_error => {
                        self.peer_errors_received += 1;
                        break :blk .control;
                    },
                    .ignored => break :blk .ignored,
                    else => break :blk .control,
                }
            },
            .closed, .failed => error.InvalidState,
        };
    }

    fn createPeer(
        self: *SrtUdpListener,
        address: Address,
        now_ns: u64,
    ) !*Peer {
        if (self.peers.items.len >= self.maximum_sessions) {
            return error.OutOfCapacity;
        }
        const peer = try self.allocator.create(Peer);
        errdefer self.allocator.destroy(peer);
        const local_socket_id = try self.allocateSessionSocketId();
        var peer_config = self.listener_config;
        peer_config.local_socket_id = local_socket_id;
        peer.* = undefined;
        peer.address = address;
        peer.session = try session_mod.SrtMediaServerSession.init(
            self.allocator,
            self.registry,
            self.producer,
            peer_config,
            self.media_options,
        );
        errdefer peer.session.deinit();
        try peer.session.setProducerResolver(.{
            .context = &self.stream_pipelines,
            .resolve = resolveStreamPipeline,
            .release = releaseStreamPipeline,
        });
        peer.local_socket_id = local_socket_id;
        peer.stream_id = null;
        peer.last_activity_ns = now_ns;
        peer.subscriber = null;
        peer.pending_subscriber_frame = null;
        peer.pending_subscriber_packet = 0;
        try self.peers.append(self.allocator, peer);
        return peer;
    }

    fn resolveStreamPipeline(
        context: *anyopaque,
        stream_id: core.StableId,
    ) core.Error!*media.Pipeline {
        const pipelines: *pipelines_mod.SrtStreamPipelines = @ptrCast(@alignCast(context));
        return pipelines.acquire(stream_id);
    }

    fn releaseStreamPipeline(context: *anyopaque, stream_id: core.StableId) void {
        const pipelines: *pipelines_mod.SrtStreamPipelines = @ptrCast(@alignCast(context));
        pipelines.release(stream_id) catch |err| switch (err) {
            else => std.debug.assert(false),
        };
    }

    fn allocateSessionSocketId(self: *SrtUdpListener) !u32 {
        var attempts: usize = 0;
        while (attempts <= self.maximum_sessions) : (attempts += 1) {
            const candidate = self.socket_id_cursor;
            self.socket_id_cursor +%= 1;
            if (self.socket_id_cursor == 0) self.socket_id_cursor = 1;
            if (candidate == 0) continue;
            if (!self.socketIdActive(candidate)) return candidate;
        }
        return error.OutOfCapacity;
    }

    fn socketIdActive(self: *const SrtUdpListener, socket_id: u32) bool {
        for (self.peers.items) |peer| {
            if (peer.local_socket_id == socket_id) return true;
        }
        return false;
    }

    fn findPeer(self: *SrtUdpListener, address: *const Address) ?*Peer {
        for (self.peers.items) |peer| {
            if (peer.address.eql(address)) return peer;
        }
        return null;
    }

    fn removePeer(
        self: *SrtUdpListener,
        address: Address,
        now_ns: u64,
    ) !void {
        for (self.peers.items, 0..) |peer, index| {
            if (!peer.address.eql(&address)) continue;
            try self.destroyPeerAt(index, now_ns);
            return;
        }
    }

    fn destroyPeerAt(
        self: *SrtUdpListener,
        index: usize,
        now_ns: u64,
    ) !void {
        const peer = self.peers.items[index];
        self.deinitPeerResources(peer);
        if (peer.session.state != .closed) {
            peer.session.close(now_ns) catch |err| {
                _ = self.peers.orderedRemove(index);
                peer.session.deinit();
                self.allocator.destroy(peer);
                return err;
            };
        }
        _ = self.peers.orderedRemove(index);
        peer.session.deinit();
        self.allocator.destroy(peer);
    }

    fn deinitPeerResources(self: *SrtUdpListener, peer: *Peer) void {
        if (peer.pending_subscriber_frame) |*frame| {
            frame.deinit(self.allocator);
            peer.pending_subscriber_frame = null;
            peer.pending_subscriber_packet = 0;
        }
        if (peer.subscriber) |*bridge| {
            self.retired_subscriber_frames_enqueued += bridge.frames_enqueued;
            self.retired_subscriber_frames_dropped += bridge.frames_rejected;
            self.retired_subscriber_frames_before_keyframe +=
                bridge.frames_before_keyframe;
            self.retired_subscriber_source_restarts += bridge.source_restarts;
            self.retired_subscriber_restart_frames_discarded +=
                bridge.restart_frames_discarded;
            bridge.deinit();
            peer.subscriber = null;
        }
        if (peer.stream_id) |stream_id| {
            self.stream_pipelines.release(stream_id) catch |err| switch (err) {
                else => std.debug.assert(false),
            };
            peer.stream_id = null;
        }
    }

    fn attachSubscriber(self: *SrtUdpListener, peer: *Peer) !void {
        if (peer.session.role != .subscriber or peer.subscriber != null) return;
        peer.subscriber = try subscriber_mod.SrtSubscriberBridge.init(
            self.allocator,
            &peer.session,
            peer.session.producer,
            self.maximum_subscriber_frames,
            self.maximum_subscriber_payload_bytes,
        );
        errdefer {
            if (peer.subscriber) |*bridge| bridge.deinit();
            peer.subscriber = null;
        }
        try peer.subscriber.?.subscribe();
        try peer.subscriber.?.replayCached();
    }

    fn sendSubscriberFrames(
        self: *SrtUdpListener,
        peer: *Peer,
        outcome: *TimerOutcome,
        now_us: u64,
        remaining_packets: *usize,
        remaining_bytes: *usize,
    ) !void {
        const bridge = if (peer.subscriber) |*value| value else return;
        var packets_sent: usize = 0;
        var bytes_sent: usize = 0;
        while (true) {
            if (remaining_packets.* == 0 or remaining_bytes.* == 0) {
                if (peer.pending_subscriber_frame != null or bridge.queuedFrames() != 0) {
                    outcome.subscriber_pacing_stalls += 1;
                    self.subscriber_pacing_stalls += 1;
                }
                return;
            }
            if (peer.pending_subscriber_frame == null) {
                peer.pending_subscriber_frame = bridge.popOutbound() orelse return;
                peer.pending_subscriber_packet = 0;
            }
            const frame = if (peer.pending_subscriber_frame) |*value| value else return error.InvalidState;
            while (peer.pending_subscriber_packet < frame.packets.len) {
                const wire = frame.packets[peer.pending_subscriber_packet];
                if (packets_sent >= self.maximum_subscriber_packets_per_poll or
                    wire.len > self.maximum_subscriber_bytes_per_poll -| bytes_sent or
                    remaining_packets.* == 0 or
                    wire.len > remaining_bytes.*)
                {
                    outcome.subscriber_pacing_stalls += 1;
                    self.subscriber_pacing_stalls += 1;
                    return;
                }
                if (!try peer.session.canSend(wire.len, now_us)) {
                    outcome.subscriber_pacing_stalls += 1;
                    self.subscriber_pacing_stalls += 1;
                    return;
                }
                try self.send(peer.address, wire);
                try peer.session.consumeSend(wire.len);
                peer.pending_subscriber_packet += 1;
                packets_sent += 1;
                bytes_sent += wire.len;
                remaining_packets.* -= 1;
                remaining_bytes.* -= wire.len;
                outcome.subscriber_packets += 1;
                self.subscriber_packets_sent += 1;
            }
            frame.deinit(self.allocator);
            peer.pending_subscriber_frame = null;
            peer.pending_subscriber_packet = 0;
            outcome.subscriber_frames += 1;
            self.subscriber_frames_sent += 1;
            if (packets_sent >= self.maximum_subscriber_packets_per_poll or
                bytes_sent >= self.maximum_subscriber_bytes_per_poll)
            {
                return;
            }
        }
    }

    fn send(
        self: *SrtUdpListener,
        destination: Address,
        wire: []const u8,
    ) !void {
        try self.socket.send(self.io, destination, wire);
        self.datagrams_sent += 1;
    }
};

fn countDispatchOutcome(outcome: *BatchOutcome, dispatched: DispatchOutcome) void {
    switch (dispatched) {
        .handshake_progress => outcome.handshake_progress += 1,
        .established => outcome.established += 1,
        .data => outcome.data += 1,
        .control => outcome.control += 1,
        .ignored => outcome.ignored += 1,
    }
}

test "SRT UDP listener isolates streams and expires idle sessions" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var event_random = std.Random.DefaultPrng.init(6201);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(6202);
    var registry = registry_mod.Registry.init(
        allocator,
        4,
        8,
        4,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const first_stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "stream-a",
    };
    const second_stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "stream-b",
    };
    _ = try registry.createStream(.{ .key = first_stream_key }, 1);
    _ = try registry.createStream(.{ .key = second_stream_key }, 1);
    const first_publisher_stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        first_stream_key,
        .publisher,
    );
    defer allocator.free(first_publisher_stream_id);
    const first_subscriber_stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        first_stream_key,
        .subscriber,
    );
    defer allocator.free(first_subscriber_stream_id);
    const second_publisher_stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        second_stream_key,
        .publisher,
    );
    defer allocator.free(second_publisher_stream_id);
    const second_subscriber_stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        second_stream_key,
        .subscriber,
    );
    defer allocator.free(second_subscriber_stream_id);
    var pipeline = media.Pipeline.init(allocator, 4);
    defer pipeline.deinit();
    var socket = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 3, .low = 3 },
        .{},
    );
    const server_address = socket.localAddress();
    const server_words = peer_mod.addressWords(server_address);
    var listener = try SrtUdpListener.init(
        allocator,
        io,
        socket,
        &registry,
        &pipeline,
        .{
            .local_socket_id = 0x5352_5400,
            .local_address = server_words,
            .local_port = server_address.getPort(),
            .advertised_cipher = .none,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .cookie_secret = "multi-stream-cookie-secret",
        },
        .{
            .track = media.Track.init(
                1,
                .video,
                .h264,
                .annexb_elementary,
                90_000,
            ),
            .local_initial_sequence = 500,
            .delivery_delay_us = 100,
        },
        .{
            .maximum_sessions = 5,
            .maximum_subscriber_frames = 1,
            .maximum_subscriber_payload_bytes = 1024 * 1024,
            .maximum_subscriber_packets_per_poll = 1,
            .maximum_subscriber_bytes_per_poll = 1024 * 1024,
        },
    );
    defer listener.deinit();
    try std.testing.expectEqual(
        @as(?u64, null),
        listener.nextTimerDeadlineNs(0, 0, 250),
    );
    try std.testing.expect(
        (try listener.receiveAndDispatchTimeout(
            0,
            0,
            .{ .duration = .{
                .raw = .fromMilliseconds(1),
                .clock = .awake,
            } },
        )) == null,
    );

    var first_publisher_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 4, .low = 4 },
        .{},
    );
    defer first_publisher_client.close(io);
    var second_publisher_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 5, .low = 5 },
        .{},
    );
    defer second_publisher_client.close(io);
    var first_subscriber_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 6, .low = 6 },
        .{},
    );
    defer first_subscriber_client.close(io);
    var second_subscriber_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 7, .low = 7 },
        .{},
    );
    defer second_subscriber_client.close(io);
    var duplicate_publisher_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 10, .low = 10 },
        .{},
    );
    defer duplicate_publisher_client.close(io);
    var first_publisher = try completeHandshake(
        allocator,
        io,
        &listener,
        &first_publisher_client,
        server_address,
        server_words,
        first_publisher_stream_id,
        0x1111_1111,
        100,
        100,
    );
    defer first_publisher.deinit();
    var second_publisher = try completeHandshake(
        allocator,
        io,
        &listener,
        &second_publisher_client,
        server_address,
        server_words,
        second_publisher_stream_id,
        0x2222_2222,
        200,
        500,
    );
    defer second_publisher.deinit();
    var first_subscriber = try completeHandshake(
        allocator,
        io,
        &listener,
        &first_subscriber_client,
        server_address,
        server_words,
        first_subscriber_stream_id,
        0x3333_3333,
        300,
        1_000,
    );
    defer first_subscriber.deinit();
    var second_subscriber = try completeHandshake(
        allocator,
        io,
        &listener,
        &second_subscriber_client,
        server_address,
        server_words,
        second_subscriber_stream_id,
        0x4444_4444,
        400,
        1_500,
    );
    defer second_subscriber.deinit();
    try std.testing.expectEqual(@as(usize, 4), listener.sessionCount());
    var socket_ids: [4]u32 = undefined;
    try std.testing.expectEqual(
        @as(usize, 4),
        listener.sessionSocketIds(&socket_ids),
    );
    for (socket_ids, 0..) |socket_id, index| {
        try std.testing.expect(socket_id != 0);
        for (socket_ids[0..index]) |previous| {
            try std.testing.expect(socket_id != previous);
        }
    }

    const stream_a_media = [_]u8{ 0x00, 0x00, 0x00, 0x01, 0x65 } ++ "stream-a";
    const stream_b_media = [_]u8{ 0x00, 0x00, 0x00, 0x01, 0x65 } ++ "stream-b";

    try sendMedia(
        allocator,
        io,
        &first_publisher_client,
        server_address,
        socket_ids[0],
        100,
        600,
        1,
        stream_a_media[0..],
    );
    try sendMedia(
        allocator,
        io,
        &first_publisher_client,
        server_address,
        socket_ids[0],
        101,
        600,
        2,
        "stream-a-2",
    );
    try sendMedia(
        allocator,
        io,
        &second_publisher_client,
        server_address,
        socket_ids[1],
        200,
        600,
        1,
        stream_b_media[0..],
    );
    const batch = try listener.receiveAndDispatchBatch(700, 700, 3);
    try std.testing.expectEqual(@as(usize, 3), batch.datagrams);
    try std.testing.expectEqual(@as(usize, 3), batch.data);

    const delivery = try listener.pollTimers(1_600, 1_600, 1_000);
    try std.testing.expectEqual(@as(usize, 2), delivery.subscriber_frames);
    try std.testing.expectEqual(@as(usize, 2), delivery.subscriber_packets);
    try expectSubscriberPayload(
        allocator,
        io,
        &first_subscriber_client,
        500,
        stream_a_media[0..],
    );
    try expectSubscriberPayload(
        allocator,
        io,
        &second_subscriber_client,
        500,
        stream_b_media[0..],
    );
    const subscriber_stats = listener.subscriberStats();
    try std.testing.expectEqual(@as(u64, 2), subscriber_stats.frames_enqueued);
    try std.testing.expectEqual(@as(u64, 2), subscriber_stats.frames_sent);
    try std.testing.expectEqual(@as(u64, 1), subscriber_stats.frames_dropped);
    try std.testing.expectEqual(@as(u64, 2), subscriber_stats.packets_sent);
    const cache_stats = listener.cacheStats();
    try std.testing.expectEqual(
        @as(usize, pipelines_mod.SrtStreamPipelines.default_maximum_gop_bytes),
        cache_stats.maximum_gop_bytes,
    );
    try std.testing.expectEqual(@as(usize, 2), cache_stats.cached_pipelines);
    try std.testing.expectEqual(@as(usize, 3), cache_stats.cached_frames);
    try std.testing.expect(cache_stats.cached_bytes > 0);
    try std.testing.expectEqual(@as(u64, 2), cache_stats.cache_resets);
    try std.testing.expectEqual(@as(u64, 0), cache_stats.cache_dangling_frames);
    try std.testing.expectEqual(@as(u64, 0), cache_stats.cache_byte_budget_rejections);
    const idle_delivery = try listener.pollTimers(1_650, 1_650, 1_000);
    try std.testing.expectEqual(@as(usize, 0), idle_delivery.subscriber_frames);
    try expectRejectedHandshake(
        allocator,
        io,
        &listener,
        &duplicate_publisher_client,
        server_address,
        server_words,
        first_publisher_stream_id,
        0x6666_6666,
        600,
        1_700,
    );
    try std.testing.expectEqual(@as(usize, 4), listener.sessionCount());

    const timer_outcome = try listener.pollTimers(4_000, 4_000, 1_000);
    try std.testing.expectEqual(@as(usize, 4), timer_outcome.expired_peers);
    try std.testing.expectEqual(@as(usize, 0), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    try std.testing.expectEqual(
        registry_mod.StreamState.draining,
        registry.streamByKey(&first_stream_key).?.state,
    );
    try std.testing.expectEqual(
        registry_mod.StreamState.draining,
        registry.streamByKey(&second_stream_key).?.state,
    );
    const retired_subscriber_stats = listener.subscriberStats();
    try std.testing.expectEqual(@as(u64, 2), retired_subscriber_stats.frames_enqueued);
    try std.testing.expectEqual(@as(u64, 1), retired_subscriber_stats.frames_dropped);
    const retired_cache_stats = listener.cacheStats();
    try std.testing.expectEqual(@as(usize, 0), retired_cache_stats.cached_pipelines);
    try std.testing.expectEqual(@as(usize, 0), retired_cache_stats.cached_frames);
    try std.testing.expectEqual(@as(usize, 0), retired_cache_stats.cached_bytes);
    try std.testing.expectEqual(@as(u64, 2), retired_cache_stats.cache_resets);
    try std.testing.expectEqual(@as(u64, 0), retired_cache_stats.cache_dangling_frames);
    try std.testing.expectEqual(@as(u64, 0), retired_cache_stats.cache_byte_budget_rejections);
}

test "SRT UDP listener tears down peers on shutdown and peer error" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var event_random = std.Random.DefaultPrng.init(6401);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        32,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(6402);
    var registry = registry_mod.Registry.init(
        allocator,
        2,
        4,
        2,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "peer-close",
    };
    const stream = try registry.createStream(.{ .key = stream_key }, 1);
    const publisher_stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        stream_key,
        .publisher,
    );
    defer allocator.free(publisher_stream_id);
    const subscriber_stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        stream_key,
        .subscriber,
    );
    defer allocator.free(subscriber_stream_id);
    var pipeline = media.Pipeline.init(allocator, 4);
    defer pipeline.deinit();
    var socket = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 3, .low = 3 },
        .{},
    );
    const server_address = socket.localAddress();
    const server_words = peer_mod.addressWords(server_address);
    var listener = try SrtUdpListener.init(
        allocator,
        io,
        socket,
        &registry,
        &pipeline,
        .{
            .local_socket_id = 0x5352_5400,
            .local_address = server_words,
            .local_port = server_address.getPort(),
            .advertised_cipher = .none,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .cookie_secret = "peer-close-cookie-secret",
        },
        .{
            .track = media.Track.init(
                1,
                .video,
                .h264,
                .annexb_elementary,
                90_000,
            ),
            .local_initial_sequence = 500,
            .delivery_delay_us = 100,
        },
        .{
            .maximum_sessions = 4,
            .maximum_subscriber_frames = 4,
            .maximum_subscriber_payload_bytes = 1024 * 1024,
            .maximum_subscriber_packets_per_poll = 4,
            .maximum_subscriber_bytes_per_poll = 1024 * 1024,
        },
    );
    defer listener.deinit();

    var publisher_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 4, .low = 4 },
        .{},
    );
    defer publisher_client.close(io);
    var first_subscriber_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 5, .low = 5 },
        .{},
    );
    defer first_subscriber_client.close(io);
    var second_subscriber_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 6, .low = 6 },
        .{},
    );
    defer second_subscriber_client.close(io);

    var publisher = try completeHandshake(
        allocator,
        io,
        &listener,
        &publisher_client,
        server_address,
        server_words,
        publisher_stream_id,
        0x1212_1212,
        100,
        100,
    );
    defer publisher.deinit();
    var first_subscriber = try completeHandshake(
        allocator,
        io,
        &listener,
        &first_subscriber_client,
        server_address,
        server_words,
        subscriber_stream_id,
        0x3434_3434,
        1_000,
        200,
    );
    defer first_subscriber.deinit();
    var second_subscriber = try completeHandshake(
        allocator,
        io,
        &listener,
        &second_subscriber_client,
        server_address,
        server_words,
        subscriber_stream_id,
        0x5656_5656,
        2_000,
        300,
    );
    defer second_subscriber.deinit();
    try std.testing.expectEqual(@as(usize, 3), listener.sessionCount());
    var socket_ids: [3]u32 = undefined;
    try std.testing.expectEqual(@as(usize, 3), listener.sessionSocketIds(&socket_ids));
    try std.testing.expect(socket_ids[0] != socket_ids[1]);
    try std.testing.expect(socket_ids[1] != socket_ids[2]);
    try std.testing.expectEqual(@as(usize, 3), listener.protocolMetricSourceCount());

    const keyframe_payload = [_]u8{ 0x00, 0x00, 0x00, 0x01, 0x65 } ++ "peer-close";
    try sendMedia(
        allocator,
        io,
        &publisher_client,
        server_address,
        socket_ids[0],
        100,
        600,
        1,
        keyframe_payload[0..],
    );
    try std.testing.expectEqual(
        DispatchOutcome.data,
        try listener.receiveAndDispatch(700, 700),
    );
    const delivery = try listener.pollTimers(1_600, 1_600, 1_000_000);
    try std.testing.expectEqual(@as(usize, 2), delivery.subscriber_frames);
    var session_metrics = @import("rivulet-observability").MetricRegistry.init(allocator);
    defer session_metrics.deinit();
    try std.testing.expectEqual(
        @as(usize, 3),
        try listener.protocolMetrics().refreshAll(&session_metrics),
    );
    const rendered_session_metrics = try session_metrics.renderPrometheus(allocator);
    defer allocator.free(rendered_session_metrics);
    try std.testing.expect(
        std.mem.indexOf(u8, rendered_session_metrics, "srt_listener_") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, rendered_session_metrics, "_received_packets_total 1\n") != null,
    );

    const tracks = [_]media.Track{media.Track.init(
        1,
        .video,
        .h264,
        .annexb_elementary,
        90_000,
    )};
    var queued_payload = try @import("rivulet-net").Packet.allocate(allocator, 64);
    defer queued_payload.release();
    @memset(queued_payload.bytes(), 0x49);
    var queued_frame: media.Frame = .{
        .track_id = 1,
        .sequence = 2,
        .presentation = .{ .ticks = 93_000, .clock_rate = 90_000 },
        .duration_ticks = 0,
        .wallclock_ns = std.time.ns_per_s,
        .flags = .{},
        .payload = queued_payload,
    };
    const stream_pipeline = try listener.stream_pipelines.acquire(stream.id);
    try stream_pipeline.publish(&queued_frame, &tracks);
    try listener.stream_pipelines.release(stream.id);
    const queued_stats = listener.subscriberStats();
    try std.testing.expectEqual(@as(u64, 4), queued_stats.frames_enqueued);
    try std.testing.expectEqual(@as(u64, 2), queued_stats.frames_sent);

    try sendControl(
        allocator,
        io,
        &publisher_client,
        server_address,
        socket_ids[0],
        .shutdown,
        0,
        800,
    );
    try std.testing.expectEqual(
        DispatchOutcome.control,
        try listener.receiveAndDispatch(800, 800),
    );
    try std.testing.expectEqual(@as(usize, 2), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 2), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(@as(u64, 1), listener.shutdowns_received);
    try std.testing.expectEqual(@as(usize, 2), registry.sessionCount());
    try std.testing.expectEqual(
        registry_mod.StreamState.ready,
        registry.streamByKey(&stream_key).?.state,
    );

    try sendControl(
        allocator,
        io,
        &first_subscriber_client,
        server_address,
        socket_ids[1],
        .peer_error,
        7,
        900,
    );
    try std.testing.expectEqual(
        DispatchOutcome.control,
        try listener.receiveAndDispatch(900, 900),
    );
    try std.testing.expectEqual(@as(usize, 1), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 1), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(@as(u64, 1), listener.peer_errors_received);
    try std.testing.expectEqual(@as(usize, 1), registry.sessionCount());
    try std.testing.expectEqual(
        registry_mod.StreamState.ready,
        registry.streamByKey(&stream_key).?.state,
    );

    try sendControl(
        allocator,
        io,
        &second_subscriber_client,
        server_address,
        socket_ids[2],
        .shutdown,
        0,
        1_000,
    );
    try std.testing.expectEqual(
        DispatchOutcome.control,
        try listener.receiveAndDispatch(1_000, 1_000),
    );
    try std.testing.expectEqual(@as(usize, 0), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 0), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(@as(u64, 2), listener.shutdowns_received);
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    try std.testing.expectEqual(
        registry_mod.StreamState.draining,
        registry.streamByKey(&stream_key).?.state,
    );
    const cache_stats = listener.cacheStats();
    try std.testing.expectEqual(@as(usize, 0), cache_stats.cached_pipelines);
    try std.testing.expectEqual(@as(usize, 0), cache_stats.cached_frames);
    try std.testing.expectEqual(@as(u64, 4), listener.subscriberStats().frames_enqueued);
    const idle = try listener.pollTimers(2_000, 2_000, 1_000_000);
    try std.testing.expectEqual(@as(usize, 0), idle.expired_peers);
    try std.testing.expectEqual(@as(usize, 0), idle.subscriber_frames);
}

test "SRT UDP listener budgets and rotates timer retransmissions" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var event_random = std.Random.DefaultPrng.init(6501);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        32,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(6502);
    var registry = registry_mod.Registry.init(
        allocator,
        2,
        4,
        2,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "bounded-retransmit",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const publisher_stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        stream_key,
        .publisher,
    );
    defer allocator.free(publisher_stream_id);
    const subscriber_stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        stream_key,
        .subscriber,
    );
    defer allocator.free(subscriber_stream_id);
    var pipeline = media.Pipeline.init(allocator, 4);
    defer pipeline.deinit();
    var socket = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 3, .low = 3 },
        .{},
    );
    const server_address = socket.localAddress();
    const server_words = peer_mod.addressWords(server_address);
    var listener = try SrtUdpListener.init(
        allocator,
        io,
        socket,
        &registry,
        &pipeline,
        .{
            .local_socket_id = 0x5352_5400,
            .local_address = server_words,
            .local_port = server_address.getPort(),
            .advertised_cipher = .none,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .cookie_secret = "timer-budget-cookie-secret",
        },
        .{
            .track = media.Track.init(
                1,
                .video,
                .h264,
                .annexb_elementary,
                90_000,
            ),
            .local_initial_sequence = 500,
            .delivery_delay_us = 100,
        },
        .{
            .maximum_sessions = 4,
            .maximum_retransmission_bytes_per_poll = 1_500,
        },
    );
    defer listener.deinit();

    var publisher_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 4, .low = 4 },
        .{},
    );
    defer publisher_client.close(io);
    var subscriber_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 5, .low = 5 },
        .{},
    );
    defer subscriber_client.close(io);
    var publisher = try completeHandshake(
        allocator,
        io,
        &listener,
        &publisher_client,
        server_address,
        server_words,
        publisher_stream_id,
        0x7171_7171,
        100,
        100,
    );
    defer publisher.deinit();
    var subscriber = try completeHandshake(
        allocator,
        io,
        &listener,
        &subscriber_client,
        server_address,
        server_words,
        subscriber_stream_id,
        0x7272_7272,
        200,
        200,
    );
    defer subscriber.deinit();
    try std.testing.expectEqual(@as(usize, 2), listener.sessionCount());

    const payload: [100]u8 = @splat(0x52);
    for (listener.peers.items) |peer| {
        var message_number: u32 = 1;
        while (message_number <= 20) : (message_number += 1) {
            const wire = try peer.session.enqueueOutbound(allocator, .{
                .payload = &payload,
                .position = .single,
                .ordered = true,
                .message_number = message_number,
                .timestamp_microseconds = message_number,
                .enqueued_at_microseconds = 0,
            }, 1);
            allocator.free(wire);
        }
    }

    const first = try listener.pollTimers(100_000, 100_000, 0);
    try std.testing.expectEqual(@as(usize, 12), first.retransmissions);
    try std.testing.expectEqual(@as(usize, 1_392), first.retransmission_bytes);
    try std.testing.expectEqual(
        @as(u64, 12),
        listener.peers.items[0].session.stats().?.sender_packets_retransmitted,
    );
    try std.testing.expectEqual(
        @as(u64, 0),
        listener.peers.items[1].session.stats().?.sender_packets_retransmitted,
    );

    const second = try listener.pollTimers(100_000, 100_000, 0);
    try std.testing.expectEqual(@as(usize, 12), second.retransmissions);
    try std.testing.expectEqual(@as(usize, 1_392), second.retransmission_bytes);
    try std.testing.expectEqual(
        @as(u64, 12),
        listener.peers.items[0].session.stats().?.sender_packets_retransmitted,
    );
    try std.testing.expectEqual(
        @as(u64, 12),
        listener.peers.items[1].session.stats().?.sender_packets_retransmitted,
    );

    const third = try listener.pollTimers(100_000, 100_000, 0);
    try std.testing.expectEqual(@as(usize, 12), third.retransmissions);
    try std.testing.expectEqual(@as(usize, 1_392), third.retransmission_bytes);
    try std.testing.expectEqual(
        @as(u64, 20),
        listener.peers.items[0].session.stats().?.sender_packets_retransmitted,
    );
    try std.testing.expectEqual(
        @as(u64, 16),
        listener.peers.items[1].session.stats().?.sender_packets_retransmitted,
    );
    try std.testing.expectEqual(@as(u64, 3), listener.timer_polls);
    try std.testing.expectEqual(@as(u64, 36), listener.retransmissions_sent);
    try std.testing.expectEqual(@as(u64, 4_176), listener.retransmission_bytes_sent);
}

test "SRT UDP listener does not refresh idle activity for ignored controls" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var event_random = std.Random.DefaultPrng.init(6601);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        32,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(6602);
    var registry = registry_mod.Registry.init(
        allocator,
        2,
        4,
        2,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "ignored-control",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const publisher_stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        stream_key,
        .publisher,
    );
    defer allocator.free(publisher_stream_id);
    var pipeline = media.Pipeline.init(allocator, 4);
    defer pipeline.deinit();
    var socket = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 3, .low = 3 },
        .{},
    );
    const server_address = socket.localAddress();
    const server_words = peer_mod.addressWords(server_address);
    var listener = try SrtUdpListener.init(
        allocator,
        io,
        socket,
        &registry,
        &pipeline,
        .{
            .local_socket_id = 0x5352_5400,
            .local_address = server_words,
            .local_port = server_address.getPort(),
            .advertised_cipher = .none,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .cookie_secret = "ignored-control-cookie-secret",
        },
        .{
            .track = media.Track.init(
                1,
                .video,
                .h264,
                .annexb_elementary,
                90_000,
            ),
            .local_initial_sequence = 500,
            .delivery_delay_us = 100,
        },
        .{},
    );
    defer listener.deinit();
    var publisher_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 4, .low = 4 },
        .{},
    );
    defer publisher_client.close(io);
    var publisher = try completeHandshake(
        allocator,
        io,
        &listener,
        &publisher_client,
        server_address,
        server_words,
        publisher_stream_id,
        0x8181_8181,
        100,
        100,
    );
    defer publisher.deinit();
    var socket_ids: [1]u32 = undefined;
    try std.testing.expectEqual(@as(usize, 1), listener.sessionSocketIds(&socket_ids));
    try std.testing.expectEqual(
        @as(?u64, 550),
        listener.nextTimerDeadlineNs(300, 300, 250),
    );

    try sendControl(
        allocator,
        io,
        &publisher_client,
        server_address,
        socket_ids[0],
        .keepalive,
        0,
        400,
    );
    try std.testing.expectEqual(
        DispatchOutcome.control,
        try listener.receiveAndDispatch(400, 400),
    );
    try std.testing.expectEqual(
        @as(?u64, 650),
        listener.nextTimerDeadlineNs(400, 400, 250),
    );

    try sendControl(
        allocator,
        io,
        &publisher_client,
        server_address,
        socket_ids[0] +% 1,
        .keepalive,
        0,
        500,
    );
    const ignored = try listener.receiveAndDispatchBatch(500, 500, 1);
    try std.testing.expectEqual(@as(usize, 1), ignored.datagrams);
    try std.testing.expectEqual(@as(usize, 1), ignored.ignored);
    try std.testing.expectEqual(@as(usize, 1), listener.sessionCount());
    try std.testing.expectEqual(@as(u64, 1), listener.ignored_datagrams);
    try std.testing.expectEqual(
        @as(?u64, 650),
        listener.nextTimerDeadlineNs(500, 500, 250),
    );

    const alive = try listener.pollTimers(600, 600, 250);
    try std.testing.expectEqual(@as(usize, 0), alive.expired_peers);
    try std.testing.expectEqual(@as(usize, 1), listener.sessionCount());
    try std.testing.expectEqual(@as(u64, 1), listener.timer_polls);
    try std.testing.expectEqual(
        @as(?u64, 650),
        listener.nextTimerDeadlineNs(600, 600, 250),
    );

    const expired = try listener.pollTimers(700, 700, 250);
    try std.testing.expectEqual(@as(usize, 1), expired.expired_peers);
    try std.testing.expectEqual(@as(usize, 0), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    try std.testing.expectEqual(@as(u64, 1), listener.expired_peers);
    try std.testing.expectEqual(@as(u64, 2), listener.timer_polls);
    try std.testing.expectEqual(@as(usize, 0), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(
        @as(?u64, null),
        listener.nextTimerDeadlineNs(700, 700, 250),
    );
}

test "SRT UDP listener closes registry session after post-admission failure" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var event_random = std.Random.DefaultPrng.init(6801);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        32,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(6802);
    var registry = registry_mod.Registry.init(
        allocator,
        2,
        4,
        2,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "post-admission-failure",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const publisher_stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        stream_key,
        .publisher,
    );
    defer allocator.free(publisher_stream_id);
    var pipeline = media.Pipeline.init(allocator, 4);
    defer pipeline.deinit();
    var socket = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 3, .low = 3 },
        .{},
    );
    const server_address = socket.localAddress();
    const server_words = peer_mod.addressWords(server_address);
    var listener = try SrtUdpListener.init(
        allocator,
        io,
        socket,
        &registry,
        &pipeline,
        .{
            .local_socket_id = 0x5352_5400,
            .local_address = server_words,
            .local_port = server_address.getPort(),
            .advertised_cipher = .none,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .cookie_secret = "post-admission-failure-secret",
        },
        .{
            .track = media.Track.init(
                1,
                .video,
                .h264,
                .annexb_elementary,
                90_000,
            ),
            .local_initial_sequence = 500,
            .delivery_delay_us = 100,
        },
        .{},
    );
    defer listener.deinit();
    var publisher_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 4, .low = 4 },
        .{},
    );
    defer publisher_client.close(io);
    var publisher = try completeHandshake(
        allocator,
        io,
        &listener,
        &publisher_client,
        server_address,
        server_words,
        publisher_stream_id,
        0x9494_9494,
        100,
        100,
    );
    defer publisher.deinit();
    try std.testing.expectEqual(@as(usize, 1), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 1), registry.sessionCount());
    try std.testing.expectEqual(@as(usize, 1), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(
        registry_mod.StreamState.ready,
        registry.streamByKey(&stream_key).?.state,
    );
    var socket_ids: [1]u32 = undefined;
    try std.testing.expectEqual(@as(usize, 1), listener.sessionSocketIds(&socket_ids));

    try sendMedia(
        allocator,
        io,
        &publisher_client,
        server_address,
        socket_ids[0] +% 1,
        100,
        600,
        1,
        "bad-destination",
    );
    try std.testing.expectError(
        error.UnexpectedPacket,
        listener.receiveAndDispatch(700, 700),
    );
    try std.testing.expectEqual(@as(usize, 0), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    try std.testing.expectEqual(@as(usize, 0), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(
        registry_mod.StreamState.draining,
        registry.streamByKey(&stream_key).?.state,
    );
    const cache_stats = listener.cacheStats();
    try std.testing.expectEqual(@as(usize, 0), cache_stats.cached_pipelines);
}

test "SRT UDP listener rotates subscribers under a shared packet budget" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var event_random = std.Random.DefaultPrng.init(6701);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        32,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(6702);
    var registry = registry_mod.Registry.init(
        allocator,
        2,
        4,
        2,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "shared-subscriber-budget",
    };
    const stream = try registry.createStream(.{ .key = stream_key }, 1);
    const publisher_stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        stream_key,
        .publisher,
    );
    defer allocator.free(publisher_stream_id);
    const subscriber_stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        stream_key,
        .subscriber,
    );
    defer allocator.free(subscriber_stream_id);
    var pipeline = media.Pipeline.init(allocator, 4);
    defer pipeline.deinit();
    var socket = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 3, .low = 3 },
        .{},
    );
    const server_address = socket.localAddress();
    const server_words = peer_mod.addressWords(server_address);
    var listener = try SrtUdpListener.init(
        allocator,
        io,
        socket,
        &registry,
        &pipeline,
        .{
            .local_socket_id = 0x5352_5400,
            .local_address = server_words,
            .local_port = server_address.getPort(),
            .advertised_cipher = .none,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .cookie_secret = "shared-subscriber-budget-secret",
        },
        .{
            .track = media.Track.init(
                1,
                .video,
                .h264,
                .annexb_elementary,
                90_000,
            ),
            .local_initial_sequence = 500,
            .delivery_delay_us = 100,
        },
        .{
            .maximum_sessions = 4,
            .maximum_subscriber_frames = 4,
            .maximum_subscriber_payload_bytes = 1024 * 1024,
            .maximum_subscriber_packets_per_poll = 4,
            .maximum_subscriber_bytes_per_poll = 1024 * 1024,
            .maximum_total_subscriber_packets_per_poll = 1,
            .maximum_total_subscriber_bytes_per_poll = 1024 * 1024,
        },
    );
    defer listener.deinit();
    var publisher_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 4, .low = 4 },
        .{},
    );
    defer publisher_client.close(io);
    var first_subscriber_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 5, .low = 5 },
        .{},
    );
    defer first_subscriber_client.close(io);
    var second_subscriber_client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 6, .low = 6 },
        .{},
    );
    defer second_subscriber_client.close(io);
    var publisher = try completeHandshake(
        allocator,
        io,
        &listener,
        &publisher_client,
        server_address,
        server_words,
        publisher_stream_id,
        0x9191_9191,
        100,
        100,
    );
    defer publisher.deinit();
    var first_subscriber = try completeHandshake(
        allocator,
        io,
        &listener,
        &first_subscriber_client,
        server_address,
        server_words,
        subscriber_stream_id,
        0x9292_9292,
        1_000,
        200,
    );
    defer first_subscriber.deinit();
    var second_subscriber = try completeHandshake(
        allocator,
        io,
        &listener,
        &second_subscriber_client,
        server_address,
        server_words,
        subscriber_stream_id,
        0x9393_9393,
        2_000,
        300,
    );
    defer second_subscriber.deinit();

    var payload = try @import("rivulet-net").Packet.allocate(allocator, 16);
    defer payload.release();
    @memset(payload.bytes(), 0x53);
    var frame: media.Frame = .{
        .track_id = 1,
        .sequence = 1,
        .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
        .duration_ticks = 0,
        .wallclock_ns = std.time.ns_per_s,
        .flags = .{ .keyframe = true },
        .payload = payload,
    };
    const tracks = [_]media.Track{media.Track.init(
        1,
        .video,
        .h264,
        .annexb_elementary,
        90_000,
    )};
    const stream_pipeline = try listener.stream_pipelines.acquire(stream.id);
    try stream_pipeline.publish(&frame, &tracks);
    try listener.stream_pipelines.release(stream.id);
    const queued = listener.subscriberStats();
    try std.testing.expectEqual(@as(u64, 2), queued.frames_enqueued);
    try std.testing.expectEqual(@as(u64, 0), queued.frames_sent);

    const first = try listener.pollTimers(100, 100, 0);
    try std.testing.expectEqual(@as(usize, 1), first.subscriber_frames);
    try std.testing.expectEqual(@as(usize, 1), first.subscriber_packets);
    try expectSubscriberPayload(
        allocator,
        io,
        &first_subscriber_client,
        500,
        payload.bytes(),
    );

    const second = try listener.pollTimers(100, 100, 0);
    try std.testing.expectEqual(@as(usize, 1), second.subscriber_frames);
    try std.testing.expectEqual(@as(usize, 1), second.subscriber_packets);
    try expectSubscriberPayload(
        allocator,
        io,
        &second_subscriber_client,
        500,
        payload.bytes(),
    );

    const drained = try listener.pollTimers(100, 100, 0);
    try std.testing.expectEqual(@as(usize, 0), drained.subscriber_frames);
    const stats = listener.subscriberStats();
    try std.testing.expectEqual(@as(u64, 2), stats.frames_sent);
    try std.testing.expectEqual(@as(u64, 2), stats.packets_sent);
}

test "SRT UDP listener sends shutdown during graceful close" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var event_random = std.Random.DefaultPrng.init(6301);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        16,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(6302);
    var registry = registry_mod.Registry.init(
        allocator,
        2,
        2,
        2,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "graceful-close",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const publisher_stream_id = try crypto.srt_stream_id.formatStreamId(
        allocator,
        stream_key,
        .publisher,
    );
    defer allocator.free(publisher_stream_id);
    var pipeline = media.Pipeline.init(allocator, 2);
    defer pipeline.deinit();
    var socket = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 8, .low = 8 },
        .{},
    );
    const server_address = socket.localAddress();
    const server_words = peer_mod.addressWords(server_address);
    var listener = try SrtUdpListener.init(
        allocator,
        io,
        socket,
        &registry,
        &pipeline,
        .{
            .local_socket_id = 0x5352_5400,
            .local_address = server_words,
            .local_port = server_address.getPort(),
            .advertised_cipher = .none,
            .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
            .maximum_flow_window = 1_024,
            .cookie_secret = "graceful-close-cookie-secret",
        },
        .{
            .track = media.Track.init(
                1,
                .video,
                .h264,
                .annexb_elementary,
                90_000,
            ),
            .local_initial_sequence = 500,
            .delivery_delay_us = 100,
        },
        .{
            .maximum_sessions = 1,
            .maximum_subscriber_frames = 16,
            .maximum_subscriber_payload_bytes = 1024 * 1024,
            .maximum_subscriber_packets_per_poll = 1,
            .maximum_subscriber_bytes_per_poll = 1024 * 1024,
        },
    );
    defer listener.deinit();
    var client = try net.UdpSession.bind(
        io,
        .{ .ip6 = .loopback(0) },
        .{ .high = 9, .low = 9 },
        .{},
    );
    defer client.close(io);
    var caller = try completeHandshake(
        allocator,
        io,
        &listener,
        &client,
        server_address,
        server_words,
        publisher_stream_id,
        0x5555_5555,
        100,
        100,
    );
    defer caller.deinit();

    const outcome = try listener.closeAll(.{ .now_us = 1_000, .now_ns = 1_000_000 });
    try std.testing.expectEqual(@as(usize, 1), outcome.peers_closed);
    try std.testing.expectEqual(@as(usize, 1), outcome.shutdowns_sent);
    var shutdown_packet = try client.receive(io, allocator, 65_535);
    defer shutdown_packet.packet.release();
    const parsed = try rivulet_srt.framing.parseExact(shutdown_packet.packet.bytes());
    try std.testing.expect(parsed == .control);
    try std.testing.expectEqual(rivulet_srt.framing.ControlType.shutdown, parsed.control.control_type);
    try std.testing.expectEqual(@as(usize, 0), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    try std.testing.expectEqual(
        registry_mod.StreamState.draining,
        registry.streamByKey(&stream_key).?.state,
    );
}

fn expectSubscriberPayload(
    allocator: std.mem.Allocator,
    io: std.Io,
    client: *net.UdpSession,
    expected_sequence: u32,
    expected_payload: []const u8,
) !void {
    var subscriber_frame = try client.receive(io, allocator, 65_535);
    defer subscriber_frame.packet.release();
    const parsed_frame = try rivulet_srt.framing.parseExact(subscriber_frame.packet.bytes());
    try std.testing.expect(parsed_frame == .data);
    try std.testing.expectEqual(expected_sequence, parsed_frame.data.sequence);
    try std.testing.expectEqualStrings(expected_payload, parsed_frame.data.payload);
}

fn expectRejectedHandshake(
    allocator: std.mem.Allocator,
    io: std.Io,
    listener: *SrtUdpListener,
    client: *net.UdpSession,
    server_address: Address,
    server_words: [4]u32,
    stream_id: []const u8,
    caller_socket_id: u32,
    initial_sequence: u32,
    now: u64,
) !void {
    var caller = try rivulet_srt.handshake.CallerHandshake.init(.{
        .caller_socket_id = caller_socket_id,
        .initial_sequence = initial_sequence,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = stream_id,
        .advertised_cipher = .none,
    });
    defer caller.deinit();
    var induction = try caller.start(allocator, now, @intCast(now));
    defer induction.deinit(allocator);
    try client.send(io, server_address, induction.wire);
    try std.testing.expectEqual(
        DispatchOutcome.handshake_progress,
        try listener.receiveAndDispatch(now, now),
    );
    var reply = try client.receive(io, allocator, 65_535);
    defer reply.packet.release();
    var conclusion = (try caller.handleResponse(
        allocator,
        reply.packet.bytes(),
        server_words,
        now + 100,
        @intCast(now + 100),
    )).?;
    defer conclusion.deinit(allocator);
    try client.send(io, server_address, conclusion.wire);
    try std.testing.expectEqual(
        DispatchOutcome.handshake_progress,
        try listener.receiveAndDispatch(now + 200, now + 200),
    );
    var rejected = try client.receive(io, allocator, 65_535);
    defer rejected.packet.release();
    try std.testing.expect(
        (try caller.handleResponse(
            allocator,
            rejected.packet.bytes(),
            server_words,
            now + 300,
            @intCast(now + 300),
        )) == null,
    );
    try std.testing.expectEqual(
        rivulet_srt.handshake.CallerState.rejected,
        caller.state,
    );
}

fn completeHandshake(
    allocator: std.mem.Allocator,
    io: std.Io,
    listener: *SrtUdpListener,
    client: *net.UdpSession,
    server_address: Address,
    server_words: [4]u32,
    stream_id: []const u8,
    caller_socket_id: u32,
    initial_sequence: u32,
    now: u64,
) !rivulet_srt.handshake.CallerHandshake {
    var caller = try rivulet_srt.handshake.CallerHandshake.init(.{
        .caller_socket_id = caller_socket_id,
        .initial_sequence = initial_sequence,
        .maximum_transmission_unit = rivulet_srt.framing.max_mtu,
        .maximum_flow_window = 1_024,
        .stream_id = stream_id,
        .advertised_cipher = .none,
    });
    errdefer caller.deinit();
    var induction = try caller.start(allocator, now, @intCast(now));
    defer induction.deinit(allocator);
    try client.send(io, server_address, induction.wire);
    try std.testing.expectEqual(
        DispatchOutcome.handshake_progress,
        try listener.receiveAndDispatch(now, now),
    );
    var reply = try client.receive(io, allocator, 65_535);
    defer reply.packet.release();
    var conclusion = (try caller.handleResponse(
        allocator,
        reply.packet.bytes(),
        server_words,
        now + 100,
        @intCast(now + 100),
    )).?;
    defer conclusion.deinit(allocator);
    try client.send(io, server_address, conclusion.wire);
    try std.testing.expectEqual(
        DispatchOutcome.established,
        try listener.receiveAndDispatch(now + 200, now + 200),
    );
    var accepted = try client.receive(io, allocator, 65_535);
    defer accepted.packet.release();
    try std.testing.expect(
        (try caller.handleResponse(
            allocator,
            accepted.packet.bytes(),
            server_words,
            now + 300,
            @intCast(now + 300),
        )) == null,
    );
    return caller;
}

fn sendMedia(
    allocator: std.mem.Allocator,
    io: std.Io,
    client: *net.UdpSession,
    destination: Address,
    destination_socket_id: u32,
    sequence: u32,
    timestamp: u32,
    message_number: u32,
    payload: []const u8,
) !void {
    const wire = try rivulet_srt.framing.encodeData(allocator, .{
        .sequence = sequence,
        .position = .single,
        .ordered = true,
        .retransmitted = false,
        .encryption = .none,
        .message_number = message_number,
        .timestamp_microseconds = timestamp,
        .destination_socket_id = destination_socket_id,
        .payload = payload,
    });
    defer allocator.free(wire);
    try client.send(io, destination, wire);
}

fn sendControl(
    allocator: std.mem.Allocator,
    io: std.Io,
    client: *net.UdpSession,
    destination: Address,
    destination_socket_id: u32,
    control_type: rivulet_srt.framing.ControlType,
    type_specific_info: u32,
    timestamp_microseconds: u32,
) !void {
    const wire = try rivulet_srt.framing.encodeControl(allocator, .{
        .control_type = control_type,
        .subtype = 0,
        .type_specific_info = type_specific_info,
        .timestamp_microseconds = timestamp_microseconds,
        .destination_socket_id = destination_socket_id,
        .payload = &.{},
    });
    defer allocator.free(wire);
    try client.send(io, destination, wire);
}
