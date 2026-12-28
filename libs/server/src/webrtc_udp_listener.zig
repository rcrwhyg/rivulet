const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const crypto = @import("rivulet-crypto-transport");
const session_mod = @import("webrtc_session.zig");
const peer_mod = @import("webrtc_udp_peer.zig");
const metrics_source = @import("metrics_source.zig");

pub const Address = net.Address;
pub const DispatchOutcome = peer_mod.DispatchOutcome;
pub const SessionFactoryError = session_mod.InitError || session_mod.RegistryError;

/// Creates one registry session when a previously unseen UDP source endpoint
/// has no matching pending signaling session. The factory must return an
/// initialized session whose offer has already been handled; the listener owns
/// and destroys it.
pub const SessionFactory = struct {
    context: *anyopaque,
    create: *const fn (
        context: *anyopaque,
        allocator: std.mem.Allocator,
        source: Address,
        now_ns: u64,
    ) SessionFactoryError!*session_mod.WebRtcRegistrySession,
};

pub const BatchOutcome = struct {
    datagrams: usize = 0,
    stun: usize = 0,
    dtls: usize = 0,
    dtls_established: usize = 0,
    media: usize = 0,
    control: usize = 0,
    ignored: usize = 0,
};

pub const TimerOutcome = struct {
    peers_polled: usize = 0,
    dtls_retransmissions: usize = 0,
    dtls_retransmission_exhaustions: usize = 0,
    data_channel_retransmissions: usize = 0,
    sender_reports_due: usize = 0,
    receiver_reports_due: usize = 0,
    feedback_due: usize = 0,
    keyframe_requests_due: usize = 0,
    consent_expired: usize = 0,
    expired_peers: usize = 0,
};

pub const CloseOutcome = struct {
    peers_closed: usize = 0,
    pending_sessions_closed: usize = 0,
};

pub const Stats = struct {
    sessions: usize = 0,
    pending_sessions: usize = 0,
    datagrams_received: u64 = 0,
    datagrams_sent: u64 = 0,
    stun_requests: u64 = 0,
    dtls_datagrams_received: u64 = 0,
    media_datagrams_received: u64 = 0,
    data_channel_datagrams_received: u64 = 0,
    data_channel_datagrams_sent: u64 = 0,
    data_channel_messages_received: u64 = 0,
    data_channel_messages_dropped: u64 = 0,
    ignored_datagrams: u64 = 0,
    dtls_retransmissions_sent: u64 = 0,
    data_channel_retransmissions_sent: u64 = 0,
    expired_peers: u64 = 0,
    consent_expired_peers: u64 = 0,
    peers_closed: u64 = 0,
    pending_sessions_closed: u64 = 0,
};

pub const Options = struct {
    maximum_sessions: usize = 256,
    dtls: peer_mod.Options = .{},

    pub fn validate(self: *const Options) error{InvalidArgument}!void {
        if (self.maximum_sessions == 0 or self.maximum_sessions > 1_024) {
            return error.InvalidArgument;
        }
        try self.dtls.validate();
    }
};

const Peer = struct {
    address: Address,
    session: *session_mod.WebRtcRegistrySession,
    adapter: peer_mod.WebRtcUdpPeerAdapter,
    last_activity_ns: u64,
    dtls_exhaustion_reported: bool = false,
    relay: bool = false,
};

/// A bounded multi-peer WebRTC UDP listener. Protocol state remains in the
/// sans-I/O registry sessions; this adapter owns one shared socket, an optional
/// relay sender for TURN-delivered peers, the source-endpoint peer map, pending
/// WHIP/WHEP sessions promoted by ICE ufrag, factory fallback admission,
/// DTLS/SRTP/DataChannel routing, timer polling, idle expiry and cleanup.
pub const WebRtcUdpListener = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: net.UdpSession,
    factory: SessionFactory,
    options: Options,
    protocol_metrics: metrics_source.ProtocolMetricsRegistry,
    relay_sender: ?peer_mod.PeerSender = null,
    peers: std.ArrayListUnmanaged(*Peer) = .empty,
    pending_sessions: std.ArrayListUnmanaged(*session_mod.WebRtcRegistrySession) = .empty,
    timer_peer_cursor: usize = 0,
    datagrams_received: u64 = 0,
    ignored_datagrams: u64 = 0,
    expired_peers: u64 = 0,
    consent_expired_peers: u64 = 0,
    peers_closed: u64 = 0,
    pending_sessions_closed: u64 = 0,
    retired_datagrams_sent: u64 = 0,
    retired_stun_requests: u64 = 0,
    retired_dtls_datagrams_received: u64 = 0,
    retired_media_datagrams_received: u64 = 0,
    retired_dtls_retransmissions_sent: u64 = 0,
    retired_data_channel_datagrams_received: u64 = 0,
    retired_data_channel_datagrams_sent: u64 = 0,
    retired_data_channel_messages_received: u64 = 0,
    retired_data_channel_messages_dropped: u64 = 0,
    retired_data_channel_retransmissions_sent: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        socket: net.UdpSession,
        factory: SessionFactory,
        options: Options,
    ) error{InvalidArgument}!WebRtcUdpListener {
        try options.validate();
        return .{
            .allocator = allocator,
            .io = io,
            .socket = socket,
            .factory = factory,
            .options = options,
            .protocol_metrics = metrics_source.ProtocolMetricsRegistry.init(
                allocator,
                options.maximum_sessions,
            ),
        };
    }

    pub fn deinit(self: *WebRtcUdpListener) void {
        while (self.peers.items.len != 0) {
            const now_ns = self.peers.items[0].last_activity_ns;
            self.destroyPeerAt(0, now_ns) catch {};
        }
        while (self.pending_sessions.items.len != 0) {
            const session = self.pending_sessions.orderedRemove(0);
            self.destroySession(session, 0) catch {};
        }
        self.peers.deinit(self.allocator);
        self.pending_sessions.deinit(self.allocator);
        self.protocol_metrics.deinit();
        self.socket.close(self.io);
        self.* = undefined;
    }

    pub fn localAddress(self: *const WebRtcUdpListener) Address {
        return self.socket.localAddress();
    }

    pub fn fileDescriptor(self: *const WebRtcUdpListener) std.posix.fd_t {
        return self.socket.socket.handle;
    }

    pub fn sessionCount(self: *const WebRtcUdpListener) usize {
        return self.peers.items.len;
    }

    pub fn pendingSessionCount(self: *const WebRtcUdpListener) usize {
        return self.pending_sessions.items.len;
    }

    /// Transfers ownership of an offered session to the listener until a STUN
    /// Binding request carrying its local ICE ufrag promotes it to an active
    /// peer. On error the caller retains ownership.
    pub fn registerPendingSession(
        self: *WebRtcUdpListener,
        session: *session_mod.WebRtcRegistrySession,
    ) !void {
        if (session.state != .offered) return error.UnexpectedState;
        const ufrag = session.localIceUfrag();
        if (ufrag.len == 0) return error.InvalidArgument;
        for (self.pending_sessions.items) |pending| {
            if (std.mem.eql(u8, pending.localIceUfrag(), ufrag)) {
                return error.InvalidArgument;
            }
        }
        for (self.peers.items) |peer| {
            if (std.mem.eql(u8, peer.session.localIceUfrag(), ufrag)) {
                return error.InvalidArgument;
            }
        }
        if (self.peers.items.len + self.pending_sessions.items.len >=
            self.options.maximum_sessions)
        {
            return error.OutOfCapacity;
        }
        try self.pending_sessions.append(self.allocator, session);
    }

    /// Closes and releases a pending session that has not yet sent ICE traffic.
    /// Returns false when the resource id is unknown.
    pub fn cancelPendingSession(
        self: *WebRtcUdpListener,
        resource_id: core.StableId,
        now_ns: u64,
    ) !bool {
        for (self.pending_sessions.items, 0..) |pending, index| {
            if (!pending.resourceId().eql(resource_id)) continue;
            _ = self.pending_sessions.orderedRemove(index);
            self.pending_sessions_closed += 1;
            try self.destroySession(pending, now_ns);
            return true;
        }
        return false;
    }

    /// Closes either a pending signaling session or an active source-bound peer
    /// by its public resource id.
    pub fn closeSession(
        self: *WebRtcUdpListener,
        resource_id: core.StableId,
        now_ns: u64,
    ) !bool {
        if (try self.cancelPendingSession(resource_id, now_ns)) return true;
        for (self.peers.items, 0..) |peer, index| {
            if (!peer.session.resourceId().eql(resource_id)) continue;
            try self.destroyPeerAt(index, now_ns);
            return true;
        }
        return false;
    }

    pub fn protocolMetrics(
        self: *WebRtcUdpListener,
    ) *metrics_source.ProtocolMetricsRegistry {
        return &self.protocol_metrics;
    }

    pub fn protocolMetricSourceCount(self: *const WebRtcUdpListener) usize {
        return self.protocol_metrics.count();
    }

    pub fn sessionForAddress(
        self: *WebRtcUdpListener,
        address: Address,
    ) ?*session_mod.WebRtcRegistrySession {
        const peer = self.findPeer(&address) orelse return null;
        return peer.session;
    }

    pub fn hasResource(
        self: *const WebRtcUdpListener,
        resource_id: core.StableId,
    ) bool {
        for (self.pending_sessions.items) |session| {
            if (session.resourceId().eql(resource_id)) return true;
        }
        for (self.peers.items) |peer| {
            if (peer.session.resourceId().eql(resource_id)) return true;
        }
        return false;
    }

    pub fn sessionForResource(
        self: *WebRtcUdpListener,
        resource_id: core.StableId,
    ) ?*session_mod.WebRtcRegistrySession {
        for (self.pending_sessions.items) |session| {
            if (session.resourceId().eql(resource_id)) return session;
        }
        for (self.peers.items) |peer| {
            if (peer.session.resourceId().eql(resource_id)) return peer.session;
        }
        return null;
    }

    pub fn sessionAddresses(self: *const WebRtcUdpListener, output: []Address) usize {
        var written: usize = 0;
        for (self.peers.items) |peer| {
            if (written >= output.len) break;
            output[written] = peer.address;
            written += 1;
        }
        return written;
    }

    /// Installs the outbound transport used for relayed peers. Existing
    /// socket-backed peers are unaffected.
    pub fn setRelaySender(
        self: *WebRtcUdpListener,
        sender: ?peer_mod.PeerSender,
    ) void {
        self.relay_sender = sender;
    }

    pub fn sendToPeer(
        self: *WebRtcUdpListener,
        address: Address,
        wire: []const u8,
        now_us: u64,
    ) !void {
        const peer = self.findPeer(&address) orelse return error.UnknownPeer;
        try peer.adapter.sendToPeer(wire, now_us);
    }

    pub fn openDataChannel(
        self: *WebRtcUdpListener,
        address: Address,
        message: crypto.webrtc_dcep.OpenMessage,
        now_us: u64,
    ) !u16 {
        const peer = self.findPeer(&address) orelse return error.UnknownPeer;
        return peer.adapter.openDataChannel(message, now_us);
    }

    pub fn sendDataChannelMessage(
        self: *WebRtcUdpListener,
        address: Address,
        request: crypto.webrtc_datachannel.SendMessageRequest,
        now_us: u64,
    ) !usize {
        const peer = self.findPeer(&address) orelse return error.UnknownPeer;
        return peer.adapter.sendDataChannelMessage(request, now_us);
    }

    pub fn closeDataChannel(
        self: *WebRtcUdpListener,
        address: Address,
        stream_id: u16,
        now_us: u64,
    ) !void {
        const peer = self.findPeer(&address) orelse return error.UnknownPeer;
        return peer.adapter.closeDataChannel(stream_id, now_us);
    }

    pub fn takeDataChannelMessage(
        self: *WebRtcUdpListener,
        address: Address,
    ) ?crypto.webrtc_datachannel.ReceivedMessage {
        const peer = self.findPeer(&address) orelse return null;
        return peer.adapter.takeDataChannelMessage();
    }

    pub fn dataChannelInboxCount(
        self: *const WebRtcUdpListener,
        address: Address,
    ) usize {
        const peer = self.findPeer(&address) orelse return 0;
        return peer.adapter.dataChannelInboxCount();
    }

    pub fn dataChannelEstablished(
        self: *const WebRtcUdpListener,
        address: Address,
    ) bool {
        const peer = self.findPeer(&address) orelse return false;
        return peer.adapter.dataChannelEstablished();
    }

    pub fn nextTimerDeadlineNs(
        self: *const WebRtcUdpListener,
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
            if (peer.adapter.nextTimerDeadlineUs()) |deadline_us| {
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

    pub fn stats(self: *const WebRtcUdpListener) Stats {
        var snapshot: Stats = .{
            .sessions = self.peers.items.len,
            .pending_sessions = self.pending_sessions.items.len,
            .datagrams_received = self.datagrams_received,
            .datagrams_sent = self.retired_datagrams_sent,
            .stun_requests = self.retired_stun_requests,
            .dtls_datagrams_received = self.retired_dtls_datagrams_received,
            .media_datagrams_received = self.retired_media_datagrams_received,
            .data_channel_datagrams_received = self.retired_data_channel_datagrams_received,
            .data_channel_datagrams_sent = self.retired_data_channel_datagrams_sent,
            .data_channel_messages_received = self.retired_data_channel_messages_received,
            .data_channel_messages_dropped = self.retired_data_channel_messages_dropped,
            .ignored_datagrams = self.ignored_datagrams,
            .dtls_retransmissions_sent = self.retired_dtls_retransmissions_sent,
            .data_channel_retransmissions_sent = self.retired_data_channel_retransmissions_sent,
            .expired_peers = self.expired_peers,
            .consent_expired_peers = self.consent_expired_peers,
            .peers_closed = self.peers_closed,
            .pending_sessions_closed = self.pending_sessions_closed,
        };
        for (self.peers.items) |peer| {
            snapshot.datagrams_sent += peer.adapter.datagrams_sent;
            snapshot.stun_requests += peer.adapter.stun_requests;
            snapshot.dtls_datagrams_received +=
                peer.adapter.dtls_datagrams_received;
            snapshot.media_datagrams_received +=
                peer.adapter.media_datagrams_received;
            snapshot.data_channel_datagrams_received +=
                peer.adapter.data_channel_datagrams_received;
            snapshot.data_channel_datagrams_sent +=
                peer.adapter.data_channel_datagrams_sent;
            snapshot.data_channel_messages_received +=
                peer.adapter.data_channel_messages_received;
            snapshot.data_channel_messages_dropped +=
                peer.adapter.data_channel_messages_dropped;
            snapshot.dtls_retransmissions_sent +=
                peer.adapter.dtls_retransmissions_sent;
            snapshot.data_channel_retransmissions_sent +=
                peer.adapter.data_channel_retransmissions_sent;
        }
        return snapshot;
    }

    pub fn closeAll(
        self: *WebRtcUdpListener,
        now_ns: u64,
    ) !CloseOutcome {
        const before = self.peers_closed;
        const pending_before = self.pending_sessions_closed;
        while (self.peers.items.len != 0) {
            try self.destroyPeerAt(0, now_ns);
        }
        while (self.pending_sessions.items.len != 0) {
            const session = self.pending_sessions.orderedRemove(0);
            self.pending_sessions_closed += 1;
            try self.destroySession(session, now_ns);
        }
        self.timer_peer_cursor = 0;
        return .{
            .peers_closed = self.peers_closed - before,
            .pending_sessions_closed = self.pending_sessions_closed - pending_before,
        };
    }

    pub fn receiveAndDispatch(
        self: *WebRtcUdpListener,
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
        self: *WebRtcUdpListener,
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
        self: *WebRtcUdpListener,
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

    pub fn pollTimers(
        self: *WebRtcUdpListener,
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
                self.expired_peers += 1;
                outcome.expired_peers += 1;
                continue;
            }
            expire_index += 1;
        }
        if (self.peers.items.len == 0) {
            self.timer_peer_cursor = 0;
            return outcome;
        }

        const start = self.timer_peer_cursor % self.peers.items.len;
        const initial_count = self.peers.items.len;
        var offset: usize = 0;
        while (offset < initial_count) : (offset += 1) {
            const index = (start + offset) % initial_count;
            const peer = self.peers.items[index];
            const timer = peer.adapter.pollTimers(now_us) catch |err| {
                try self.destroyPeerAt(index, now_ns);
                return err;
            };
            outcome.peers_polled += 1;
            if (timer.dtls_retransmitted) {
                outcome.dtls_retransmissions += 1;
            }
            if (timer.dtls_retransmission_exhausted and
                !peer.dtls_exhaustion_reported)
            {
                outcome.dtls_retransmission_exhaustions += 1;
                peer.dtls_exhaustion_reported = true;
            } else if (!peer.adapter.dtlsRetransmissionExhausted()) {
                peer.dtls_exhaustion_reported = false;
            }
            if (timer.data_channel_retransmitted) {
                outcome.data_channel_retransmissions += 1;
            }
            if (timer.media.consent_expired) {
                outcome.consent_expired += 1;
                self.consent_expired_peers += 1;
            }
            if (timer.media.rtcp.sender_report) {
                outcome.sender_reports_due += 1;
            }
            if (timer.media.rtcp.receiver_report) {
                outcome.receiver_reports_due += 1;
            }
            if (timer.media.rtcp.feedback) {
                outcome.feedback_due += 1;
            }
            if (timer.media.keyframe_request != null) {
                outcome.keyframe_requests_due += 1;
            }
        }

        var remove_index: usize = 0;
        while (remove_index < self.peers.items.len) {
            const peer = self.peers.items[remove_index];
            if (peer.adapter.peerTerminated()) {
                try self.destroyPeerAt(remove_index, now_ns);
                continue;
            }
            remove_index += 1;
        }
        self.timer_peer_cursor = if (self.peers.items.len == 0)
            0
        else
            (start + 1) % self.peers.items.len;
        return outcome;
    }

    fn dispatchReceived(
        self: *WebRtcUdpListener,
        received: *net.ReceivedPacket,
        now_us: u64,
        now_ns: u64,
    ) !DispatchOutcome {
        self.datagrams_received += 1;
        var promoted_pending = false;
        const peer = self.findPeer(&received.source) orelse blk: {
            if (self.takePendingForDatagram(received.packet.bytes())) |pending| {
                promoted_pending = true;
                break :blk try self.attachPeer(received.source, pending, now_ns, false);
            }
            break :blk try self.createPeer(received.source, now_ns, false);
        };
        return self.dispatchPeerDatagram(
            peer,
            received.packet.bytes(),
            received.source,
            now_us,
            now_ns,
            promoted_pending,
        );
    }

    /// Dispatches a datagram delivered by an external relay transport (for
    /// example a TURN Data indication or ChannelData payload). The source is
    /// the remote peer endpoint reported by the relay, not the relay server.
    pub fn dispatchRelayedFromSource(
        self: *WebRtcUdpListener,
        input: []const u8,
        source: Address,
        now_us: u64,
        now_ns: u64,
    ) !DispatchOutcome {
        if (self.relay_sender == null) return error.RelayNotConfigured;
        self.datagrams_received += 1;
        var promoted_pending = false;
        const peer = self.findPeer(&source) orelse blk: {
            if (self.takePendingForDatagram(input)) |pending| {
                promoted_pending = true;
                break :blk try self.attachPeer(source, pending, now_ns, true);
            }
            break :blk try self.createPeer(source, now_ns, true);
        };
        return self.dispatchPeerDatagram(
            peer,
            input,
            source,
            now_us,
            now_ns,
            promoted_pending,
        );
    }

    fn dispatchPeerDatagram(
        self: *WebRtcUdpListener,
        peer: *Peer,
        input: []const u8,
        source: Address,
        now_us: u64,
        now_ns: u64,
        promoted_pending: bool,
    ) !DispatchOutcome {
        const outcome = peer.adapter.dispatchFromSource(
            input,
            source,
            now_us,
        ) catch |err| {
            if (promoted_pending and peer.session.state == .offered) {
                self.restorePendingPeer(peer, now_ns) catch |cleanup_err| {
                    return cleanup_err;
                };
                return err;
            }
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
        if (peer.adapter.peerTerminated()) {
            try self.removePeer(peer.address, now_ns);
        }
        return outcome;
    }

    fn restorePendingPeer(
        self: *WebRtcUdpListener,
        peer: *Peer,
        now_ns: u64,
    ) !void {
        for (self.peers.items, 0..) |candidate, index| {
            if (candidate != peer) continue;
            _ = self.peers.orderedRemove(index);
            const session = peer.session;
            _ = session.unregisterMetrics();
            peer.adapter.deinit();
            self.allocator.destroy(peer);
            self.pending_sessions.append(self.allocator, session) catch |err| {
                self.destroySession(session, now_ns) catch {};
                return err;
            };
            return;
        }
        return error.InvalidState;
    }

    fn createPeer(
        self: *WebRtcUdpListener,
        address: Address,
        now_ns: u64,
        relay: bool,
    ) !*Peer {
        if (self.peers.items.len + self.pending_sessions.items.len >=
            self.options.maximum_sessions)
        {
            return error.OutOfCapacity;
        }
        const session = try self.factory.create(
            self.factory.context,
            self.allocator,
            address,
            now_ns,
        );
        return self.attachPeer(address, session, now_ns, relay);
    }

    fn attachPeer(
        self: *WebRtcUdpListener,
        address: Address,
        session: *session_mod.WebRtcRegistrySession,
        now_ns: u64,
        relay: bool,
    ) !*Peer {
        if (relay and self.relay_sender == null) return error.RelayNotConfigured;
        if (session.state == .closed or session.state == .failed) {
            self.destroySession(session, now_ns) catch {};
            return error.InvalidState;
        }

        const peer = self.allocator.create(Peer) catch |err| {
            self.destroySession(session, now_ns) catch {};
            return err;
        };
        errdefer self.allocator.destroy(peer);
        errdefer self.destroySession(session, now_ns) catch {};
        peer.* = .{
            .address = address,
            .session = session,
            .adapter = if (relay)
                peer_mod.WebRtcUdpPeerAdapter.initRelay(
                    self.allocator,
                    self.io,
                    session,
                    self.relay_sender.?,
                )
            else
                peer_mod.WebRtcUdpPeerAdapter.initBorrowed(
                    self.allocator,
                    self.io,
                    self.socket,
                    session,
                ),
            .last_activity_ns = now_ns,
            .relay = relay,
        };
        try peer.adapter.setDtlsRetransmissionPolicy(
            self.options.dtls.initial_dtls_retry_us,
            self.options.dtls.maximum_dtls_retry_us,
            self.options.dtls.maximum_dtls_retransmits,
        );
        if (session.dtlsTransport()) |transport| {
            if (transport.currentDtlsState() == .initial) {
                var started = try transport.startDtls();
                defer started.deinit(self.allocator);
                if (started.datagram != null) return error.InvalidArgument;
            }
        }
        try session.registerMetrics(&self.protocol_metrics);
        try self.peers.append(self.allocator, peer);
        return peer;
    }

    fn takePendingForDatagram(
        self: *WebRtcUdpListener,
        input: []const u8,
    ) ?*session_mod.WebRtcRegistrySession {
        if (self.pending_sessions.items.len == 0) return null;
        if (input.len < crypto.webrtc_stun.header_length) return null;
        if (std.mem.readInt(u32, input[4..8], .big) !=
            crypto.webrtc_stun.magic_cookie) return null;
        const message = crypto.webrtc_stun.parseExact(input) catch return null;
        if (message.class != .request or message.method != .binding) return null;
        const username = (message.find(
            crypto.webrtc_stun.attribute_username,
        ) catch return null) orelse return null;
        const colon = std.mem.indexOfScalar(u8, username.value, ':') orelse
            return null;
        const local_ufrag = username.value[0..colon];
        for (self.pending_sessions.items, 0..) |pending, index| {
            if (std.mem.eql(u8, pending.localIceUfrag(), local_ufrag)) {
                return self.pending_sessions.orderedRemove(index);
            }
        }
        return null;
    }

    fn findPeer(self: *WebRtcUdpListener, address: *const Address) ?*Peer {
        for (self.peers.items) |peer| {
            if (peer.address.eql(address)) return peer;
        }
        return null;
    }

    fn removePeer(
        self: *WebRtcUdpListener,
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
        self: *WebRtcUdpListener,
        index: usize,
        now_ns: u64,
    ) !void {
        const peer = self.peers.items[index];
        self.retirePeerStats(peer);
        _ = self.peers.orderedRemove(index);
        peer.adapter.deinit();
        const session = peer.session;
        self.allocator.destroy(peer);
        self.peers_closed += 1;
        try self.destroySession(session, now_ns);
    }

    fn destroySession(
        self: *WebRtcUdpListener,
        session: *session_mod.WebRtcRegistrySession,
        now_ns: u64,
    ) !void {
        if (session.state != .closed and session.state != .failed) {
            session.close(session.resourceId(), now_ns) catch |err| {
                session.deinit();
                self.allocator.destroy(session);
                return err;
            };
        }
        session.deinit();
        self.allocator.destroy(session);
    }

    fn retirePeerStats(self: *WebRtcUdpListener, peer: *const Peer) void {
        self.retired_datagrams_sent += peer.adapter.datagrams_sent;
        self.retired_stun_requests += peer.adapter.stun_requests;
        self.retired_dtls_datagrams_received +=
            peer.adapter.dtls_datagrams_received;
        self.retired_media_datagrams_received +=
            peer.adapter.media_datagrams_received;
        self.retired_dtls_retransmissions_sent +=
            peer.adapter.dtls_retransmissions_sent;
        self.retired_data_channel_datagrams_received +=
            peer.adapter.data_channel_datagrams_received;
        self.retired_data_channel_datagrams_sent +=
            peer.adapter.data_channel_datagrams_sent;
        self.retired_data_channel_messages_received +=
            peer.adapter.data_channel_messages_received;
        self.retired_data_channel_messages_dropped +=
            peer.adapter.data_channel_messages_dropped;
        self.retired_data_channel_retransmissions_sent +=
            peer.adapter.data_channel_retransmissions_sent;
    }
};

fn countDispatchOutcome(outcome: *BatchOutcome, dispatched: DispatchOutcome) void {
    switch (dispatched) {
        .stun => outcome.stun += 1,
        .dtls => outcome.dtls += 1,
        .dtls_established => outcome.dtls_established += 1,
        .media => outcome.media += 1,
        .control => outcome.control += 1,
        .ignored => outcome.ignored += 1,
    }
}

const CountingConsumer = struct {
    frames: usize = 0,

    fn consumer(self: *CountingConsumer) media.Consumer {
        return .{
            .id = 1,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = acceptsTrack,
                .onFrame = consume,
            },
        };
    }

    fn acceptsTrack(_: *anyopaque, _: *const media.Track) bool {
        return true;
    }

    fn consume(pointer: *anyopaque, _: *const media.Frame) core.Error!void {
        const self: *CountingConsumer = @ptrCast(@alignCast(pointer));
        self.frames += 1;
    }
};

const test_certificate_hex =
    "3082018b30820130a00302010202101112131415161718191a1b1c1d1e1f20300a06082a8648ce3d040302301e311c30" ++
    "1a06035504030c13526976756c65742044544c53205365727665723020170d3236313232303033343434355a180f3230" ++
    "3534303530373033343434355a301e311c301a06035504030c13526976756c65742044544c5320536572766572305930" ++
    "1306072a8648ce3d020106082a8648ce3d030107034200040a728e4994bcb73a1e7707cc829701acb4412f23b54927da" ++
    "5e418b77b744358dc5b830dcbab7a3368542c32132c72f69dc1ad76d65add821938634c4193a38d8a34e304c301d0603" ++
    "551d0e04160414ff01f201a1e54e92ebee3db9a3881ba7dba2fc27300f0603551d130101ff040530030101ff301a0603" ++
    "551d1104133011820f726976756c65742e696e76616c6964300a06082a8648ce3d0403020349003046022100a54b41c1" ++
    "da5703edec49970bacf8ca07daeb8abc1ac0dd1bd1798d2dcae33d7002210094f4d5641f81f65f79a1150180f1981115" ++
    "c0135e9bc9f006ae041948a4fb3371";
const test_private_key_hex =
    "3cd8a5f268b9811f488c3b91fac2d1676c2af8d40392f45a0634d1feb8c9230a";
const test_fingerprint_hex =
    "7e4903830ba7abd192bf828d60382db60e8b64ce9f22bb336c868c07a28e89f9";
const test_now_unix_seconds: i64 = 1_800_000_000;

fn testSequence(start: u8, comptime length: usize) [length]u8 {
    var output: [length]u8 = undefined;
    for (&output, 0..) |*byte, index| byte.* = start +% @as(u8, @intCast(index));
    return output;
}

fn decodeTestHex(buffer: []u8, hex: []const u8) ![]u8 {
    return std.fmt.hexToBytes(buffer, hex) catch error.InvalidTestVector;
}

fn decodeTestFixed(comptime length: usize, hex: []const u8) ![length]u8 {
    var buffer: [length]u8 = undefined;
    const decoded = try decodeTestHex(&buffer, hex);
    if (decoded.len != length) return error.InvalidTestVector;
    return buffer;
}

fn testTransaction(value: u8) [crypto.webrtc_stun.transaction_id_length]u8 {
    var transaction: [crypto.webrtc_stun.transaction_id_length]u8 = @splat(value);
    transaction[0] = value;
    transaction[transaction.len - 1] = value +% 1;
    return transaction;
}

fn buildOfferSdp(
    allocator: std.mem.Allocator,
    fp: crypto.webrtc_sdp.Fingerprint,
    ufrag: []const u8,
    password: []const u8,
) ![]u8 {
    const fp_text = try fp.format(allocator);
    defer allocator.free(fp_text);
    return allocator.print(
        "v=0\r\n" ++
            "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
            "s=WebRTC\r\n" ++
            "t=0 0\r\n" ++
            "a=ice-ufrag:{s}\r\n" ++
            "a=ice-pwd:{s}\r\n" ++
            "a=fingerprint:sha-256 {s}\r\n" ++
            "a=setup:actpass\r\n" ++
            "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
            "c=IN IP4 0.0.0.0\r\n" ++
            "a=mid:0\r\n" ++
            "a=sendrecv\r\n" ++
            "a=rtcp-mux\r\n" ++
            "a=rtpmap:96 H264/90000\r\n",
        .{ ufrag, password, fp_text },
    );
}

fn buildBindingRequest(
    allocator: std.mem.Allocator,
    local_ufrag: []const u8,
    remote_ufrag: []const u8,
    local_password: []const u8,
    transaction_value: u8,
) ![]u8 {
    var username_buffer: [256]u8 = undefined;
    const username = try std.fmt.bufPrint(
        &username_buffer,
        "{s}:{s}",
        .{ local_ufrag, remote_ufrag },
    );
    var builder = try crypto.webrtc_stun.Builder.init(
        allocator,
        .request,
        .binding,
        testTransaction(transaction_value),
    );
    defer builder.deinit();
    try builder.addText(crypto.webrtc_stun.attribute_username, username);
    var priority: [4]u8 = undefined;
    std.mem.writeInt(
        u32,
        &priority,
        1_000_000 + @as(u32, transaction_value),
        .big,
    );
    try builder.addAttribute(crypto.webrtc_stun.attribute_priority, &priority);
    var tie_breaker: [8]u8 = undefined;
    std.mem.writeInt(
        u64,
        &tie_breaker,
        0x1234_5678_9abc_def0 ^ @as(u64, transaction_value),
        .big,
    );
    try builder.addAttribute(
        crypto.webrtc_stun.attribute_ice_controlling,
        &tie_breaker,
    );
    try builder.addAttribute(crypto.webrtc_stun.attribute_use_candidate, &.{});
    try builder.addMessageIntegrity(local_password);
    try builder.addFingerprint();
    return builder.finish();
}

const TestFactory = struct {
    registry: *@import("registry.zig").Registry,
    stream_ids: [2]core.StableId,
    pipelines: [2]*media.Pipeline,
    tracks: []const media.Track,
    bindings: []const crypto.webrtc_rtp.Binding,
    fingerprint: crypto.webrtc_sdp.Fingerprint,
    certificate: []const u8,
    private_key: [32]u8,
    suites: []const u16,
    profiles: []const u16,
    client_ports: [2]u16,
    random: std.Random.DefaultPrng,
    created: usize = 0,

    fn interface(self: *TestFactory) SessionFactory {
        return .{
            .context = self,
            .create = create,
        };
    }

    fn create(
        context: *anyopaque,
        allocator: std.mem.Allocator,
        source: Address,
        now_ns: u64,
    ) SessionFactoryError!*session_mod.WebRtcRegistrySession {
        const self: *TestFactory = @ptrCast(@alignCast(context));
        var index: usize = 0;
        while (index < self.client_ports.len) : (index += 1) {
            if (self.client_ports[index] == source.getPort()) break;
        }
        if (index >= self.client_ports.len) return error.InvalidArgument;
        if (self.created >= self.client_ports.len) return error.OutOfCapacity;

        const server_ufrag = if (index == 0) "serverufrag0" else "serverufrag1";
        const server_password = if (index == 0)
            "serverpassword0"
        else
            "serverpassword1";
        const client_ufrag = if (index == 0) "clientufrag0" else "clientufrag1";
        const client_password = if (index == 0)
            "clientpassword0"
        else
            "clientpassword1";
        const seed_offset: u8 = @intCast(index * 0x20);

        const session = try allocator.create(session_mod.WebRtcRegistrySession);
        errdefer allocator.destroy(session);
        session.* = try session_mod.WebRtcRegistrySession.init(
            allocator,
            self.random.random(),
            self.registry,
            .{
                .stream_id = self.stream_ids[index],
                .media = .{
                    .role = .publish,
                    .signaling = .{
                        .local_ice_ufrag = server_ufrag,
                        .local_ice_password = server_password,
                        .local_fingerprint = self.fingerprint,
                        .session_name = "Rivulet DTLS Listener",
                    },
                    .ice = .{
                        .local_ufrag = server_ufrag,
                        .local_password = server_password,
                    },
                    .remote_fingerprint = self.fingerprint,
                    .producer = self.pipelines[index],
                    .tracks = self.tracks,
                    .bindings = self.bindings,
                },
                .dtls = .{
                    .role = .server,
                    .local_random = testSequence(
                        0x10 +% seed_offset,
                        crypto.webrtc_dtls_handshake.random_length,
                    ),
                    .ephemeral_seed = testSequence(0x50 +% seed_offset, 32),
                    .cookie_secret = testSequence(
                        0x90 +% seed_offset,
                        crypto.webrtc_dtls_hello.cookie_length,
                    ),
                    .cipher_suites = self.suites,
                    .srtp_profiles = self.profiles,
                    .local_certificate_der = self.certificate,
                    .local_private_key = self.private_key,
                    .expected_peer_fingerprint = crypto.webrtc_dtls_srtp.fromSdpFingerprint(
                        self.fingerprint,
                    ),
                    .peer_context = if (index == 0) "client0" else "client1",
                    .now_unix_seconds = test_now_unix_seconds,
                },
            },
        );
        errdefer session.deinit();
        const offer = try buildOfferSdp(
            allocator,
            self.fingerprint,
            client_ufrag,
            client_password,
        );
        defer allocator.free(offer);
        var answer = try session.handleOffer(allocator, offer, now_ns);
        defer answer.deinit(allocator);
        self.created += 1;
        return session;
    }
};

const OfferedServerConfig = struct {
    registry: *@import("registry.zig").Registry,
    stream_id: core.StableId,
    pipeline: *media.Pipeline,
    tracks: []const media.Track,
    bindings: []const crypto.webrtc_rtp.Binding,
    fingerprint: crypto.webrtc_sdp.Fingerprint,
    certificate: []const u8,
    private_key: [32]u8,
    suites: []const u16,
    profiles: []const u16,
    server_ufrag: []const u8,
    server_password: []const u8,
    client_ufrag: []const u8,
    client_password: []const u8,
    local_random_start: u8,
    ephemeral_seed_start: u8,
    cookie_secret_start: u8,
    peer_context: []const u8,
};

fn createOfferedServerSession(
    allocator: std.mem.Allocator,
    random: std.Random,
    config: OfferedServerConfig,
    now_ns: u64,
) SessionFactoryError!*session_mod.WebRtcRegistrySession {
    const session = try allocator.create(session_mod.WebRtcRegistrySession);
    errdefer allocator.destroy(session);
    session.* = try session_mod.WebRtcRegistrySession.init(
        allocator,
        random,
        config.registry,
        .{
            .stream_id = config.stream_id,
            .media = .{
                .role = .publish,
                .signaling = .{
                    .local_ice_ufrag = config.server_ufrag,
                    .local_ice_password = config.server_password,
                    .local_fingerprint = config.fingerprint,
                    .session_name = "Rivulet Pending WebRTC",
                },
                .ice = .{
                    .local_ufrag = config.server_ufrag,
                    .local_password = config.server_password,
                },
                .remote_fingerprint = config.fingerprint,
                .producer = config.pipeline,
                .tracks = config.tracks,
                .bindings = config.bindings,
            },
            .dtls = .{
                .role = .server,
                .local_random = testSequence(
                    config.local_random_start,
                    crypto.webrtc_dtls_handshake.random_length,
                ),
                .ephemeral_seed = testSequence(config.ephemeral_seed_start, 32),
                .cookie_secret = testSequence(
                    config.cookie_secret_start,
                    crypto.webrtc_dtls_hello.cookie_length,
                ),
                .cipher_suites = config.suites,
                .srtp_profiles = config.profiles,
                .local_certificate_der = config.certificate,
                .local_private_key = config.private_key,
                .expected_peer_fingerprint = crypto.webrtc_dtls_srtp.fromSdpFingerprint(
                    config.fingerprint,
                ),
                .peer_context = config.peer_context,
                .now_unix_seconds = test_now_unix_seconds,
            },
        },
    );
    errdefer session.deinit();
    const offer = try buildOfferSdp(
        allocator,
        config.fingerprint,
        config.client_ufrag,
        config.client_password,
    );
    defer allocator.free(offer);
    var answer = try session.handleOffer(allocator, offer, now_ns);
    defer answer.deinit(allocator);
    return session;
}

const RejectFactory = struct {
    calls: usize = 0,

    fn interface(self: *RejectFactory) SessionFactory {
        return .{
            .context = self,
            .create = create,
        };
    }

    fn create(
        context: *anyopaque,
        _: std.mem.Allocator,
        _: Address,
        _: u64,
    ) SessionFactoryError!*session_mod.WebRtcRegistrySession {
        const self: *RejectFactory = @ptrCast(@alignCast(context));
        self.calls += 1;
        return error.InvalidArgument;
    }
};

fn completeDtlsHandshake(
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: *net.UdpSession,
    listener: *WebRtcUdpListener,
    listener_address: Address,
    client: *crypto.webrtc_dtls_transport.WebRtcDtlsTransport,
    base_us: u64,
    drop_server_flight: bool,
) !void {
    var client_start = try client.startDtls();
    defer client_start.deinit(allocator);
    const client_hello = client_start.datagram orelse
        return error.TestExpectedDatagram;
    try socket.send(io, listener_address, client_hello);
    try std.testing.expectEqual(
        DispatchOutcome.dtls,
        try listener.receiveAndDispatch(base_us, base_us * std.time.ns_per_us),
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
    try std.testing.expectEqual(
        DispatchOutcome.dtls,
        try listener.receiveAndDispatch(
            base_us + 200,
            (base_us + 200) * std.time.ns_per_us,
        ),
    );

    var server_flight = try socket.receive(io, allocator, 65_535);
    if (drop_server_flight) {
        server_flight.packet.release();
        const retry_at_us = base_us + 200 + 500_000;
        const retry = try listener.pollTimers(
            retry_at_us,
            retry_at_us * std.time.ns_per_us,
            0,
        );
        try std.testing.expectEqual(@as(usize, 1), retry.dtls_retransmissions);
        try std.testing.expectEqual(@as(usize, 2), retry.peers_polled);
        server_flight = try socket.receive(io, allocator, 65_535);
    }
    defer server_flight.packet.release();
    const final_base_us = if (drop_server_flight)
        base_us + 500_000
    else
        base_us;
    var client_flight = try client.handleDatagram(
        server_flight.packet.bytes(),
        final_base_us + 300,
    );
    defer client_flight.deinit(allocator);
    try std.testing.expect(client_flight == .dtls);
    try socket.send(io, listener_address, client_flight.dtls.datagram.?);
    try std.testing.expectEqual(
        DispatchOutcome.dtls_established,
        try listener.receiveAndDispatch(
            final_base_us + 400,
            (final_base_us + 400) * std.time.ns_per_us,
        ),
    );

    var server_finished = try socket.receive(io, allocator, 65_535);
    defer server_finished.packet.release();
    var done = try client.handleDatagram(
        server_finished.packet.bytes(),
        final_base_us + 500,
    );
    defer done.deinit(allocator);
    try std.testing.expect(done == .dtls);
    try std.testing.expect(done.dtls.completed);
}

test "WebRTC UDP listener routes multiple peers and expires idle sessions" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var certificate_buffer: [512]u8 = undefined;
    const certificate = try decodeTestHex(
        &certificate_buffer,
        test_certificate_hex,
    );
    const private_key = try decodeTestFixed(32, test_private_key_hex);
    const fingerprint = crypto.webrtc_sdp.Fingerprint{
        .bytes = try decodeTestFixed(32, test_fingerprint_hex),
    };
    const suites = [_]u16{
        crypto.webrtc_dtls_handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
    };
    const profiles = [_]u16{crypto.webrtc_dtls_handshake.srtp_profile_aes_128_gcm};

    var event_random = std.Random.DefaultPrng.init(7201);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        32,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(7202);
    var registry = @import("registry.zig").Registry.init(
        allocator,
        8,
        8,
        8,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const keys = [_]media.StreamKey{
        .{ .tenant = "acme", .namespace = "live", .stream_id = "webrtc-udp-0" },
        .{ .tenant = "acme", .namespace = "live", .stream_id = "webrtc-udp-1" },
    };
    var stream_ids: [2]core.StableId = undefined;
    for (&keys, 0..) |*key, index| {
        _ = try registry.createStream(.{ .key = key.* }, 1);
        stream_ids[index] = registry.streamByKey(key).?.id;
    }

    var server_pipeline0 = media.Pipeline.init(allocator, 8);
    defer server_pipeline0.deinit();
    var server_pipeline1 = media.Pipeline.init(allocator, 8);
    defer server_pipeline1.deinit();
    var server_counting0: CountingConsumer = .{};
    var server_counting1: CountingConsumer = .{};
    var server_consumer0 = server_counting0.consumer();
    var server_consumer1 = server_counting1.consumer();
    try server_pipeline0.subscribe(&server_consumer0);
    try server_pipeline1.subscribe(&server_consumer1);
    var client_pipeline0 = media.Pipeline.init(allocator, 8);
    defer client_pipeline0.deinit();
    var client_pipeline1 = media.Pipeline.init(allocator, 8);
    defer client_pipeline1.deinit();

    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]crypto.webrtc_rtp.Binding{
        .{ .track_id = 1, .payload_type = 96, .clock_rate = 90_000, .codec = .generic },
    };

    var client0_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 1, .low = 1 },
        .{},
    );
    defer client0_socket.close(io);
    var client1_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 2, .low = 2 },
        .{},
    );
    defer client1_socket.close(io);
    var capacity_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 3, .low = 3 },
        .{},
    );
    defer capacity_socket.close(io);
    const client0_address = client0_socket.localAddress();
    const client1_address = client1_socket.localAddress();

    const listener_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 4, .low = 4 },
        .{},
    );
    const listener_address = listener_socket.localAddress();
    var factory = TestFactory{
        .registry = &registry,
        .stream_ids = stream_ids,
        .pipelines = .{ &server_pipeline0, &server_pipeline1 },
        .tracks = &tracks,
        .bindings = &bindings,
        .fingerprint = fingerprint,
        .certificate = certificate,
        .private_key = private_key,
        .suites = &suites,
        .profiles = &profiles,
        .client_ports = .{
            client0_address.getPort(),
            client1_address.getPort(),
        },
        .random = std.Random.DefaultPrng.init(7203),
    };
    var listener = try WebRtcUdpListener.init(
        allocator,
        io,
        listener_socket,
        factory.interface(),
        .{
            .maximum_sessions = 2,
            .dtls = .{
                .initial_dtls_retry_us = 500_000,
                .maximum_dtls_retry_us = 2_000_000,
                .maximum_dtls_retransmits = 3,
            },
        },
    );
    defer listener.deinit();
    try std.testing.expectError(
        error.InvalidArgument,
        (Options{ .maximum_sessions = 0 }).validate(),
    );
    try std.testing.expectError(
        error.InvalidArgument,
        (Options{ .dtls = .{ .initial_dtls_retry_us = 0 } }).validate(),
    );

    var client0_random = std.Random.DefaultPrng.init(7204);
    var client0 = try crypto.webrtc_dtls_transport.WebRtcDtlsTransport.init(
        allocator,
        client0_random.random(),
        .{
            .media = .{
                .role = .play,
                .signaling = .{
                    .local_ice_ufrag = "clientufrag0",
                    .local_ice_password = "clientpassword0",
                    .local_fingerprint = fingerprint,
                    .session_name = "Rivulet DTLS WHEP 0",
                },
                .ice = .{
                    .local_ufrag = "clientufrag0",
                    .local_password = "clientpassword0",
                },
                .remote_fingerprint = fingerprint,
                .producer = &client_pipeline0,
                .tracks = &tracks,
                .bindings = &bindings,
            },
            .dtls = .{
                .role = .client,
                .local_random = testSequence(
                    0x20,
                    crypto.webrtc_dtls_handshake.random_length,
                ),
                .ephemeral_seed = testSequence(0x60, 32),
                .cipher_suites = &suites,
                .srtp_profiles = &profiles,
                .local_certificate_der = certificate,
                .local_private_key = private_key,
                .expected_peer_fingerprint = crypto.webrtc_dtls_srtp.fromSdpFingerprint(
                    fingerprint,
                ),
                .now_unix_seconds = test_now_unix_seconds,
            },
        },
    );
    defer client0.deinit();
    var client1_random = std.Random.DefaultPrng.init(7205);
    var client1 = try crypto.webrtc_dtls_transport.WebRtcDtlsTransport.init(
        allocator,
        client1_random.random(),
        .{
            .media = .{
                .role = .play,
                .signaling = .{
                    .local_ice_ufrag = "clientufrag1",
                    .local_ice_password = "clientpassword1",
                    .local_fingerprint = fingerprint,
                    .session_name = "Rivulet DTLS WHEP 1",
                },
                .ice = .{
                    .local_ufrag = "clientufrag1",
                    .local_password = "clientpassword1",
                },
                .remote_fingerprint = fingerprint,
                .producer = &client_pipeline1,
                .tracks = &tracks,
                .bindings = &bindings,
            },
            .dtls = .{
                .role = .client,
                .local_random = testSequence(
                    0x40,
                    crypto.webrtc_dtls_handshake.random_length,
                ),
                .ephemeral_seed = testSequence(0x80, 32),
                .cipher_suites = &suites,
                .srtp_profiles = &profiles,
                .local_certificate_der = certificate,
                .local_private_key = private_key,
                .expected_peer_fingerprint = crypto.webrtc_dtls_srtp.fromSdpFingerprint(
                    fingerprint,
                ),
                .now_unix_seconds = test_now_unix_seconds,
            },
        },
    );
    defer client1.deinit();

    const offer0 = try buildOfferSdp(
        allocator,
        fingerprint,
        "serverufrag0",
        "serverpassword0",
    );
    defer allocator.free(offer0);
    const offer1 = try buildOfferSdp(
        allocator,
        fingerprint,
        "serverufrag1",
        "serverpassword1",
    );
    defer allocator.free(offer1);
    var answer0 = try client0.handleOffer(allocator, offer0);
    defer answer0.deinit(allocator);
    var answer1 = try client1.handleOffer(allocator, offer1);
    defer answer1.deinit(allocator);

    const client_binding0 = try buildBindingRequest(
        allocator,
        "clientufrag0",
        "serverufrag0",
        "clientpassword0",
        10,
    );
    defer allocator.free(client_binding0);
    var client_binding_outcome0 = try client0.handleBindingRequest(
        client_binding0,
        .{ .address = .{ .ipv4 = .{ 192, 0, 2, 20 } }, .port = 50_001 },
        50,
    );
    defer client_binding_outcome0.deinit(allocator);
    try std.testing.expect(client_binding_outcome0.nominated);
    const client_binding1 = try buildBindingRequest(
        allocator,
        "clientufrag1",
        "serverufrag1",
        "clientpassword1",
        11,
    );
    defer allocator.free(client_binding1);
    var client_binding_outcome1 = try client1.handleBindingRequest(
        client_binding1,
        .{ .address = .{ .ipv4 = .{ 192, 0, 2, 21 } }, .port = 50_002 },
        60,
    );
    defer client_binding_outcome1.deinit(allocator);
    try std.testing.expect(client_binding_outcome1.nominated);

    const server_binding0 = try buildBindingRequest(
        allocator,
        "serverufrag0",
        "clientufrag0",
        "serverpassword0",
        1,
    );
    defer allocator.free(server_binding0);
    try client0_socket.send(io, listener_address, server_binding0);
    try std.testing.expectEqual(
        DispatchOutcome.stun,
        try listener.receiveAndDispatch(100, 100_000),
    );
    var reply0 = try client0_socket.receive(io, allocator, 65_535);
    defer reply0.packet.release();
    const reply0_message = try crypto.webrtc_stun.parseExact(
        reply0.packet.bytes(),
    );
    try std.testing.expectEqual(
        crypto.webrtc_stun.MessageClass.success_response,
        reply0_message.class,
    );
    try std.testing.expectEqual(@as(usize, 1), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 1), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(@as(usize, 1), factory.created);

    const server_binding1 = try buildBindingRequest(
        allocator,
        "serverufrag1",
        "clientufrag1",
        "serverpassword1",
        2,
    );
    defer allocator.free(server_binding1);
    try client1_socket.send(io, listener_address, server_binding1);
    try std.testing.expectEqual(
        DispatchOutcome.stun,
        try listener.receiveAndDispatch(200, 200_000),
    );
    var reply1 = try client1_socket.receive(io, allocator, 65_535);
    defer reply1.packet.release();
    const reply1_message = try crypto.webrtc_stun.parseExact(
        reply1.packet.bytes(),
    );
    try std.testing.expectEqual(
        crypto.webrtc_stun.MessageClass.success_response,
        reply1_message.class,
    );
    try std.testing.expectEqual(@as(usize, 2), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 2), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(@as(usize, 2), registry.sessionCount());

    try completeDtlsHandshake(
        allocator,
        io,
        &client0_socket,
        &listener,
        listener_address,
        &client0,
        1_000,
        true,
    );
    try completeDtlsHandshake(
        allocator,
        io,
        &client1_socket,
        &listener,
        listener_address,
        &client1,
        502_000,
        false,
    );
    try std.testing.expect(client0.dtlsEstablished());
    try std.testing.expect(client1.dtlsEstablished());
    try std.testing.expectEqual(@as(usize, 2), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 2), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(@as(usize, 2), registry.sessionCount());
    try std.testing.expectEqual(@as(u64, 1), listener.stats().dtls_retransmissions_sent);

    const client0_rtp = try client0.mediaSession().protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = true,
            .payload_type = 96,
            .sequence = 1,
            .timestamp = 90_000,
            .ssrc = 0x1234_5678,
            .payload = "peer zero",
        },
    );
    defer allocator.free(client0_rtp);
    try client0_socket.send(io, listener_address, client0_rtp);
    try std.testing.expectEqual(
        DispatchOutcome.media,
        try listener.receiveAndDispatch(503_000, 503_000_000),
    );
    try std.testing.expectEqual(@as(usize, 1), server_counting0.frames);
    try std.testing.expectEqual(@as(usize, 0), server_counting1.frames);

    const client1_rtp = try client1.mediaSession().protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = true,
            .payload_type = 96,
            .sequence = 1,
            .timestamp = 90_000,
            .ssrc = 0x1234_5678,
            .payload = "peer one",
        },
    );
    defer allocator.free(client1_rtp);
    try client1_socket.send(io, listener_address, client1_rtp);
    try std.testing.expectEqual(
        DispatchOutcome.media,
        try listener.receiveAndDispatch(503_100, 503_100_000),
    );
    try std.testing.expectEqual(@as(usize, 1), server_counting0.frames);
    try std.testing.expectEqual(@as(usize, 1), server_counting1.frames);

    const server_session0 = listener.sessionForAddress(client0_address) orelse
        return error.TestExpectedSession;
    const server_reply0 = try server_session0.protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = true,
            .payload_type = 96,
            .sequence = 1,
            .timestamp = 90_000,
            .ssrc = 0x1234_5678,
            .payload = "reply zero",
        },
    );
    defer allocator.free(server_reply0);
    try listener.sendToPeer(client0_address, server_reply0, 503_100);
    var received_reply0 = try client0_socket.receive(io, allocator, 65_535);
    defer received_reply0.packet.release();
    var incoming0 = try client0.handleDatagram(
        received_reply0.packet.bytes(),
        503_200,
    );
    defer incoming0.deinit(allocator);
    try std.testing.expect(incoming0 == .media);
    try std.testing.expectEqual(
        crypto.webrtc_session.IncomingOutcome.rtp_published,
        incoming0.media,
    );

    const capacity_binding = try buildBindingRequest(
        allocator,
        "serverufrag0",
        "clientufrag0",
        "serverpassword0",
        3,
    );
    defer allocator.free(capacity_binding);
    try capacity_socket.send(io, listener_address, capacity_binding);
    try std.testing.expectError(
        error.OutOfCapacity,
        listener.receiveAndDispatch(504_000, 504_000_000),
    );
    try std.testing.expectEqual(@as(usize, 2), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 2), factory.created);

    const refresh_binding = try buildBindingRequest(
        allocator,
        "serverufrag0",
        "clientufrag0",
        "serverpassword0",
        4,
    );
    defer allocator.free(refresh_binding);
    try client0_socket.send(io, listener_address, refresh_binding);
    try std.testing.expectEqual(
        DispatchOutcome.stun,
        try listener.receiveAndDispatch(505_000, 505_000_000),
    );
    var refresh_reply = try client0_socket.receive(io, allocator, 65_535);
    defer refresh_reply.packet.release();
    const refresh_message = try crypto.webrtc_stun.parseExact(
        refresh_reply.packet.bytes(),
    );
    try std.testing.expectEqual(
        crypto.webrtc_stun.MessageClass.success_response,
        refresh_message.class,
    );

    const peer_timeout_ns: u64 = 5_000_000;
    try std.testing.expectEqual(
        @as(?u64, 508_100_000),
        listener.nextTimerDeadlineNs(505_000, 505_000_000, peer_timeout_ns),
    );
    const not_expired = try listener.pollTimers(
        508_000,
        508_000_000,
        peer_timeout_ns,
    );
    try std.testing.expectEqual(@as(usize, 0), not_expired.expired_peers);
    try std.testing.expectEqual(@as(usize, 2), not_expired.peers_polled);
    try std.testing.expectEqual(@as(usize, 2), listener.sessionCount());

    const expired = try listener.pollTimers(
        508_100,
        508_100_000,
        peer_timeout_ns,
    );
    try std.testing.expectEqual(@as(usize, 1), expired.expired_peers);
    try std.testing.expectEqual(@as(usize, 1), expired.peers_polled);
    try std.testing.expectEqual(@as(usize, 1), listener.sessionCount());
    try std.testing.expect(listener.sessionForAddress(client0_address) != null);
    try std.testing.expect(listener.sessionForAddress(client1_address) == null);
    try std.testing.expectEqual(@as(usize, 1), registry.sessionCount());
    try std.testing.expectEqual(@as(usize, 1), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(@as(u64, 1), listener.stats().expired_peers);

    const client0_rtp2 = try client0.mediaSession().protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = true,
            .payload_type = 96,
            .sequence = 2,
            .timestamp = 180_000,
            .ssrc = 0x1234_5678,
            .payload = "peer zero again",
        },
    );
    defer allocator.free(client0_rtp2);
    try client0_socket.send(io, listener_address, client0_rtp2);
    try std.testing.expectEqual(
        DispatchOutcome.media,
        try listener.receiveAndDispatch(509_000, 509_000_000),
    );
    try std.testing.expectEqual(@as(usize, 2), server_counting0.frames);
    try std.testing.expectEqual(@as(usize, 1), server_counting1.frames);

    const close_outcome = try listener.closeAll(509_100_000);
    try std.testing.expectEqual(@as(usize, 1), close_outcome.peers_closed);
    try std.testing.expectEqual(@as(usize, 0), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    try std.testing.expectEqual(@as(usize, 0), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(@as(u64, 2), listener.stats().peers_closed);
    try std.testing.expect(
        (try listener.receiveAndDispatchTimeout(
            509_200,
            509_200_000,
            .{ .duration = .{
                .raw = .fromMilliseconds(1),
                .clock = .awake,
            } },
        )) == null,
    );
}

test "WebRTC UDP listener promotes pending ICE session by ufrag" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var certificate_buffer: [512]u8 = undefined;
    const certificate = try decodeTestHex(
        &certificate_buffer,
        test_certificate_hex,
    );
    const private_key = try decodeTestFixed(32, test_private_key_hex);
    const fingerprint = crypto.webrtc_sdp.Fingerprint{
        .bytes = try decodeTestFixed(32, test_fingerprint_hex),
    };
    const suites = [_]u16{
        crypto.webrtc_dtls_handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
    };
    const profiles = [_]u16{crypto.webrtc_dtls_handshake.srtp_profile_aes_128_gcm};

    var event_random = std.Random.DefaultPrng.init(7301);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        32,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(7302);
    var registry = @import("registry.zig").Registry.init(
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
        .stream_id = "webrtc-pending",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = registry.streamByKey(&stream_key).?.id;

    var server_pipeline = media.Pipeline.init(allocator, 8);
    defer server_pipeline.deinit();
    var server_counting: CountingConsumer = .{};
    var server_consumer = server_counting.consumer();
    try server_pipeline.subscribe(&server_consumer);
    var client_pipeline = media.Pipeline.init(allocator, 8);
    defer client_pipeline.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]crypto.webrtc_rtp.Binding{
        .{ .track_id = 1, .payload_type = 96, .clock_rate = 90_000, .codec = .generic },
    };

    var client_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 1, .low = 1 },
        .{},
    );
    defer client_socket.close(io);
    const client_address = client_socket.localAddress();
    var spoof_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 3, .low = 3 },
        .{},
    );
    defer spoof_socket.close(io);
    var listener_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 2, .low = 2 },
        .{},
    );
    const listener_address = listener_socket.localAddress();

    var reject_factory = RejectFactory{};
    var listener = try WebRtcUdpListener.init(
        allocator,
        io,
        listener_socket,
        reject_factory.interface(),
        .{ .maximum_sessions = 1 },
    );
    defer listener.deinit();

    var server_random = std.Random.DefaultPrng.init(7303);
    const server_spec = OfferedServerConfig{
        .registry = &registry,
        .stream_id = stream_id,
        .pipeline = &server_pipeline,
        .tracks = &tracks,
        .bindings = &bindings,
        .fingerprint = fingerprint,
        .certificate = certificate,
        .private_key = private_key,
        .suites = &suites,
        .profiles = &profiles,
        .server_ufrag = "serverufrag0",
        .server_password = "serverpassword0",
        .client_ufrag = "clientufrag0",
        .client_password = "clientpassword0",
        .local_random_start = 0x10,
        .ephemeral_seed_start = 0x50,
        .cookie_secret_start = 0x90,
        .peer_context = "pending-client",
    };
    const pending0 = try createOfferedServerSession(
        allocator,
        server_random.random(),
        server_spec,
        100,
    );
    try listener.registerPendingSession(pending0);
    try std.testing.expectEqual(@as(usize, 1), listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 0), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 1), registry.sessionCount());
    try std.testing.expectError(
        error.InvalidArgument,
        listener.registerPendingSession(pending0),
    );

    var extra_spec = server_spec;
    extra_spec.server_ufrag = "serverufrag-extra";
    extra_spec.server_password = "serverpassword-extra";
    extra_spec.client_ufrag = "clientufrag-extra";
    extra_spec.client_password = "clientpassword-extra";
    extra_spec.local_random_start = 0x12;
    extra_spec.ephemeral_seed_start = 0x52;
    extra_spec.cookie_secret_start = 0x92;
    extra_spec.peer_context = "pending-extra";
    const extra = try createOfferedServerSession(
        allocator,
        server_random.random(),
        extra_spec,
        150,
    );
    try std.testing.expectError(
        error.OutOfCapacity,
        listener.registerPendingSession(extra),
    );
    try extra.close(extra.resourceId(), 160);
    extra.deinit();
    allocator.destroy(extra);

    try std.testing.expect(try listener.cancelPendingSession(
        pending0.resourceId(),
        200,
    ));
    try std.testing.expectEqual(@as(usize, 0), listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    try std.testing.expectEqual(
        @as(u64, 1),
        listener.stats().pending_sessions_closed,
    );

    var pending_spec = server_spec;
    pending_spec.local_random_start = 0x14;
    pending_spec.ephemeral_seed_start = 0x54;
    pending_spec.cookie_secret_start = 0x94;
    const pending1 = try createOfferedServerSession(
        allocator,
        server_random.random(),
        pending_spec,
        300,
    );
    try listener.registerPendingSession(pending1);
    try std.testing.expectEqual(@as(usize, 1), listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 1), registry.sessionCount());
    try std.testing.expectEqual(@as(usize, 0), listener.protocolMetricSourceCount());

    const spoof_binding = try buildBindingRequest(
        allocator,
        "serverufrag0",
        "clientufrag0",
        "wrong-ice-password",
        9,
    );
    defer allocator.free(spoof_binding);
    try spoof_socket.send(io, listener_address, spoof_binding);
    try std.testing.expectError(
        error.InvalidMessageIntegrity,
        listener.receiveAndDispatch(350, 350_000),
    );
    try std.testing.expectEqual(@as(usize, 1), listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 0), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 0), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(@as(usize, 1), registry.sessionCount());

    var client_random = std.Random.DefaultPrng.init(7304);
    var client = try crypto.webrtc_dtls_transport.WebRtcDtlsTransport.init(
        allocator,
        client_random.random(),
        .{
            .media = .{
                .role = .play,
                .signaling = .{
                    .local_ice_ufrag = "clientufrag0",
                    .local_ice_password = "clientpassword0",
                    .local_fingerprint = fingerprint,
                    .session_name = "Rivulet Pending WHEP",
                },
                .ice = .{
                    .local_ufrag = "clientufrag0",
                    .local_password = "clientpassword0",
                },
                .remote_fingerprint = fingerprint,
                .producer = &client_pipeline,
                .tracks = &tracks,
                .bindings = &bindings,
            },
            .dtls = .{
                .role = .client,
                .local_random = testSequence(
                    0x22,
                    crypto.webrtc_dtls_handshake.random_length,
                ),
                .ephemeral_seed = testSequence(0x62, 32),
                .cipher_suites = &suites,
                .srtp_profiles = &profiles,
                .local_certificate_der = certificate,
                .local_private_key = private_key,
                .expected_peer_fingerprint = crypto.webrtc_dtls_srtp.fromSdpFingerprint(
                    fingerprint,
                ),
                .now_unix_seconds = test_now_unix_seconds,
            },
        },
    );
    defer client.deinit();

    const offer = try buildOfferSdp(
        allocator,
        fingerprint,
        "serverufrag0",
        "serverpassword0",
    );
    defer allocator.free(offer);
    var answer = try client.handleOffer(allocator, offer);
    defer answer.deinit(allocator);
    const client_binding = try buildBindingRequest(
        allocator,
        "clientufrag0",
        "serverufrag0",
        "clientpassword0",
        10,
    );
    defer allocator.free(client_binding);
    var client_binding_outcome = try client.handleBindingRequest(
        client_binding,
        .{ .address = .{ .ipv4 = .{ 192, 0, 2, 20 } }, .port = 50_001 },
        50,
    );
    defer client_binding_outcome.deinit(allocator);
    try std.testing.expect(client_binding_outcome.nominated);

    const server_binding = try buildBindingRequest(
        allocator,
        "serverufrag0",
        "clientufrag0",
        "serverpassword0",
        1,
    );
    defer allocator.free(server_binding);
    try client_socket.send(io, listener_address, server_binding);
    try std.testing.expectEqual(
        DispatchOutcome.stun,
        try listener.receiveAndDispatch(400, 400_000),
    );
    var binding_reply = try client_socket.receive(io, allocator, 65_535);
    defer binding_reply.packet.release();
    const binding_message = try crypto.webrtc_stun.parseExact(
        binding_reply.packet.bytes(),
    );
    try std.testing.expectEqual(
        crypto.webrtc_stun.MessageClass.success_response,
        binding_message.class,
    );
    try std.testing.expectEqual(@as(usize, 0), listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 1), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 1), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(@as(usize, 0), reject_factory.calls);
    try std.testing.expect(listener.sessionForAddress(client_address) != null);
    try std.testing.expectEqual(@as(usize, 1), registry.sessionCount());

    try completeDtlsHandshake(
        allocator,
        io,
        &client_socket,
        &listener,
        listener_address,
        &client,
        1_000,
        false,
    );
    try std.testing.expect(client.dtlsEstablished());
    try std.testing.expect(
        listener.sessionForAddress(client_address).?.dtlsTransport().?.dtlsEstablished(),
    );

    const rtp = try client.mediaSession().protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = true,
            .payload_type = 96,
            .sequence = 1,
            .timestamp = 90_000,
            .ssrc = 0x1234_5678,
            .payload = "pending media",
        },
    );
    defer allocator.free(rtp);
    try client_socket.send(io, listener_address, rtp);
    try std.testing.expectEqual(
        DispatchOutcome.media,
        try listener.receiveAndDispatch(2_000, 2_000_000),
    );
    try std.testing.expectEqual(@as(usize, 1), server_counting.frames);

    const active_session_id = listener.sessionForAddress(client_address).?.resourceId();
    try std.testing.expect(try listener.closeSession(active_session_id, 2_100_000));
    try std.testing.expectEqual(@as(usize, 0), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    try std.testing.expectEqual(@as(usize, 0), listener.protocolMetricSourceCount());
    try std.testing.expectEqual(@as(u64, 1), listener.stats().peers_closed);

    var pending2_spec = server_spec;
    pending2_spec.local_random_start = 0x16;
    pending2_spec.ephemeral_seed_start = 0x56;
    pending2_spec.cookie_secret_start = 0x96;
    const pending2 = try createOfferedServerSession(
        allocator,
        server_random.random(),
        pending2_spec,
        2_200_000,
    );
    try listener.registerPendingSession(pending2);
    try std.testing.expectEqual(@as(usize, 1), listener.pendingSessionCount());
    const closed_pending = try listener.closeAll(2_300_000);
    try std.testing.expectEqual(@as(usize, 0), closed_pending.peers_closed);
    try std.testing.expectEqual(@as(usize, 1), closed_pending.pending_sessions_closed);
    try std.testing.expectEqual(@as(usize, 0), listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    try std.testing.expectEqual(
        @as(u64, 2),
        listener.stats().pending_sessions_closed,
    );
}

const RecordingRelaySender = struct {
    allocator: std.mem.Allocator,
    peer: ?Address = null,
    wire: []u8 = &.{},
    sends: usize = 0,

    fn sender(self: *RecordingRelaySender) peer_mod.PeerSender {
        return .{
            .context = self,
            .send_fn = send,
        };
    }

    fn send(
        context: *anyopaque,
        peer: Address,
        wire: []const u8,
        now_us: u64,
    ) anyerror!void {
        _ = now_us;
        const self: *RecordingRelaySender = @ptrCast(@alignCast(context));
        if (self.wire.len != 0) self.allocator.free(self.wire);
        self.wire = try self.allocator.dupe(u8, wire);
        self.peer = peer;
        self.sends += 1;
    }

    fn deinit(self: *RecordingRelaySender) void {
        if (self.wire.len != 0) self.allocator.free(self.wire);
        self.* = undefined;
    }
};

test "WebRTC UDP listener dispatches relayed peers through an injected sender" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var certificate_buffer: [512]u8 = undefined;
    const certificate = try decodeTestHex(
        &certificate_buffer,
        test_certificate_hex,
    );
    const private_key = try decodeTestFixed(32, test_private_key_hex);
    const fingerprint = crypto.webrtc_sdp.Fingerprint{
        .bytes = try decodeTestFixed(32, test_fingerprint_hex),
    };
    const suites = [_]u16{
        crypto.webrtc_dtls_handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
    };
    const profiles = [_]u16{crypto.webrtc_dtls_handshake.srtp_profile_aes_128_gcm};

    var event_random = std.Random.DefaultPrng.init(7401);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        16,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(7402);
    var registry = @import("registry.zig").Registry.init(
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
        .stream_id = "webrtc-relay",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = registry.streamByKey(&stream_key).?.id;

    var pipeline = media.Pipeline.init(allocator, 8);
    defer pipeline.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]crypto.webrtc_rtp.Binding{
        .{ .track_id = 1, .payload_type = 96, .clock_rate = 90_000, .codec = .generic },
    };

    var relay_sender = RecordingRelaySender{ .allocator = allocator };
    defer relay_sender.deinit();

    const listener_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 1, .low = 1 },
        .{},
    );
    var reject_factory = RejectFactory{};
    var listener = try WebRtcUdpListener.init(
        allocator,
        io,
        listener_socket,
        reject_factory.interface(),
        .{ .maximum_sessions = 1 },
    );
    defer listener.deinit();
    listener.setRelaySender(relay_sender.sender());

    var server_random = std.Random.DefaultPrng.init(7403);
    const pending = try createOfferedServerSession(
        allocator,
        server_random.random(),
        .{
            .registry = &registry,
            .stream_id = stream_id,
            .pipeline = &pipeline,
            .tracks = &tracks,
            .bindings = &bindings,
            .fingerprint = fingerprint,
            .certificate = certificate,
            .private_key = private_key,
            .suites = &suites,
            .profiles = &profiles,
            .server_ufrag = "serverufrag0",
            .server_password = "serverpassword0",
            .client_ufrag = "clientufrag0",
            .client_password = "clientpassword0",
            .local_random_start = 0x10,
            .ephemeral_seed_start = 0x50,
            .cookie_secret_start = 0x90,
            .peer_context = "relay-client",
        },
        100,
    );
    try listener.registerPendingSession(pending);

    const binding = try buildBindingRequest(
        allocator,
        "serverufrag0",
        "clientufrag0",
        "serverpassword0",
        1,
    );
    defer allocator.free(binding);
    const remote_address: Address = .{
        .ip4 = .{ .bytes = .{ 203, 0, 113, 7 }, .port = 50_000 },
    };
    try std.testing.expectEqual(
        DispatchOutcome.stun,
        try listener.dispatchRelayedFromSource(
            binding,
            remote_address,
            400,
            400_000,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 1), listener.sessionCount());
    try std.testing.expectEqual(@as(usize, 1), relay_sender.sends);
    try std.testing.expect(relay_sender.peer.?.eql(&remote_address));
    const reply = try crypto.webrtc_stun.parseExact(relay_sender.wire);
    try std.testing.expectEqual(
        crypto.webrtc_stun.MessageClass.success_response,
        reply.class,
    );

    try listener.sendToPeer(remote_address, "relayed-media", 500);
    try std.testing.expectEqual(@as(usize, 2), relay_sender.sends);
    try std.testing.expectEqualStrings("relayed-media", relay_sender.wire);
    try std.testing.expect(relay_sender.peer.?.eql(&remote_address));

    const closed = try listener.closeAll(600_000);
    try std.testing.expectEqual(@as(usize, 1), closed.peers_closed);
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
}
