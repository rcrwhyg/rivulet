const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const crypto = @import("rivulet-crypto-transport");
const session_mod = @import("webrtc_session.zig");

pub const Address = net.Address;

const default_initial_dtls_retry_us: u64 = 500_000;
const default_maximum_dtls_retry_us: u64 = 4_000_000;
const default_maximum_dtls_retransmits: u32 = 8;
const max_data_channel_messages: usize = 64;

pub const DispatchOutcome = enum {
    stun,
    dtls,
    dtls_established,
    media,
    control,
    ignored,
};

pub const Options = struct {
    initial_dtls_retry_us: u64 = default_initial_dtls_retry_us,
    maximum_dtls_retry_us: u64 = default_maximum_dtls_retry_us,
    maximum_dtls_retransmits: u32 = default_maximum_dtls_retransmits,

    pub fn validate(self: *const Options) error{InvalidArgument}!void {
        if (self.initial_dtls_retry_us == 0 or
            self.maximum_dtls_retry_us < self.initial_dtls_retry_us or
            self.maximum_dtls_retry_us > 60_000_000 or
            self.maximum_dtls_retransmits == 0 or
            self.maximum_dtls_retransmits > 32)
        {
            return error.InvalidArgument;
        }
    }
};

pub const TimerOutcome = struct {
    dtls_retransmitted: bool = false,
    dtls_retransmission_exhausted: bool = false,
    data_channel_retransmitted: bool = false,
    media: crypto.webrtc_session.TimerOutcome = .{},

    pub fn any(self: *const TimerOutcome) bool {
        return self.dtls_retransmitted or
            self.data_channel_retransmitted or
            self.media.any();
    }
};

/// Outbound datagram transport used by a relayed peer adapter. The callback
/// owns transport-specific routing (for example TURN Send indications) while
/// the WebRTC protocol state machine remains unchanged.
pub const PeerSender = struct {
    context: *anyopaque,
    send_fn: *const fn (
        context: *anyopaque,
        peer: Address,
        wire: []const u8,
        now_us: u64,
    ) anyerror!void,

    pub fn send(
        self: PeerSender,
        peer: Address,
        wire: []const u8,
        now_us: u64,
    ) anyerror!void {
        return self.send_fn(self.context, peer, wire, now_us);
    }
};

/// A single-peer WebRTC adapter. Socket-backed instances own or borrow one
/// datagram socket; relay-backed instances send through a `PeerSender` and
/// receive already-demultiplexed datagrams via `dispatchFromSource`. Both
/// route STUN Binding, DTLS handshake, SRTP/SRTCP media and optional
/// SCTP/DataChannel traffic into the sans-I/O registry session.
pub const WebRtcUdpPeerAdapter = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: ?net.UdpSession = null,
    owns_socket: bool = true,
    sender: ?PeerSender = null,
    session: *session_mod.WebRtcRegistrySession,
    peer: ?Address = null,
    options: Options = .{},
    dtls_retry_interval_us: u64 = default_initial_dtls_retry_us,
    dtls_next_retransmit_us: ?u64 = null,
    dtls_retransmit_attempts: u32 = 0,
    dtls_retransmission_exhausted: bool = false,
    datagrams_received: u64 = 0,
    datagrams_sent: u64 = 0,
    stun_requests: u64 = 0,
    dtls_datagrams_received: u64 = 0,
    media_datagrams_received: u64 = 0,
    unknown_datagrams_received: u64 = 0,
    dtls_retransmissions_sent: u64 = 0,
    data_channel_inbox: std.ArrayListUnmanaged(crypto.webrtc_datachannel.ReceivedMessage) = .empty,
    data_channel_datagrams_received: u64 = 0,
    data_channel_datagrams_sent: u64 = 0,
    data_channel_messages_received: u64 = 0,
    data_channel_messages_dropped: u64 = 0,
    data_channel_retransmissions_sent: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        socket: net.UdpSession,
        session: *session_mod.WebRtcRegistrySession,
    ) WebRtcUdpPeerAdapter {
        return .{
            .allocator = allocator,
            .io = io,
            .socket = socket,
            .session = session,
        };
    }

    /// Creates a peer adapter that sends through a listener-owned socket. The
    /// listener must destroy the adapter before closing the shared socket.
    pub fn initBorrowed(
        allocator: std.mem.Allocator,
        io: std.Io,
        socket: net.UdpSession,
        session: *session_mod.WebRtcRegistrySession,
    ) WebRtcUdpPeerAdapter {
        return .{
            .allocator = allocator,
            .io = io,
            .socket = socket,
            .owns_socket = false,
            .session = session,
        };
    }

    /// Creates an adapter whose outbound datagrams are delivered through a
    /// caller-owned relay transport instead of a local peer socket.
    pub fn initRelay(
        allocator: std.mem.Allocator,
        io: std.Io,
        session: *session_mod.WebRtcRegistrySession,
        sender: PeerSender,
    ) WebRtcUdpPeerAdapter {
        return .{
            .allocator = allocator,
            .io = io,
            .owns_socket = false,
            .sender = sender,
            .session = session,
        };
    }

    pub fn deinit(self: *WebRtcUdpPeerAdapter) void {
        for (self.data_channel_inbox.items) |*message| {
            message.deinit(self.allocator);
        }
        self.data_channel_inbox.deinit(self.allocator);
        if (self.owns_socket) {
            if (self.socket) |*socket| socket.close(self.io);
        }
        self.* = undefined;
    }

    pub fn localAddress(self: *const WebRtcUdpPeerAdapter) ?Address {
        if (self.socket) |socket| return socket.localAddress();
        return null;
    }

    pub fn peerAddress(self: *const WebRtcUdpPeerAdapter) ?Address {
        return self.peer;
    }

    pub fn peerEndpoint(self: *const WebRtcUdpPeerAdapter) ?crypto.webrtc_stun.Endpoint {
        return if (self.peer) |peer| endpointFromAddress(peer) else null;
    }

    pub fn peerTerminated(self: *const WebRtcUdpPeerAdapter) bool {
        return self.session.state == .closed or self.session.state == .failed;
    }

    pub fn dtlsRetransmissionExhausted(self: *const WebRtcUdpPeerAdapter) bool {
        return self.dtls_retransmission_exhausted;
    }

    pub fn dataChannelEstablished(self: *const WebRtcUdpPeerAdapter) bool {
        return self.session.dataChannelEstablished();
    }

    pub fn setDtlsRetransmissionPolicy(
        self: *WebRtcUdpPeerAdapter,
        initial_retry_us: u64,
        maximum_retry_us: u64,
        maximum_retransmits: u32,
    ) error{InvalidArgument}!void {
        const options = Options{
            .initial_dtls_retry_us = initial_retry_us,
            .maximum_dtls_retry_us = maximum_retry_us,
            .maximum_dtls_retransmits = maximum_retransmits,
        };
        try options.validate();
        self.options = options;
        self.clearDtlsRetransmission();
    }

    /// Receives and dispatches one datagram. STUN responses are consumed as
    /// non-actionable controls; Binding requests, DTLS flights and protected
    /// media are routed into the registry session and any immediate protocol
    /// response is sent before returning.
    pub fn receiveAndDispatch(
        self: *WebRtcUdpPeerAdapter,
        now_us: u64,
    ) !DispatchOutcome {
        if (self.peerTerminated()) return error.InvalidState;
        const socket = if (self.socket) |*value| value else return error.InvalidState;
        var received = try socket.receive(
            self.io,
            self.allocator,
            65_535,
        );
        defer received.packet.release();
        return self.dispatchFromSource(
            received.packet.bytes(),
            received.source,
            now_us,
        );
    }

    /// Routes one already-received datagram from the observed source endpoint.
    /// This is used by a shared-socket listener after it has selected the peer
    /// by source address.
    pub fn dispatchFromSource(
        self: *WebRtcUdpPeerAdapter,
        input: []const u8,
        source: Address,
        now_us: u64,
    ) !DispatchOutcome {
        if (self.peerTerminated()) return error.InvalidState;
        self.datagrams_received += 1;
        if (self.peer) |*peer| {
            if (!peer.eql(&source)) return error.UnexpectedPeer;
        } else {
            self.peer = source;
        }
        const peer = self.peer orelse return error.InvalidState;

        if (isStunMessage(input)) {
            const message = try crypto.webrtc_stun.parseExact(input);
            if (message.class != .request) {
                self.unknown_datagrams_received += 1;
                return .ignored;
            }
            return self.dispatchStun(input, peer, now_us);
        }
        return self.dispatchTransport(input, peer, now_us);
    }

    /// Starts the DTLS handshake for a client-role session and sends the first
    /// flight to the fixed peer. Server-role sessions have no initial flight
    /// and return false after entering their wait state.
    pub fn startDtls(
        self: *WebRtcUdpPeerAdapter,
        now_us: u64,
    ) !bool {
        if (self.peerTerminated()) return error.InvalidState;
        const peer = self.peer orelse return error.PeerNotEstablished;
        const transport = self.session.dtlsTransport() orelse return error.InvalidState;
        var outcome = try transport.startDtls();
        defer outcome.deinit(self.allocator);
        if (outcome.completed) {
            self.clearDtlsRetransmission();
            return false;
        }
        if (outcome.datagram) |wire| {
            try self.send(peer, wire, now_us);
            self.noteDtlsFlightSent(now_us);
            return true;
        }
        return false;
    }

    pub fn sendToPeer(
        self: *WebRtcUdpPeerAdapter,
        wire: []const u8,
        now_us: u64,
    ) !void {
        if (self.peerTerminated()) return error.InvalidState;
        const peer = self.peer orelse return error.PeerNotEstablished;
        try self.send(peer, wire, now_us);
    }

    pub fn nextTimerDeadlineUs(self: *const WebRtcUdpPeerAdapter) ?u64 {
        if (self.peerTerminated()) return null;
        var earliest = self.session.nextTimerDeadlineUs();
        if (self.dtls_next_retransmit_us) |deadline| {
            if (earliest == null or deadline < earliest.?) earliest = deadline;
        }
        return earliest;
    }

    pub fn pollTimers(
        self: *WebRtcUdpPeerAdapter,
        now_us: u64,
    ) !TimerOutcome {
        if (self.peerTerminated()) return .{};
        var outcome: TimerOutcome = .{};
        outcome.media = try self.session.pollTimers(now_us);
        if (outcome.media.keyframe_request) |kind| {
            if (self.peer) |peer| {
                if (self.session.primaryRemoteSsrc()) |media_ssrc| {
                    const sender_ssrc = self.session.localSsrc();
                    const wire = switch (kind) {
                        .pli => try self.session.protectPli(
                            self.allocator,
                            sender_ssrc,
                            media_ssrc,
                        ),
                        .fir => try self.session.protectFir(
                            self.allocator,
                            sender_ssrc,
                            media_ssrc,
                            @truncate(now_us),
                        ),
                    };
                    defer self.allocator.free(wire);
                    try self.send(peer, wire, now_us);
                }
            }
        }
        outcome.dtls_retransmitted = try self.pollDtlsRetransmission(now_us);
        outcome.dtls_retransmission_exhausted = self.dtls_retransmission_exhausted;
        outcome.data_channel_retransmitted = try self.pollDataChannelRetransmission(now_us);
        if (self.peerTerminated()) self.clearDtlsRetransmission();
        return outcome;
    }

    pub fn pollDataChannelRetransmission(
        self: *WebRtcUdpPeerAdapter,
        now_us: u64,
    ) !bool {
        if (self.peerTerminated()) return false;
        const peer = self.peer orelse return false;
        var packet = (try self.session.pollDataChannelRetransmit(now_us)) orelse
            return false;
        defer packet.deinit(self.allocator);
        try self.send(peer, packet.datagram, now_us);
        self.data_channel_datagrams_sent += 1;
        self.data_channel_retransmissions_sent += 1;
        return true;
    }

    pub fn openDataChannel(
        self: *WebRtcUdpPeerAdapter,
        message: crypto.webrtc_dcep.OpenMessage,
        now_us: u64,
    ) !u16 {
        if (self.peerTerminated()) return error.InvalidState;
        const peer = self.peer orelse return error.PeerNotEstablished;
        var outcome = try self.session.openDataChannel(message, now_us);
        defer outcome.deinit(self.allocator);
        try self.send(peer, outcome.packet.datagram, now_us);
        self.data_channel_datagrams_sent += 1;
        return outcome.stream_id;
    }

    pub fn sendDataChannelMessage(
        self: *WebRtcUdpPeerAdapter,
        request: crypto.webrtc_datachannel.SendMessageRequest,
        now_us: u64,
    ) !usize {
        if (self.peerTerminated()) return error.InvalidState;
        const peer = self.peer orelse return error.PeerNotEstablished;
        var outcome = try self.session.sendDataChannelMessage(request, now_us);
        defer outcome.deinit(self.allocator);
        for (outcome.packets) |packet| {
            try self.send(peer, packet.datagram, now_us);
            self.data_channel_datagrams_sent += 1;
        }
        return outcome.packets.len;
    }

    pub fn closeDataChannel(
        self: *WebRtcUdpPeerAdapter,
        stream_id: u16,
        now_us: u64,
    ) !void {
        if (self.peerTerminated()) return error.InvalidState;
        const peer = self.peer orelse return error.PeerNotEstablished;
        var outcome = try self.session.closeDataChannel(stream_id, now_us);
        defer outcome.deinit(self.allocator);
        try self.send(peer, outcome.datagram, now_us);
        self.data_channel_datagrams_sent += 1;
    }

    /// Removes and transfers ownership of one received DataChannel user
    /// message. The caller must release it with `ReceivedMessage.deinit`.
    pub fn takeDataChannelMessage(
        self: *WebRtcUdpPeerAdapter,
    ) ?crypto.webrtc_datachannel.ReceivedMessage {
        if (self.data_channel_inbox.items.len == 0) return null;
        return self.data_channel_inbox.orderedRemove(0);
    }

    pub fn dataChannelInboxCount(self: *const WebRtcUdpPeerAdapter) usize {
        return self.data_channel_inbox.items.len;
    }

    pub fn pollDtlsRetransmission(
        self: *WebRtcUdpPeerAdapter,
        now_us: u64,
    ) !bool {
        if (self.peerTerminated()) {
            self.clearDtlsRetransmission();
            return false;
        }
        const transport = self.session.dtlsTransport() orelse {
            self.clearDtlsRetransmission();
            return false;
        };
        if (transport.dtlsEstablished() and !transport.renegotiating()) {
            self.clearDtlsRetransmission();
            return false;
        }
        if (self.dtls_retransmission_exhausted) return false;
        const deadline = self.dtls_next_retransmit_us orelse return false;
        if (now_us < deadline) return false;
        const peer = self.peer orelse {
            self.clearDtlsRetransmission();
            return false;
        };

        const wire = try transport.retransmitDtls() orelse {
            self.clearDtlsRetransmission();
            return false;
        };
        defer self.allocator.free(wire);
        try self.send(peer, wire, now_us);
        self.dtls_retransmissions_sent += 1;
        self.dtls_retransmit_attempts += 1;

        if (self.dtls_retransmit_attempts >= self.options.maximum_dtls_retransmits) {
            self.dtls_next_retransmit_us = null;
            self.dtls_retransmission_exhausted = true;
            return true;
        }
        const doubled = std.math.mul(
            u64,
            self.dtls_retry_interval_us,
            2,
        ) catch std.math.maxInt(u64);
        self.dtls_retry_interval_us = @min(
            self.options.maximum_dtls_retry_us,
            doubled,
        );
        self.dtls_next_retransmit_us = addSaturating(
            now_us,
            self.dtls_retry_interval_us,
        );
        return true;
    }

    fn dispatchStun(
        self: *WebRtcUdpPeerAdapter,
        input: []const u8,
        peer: Address,
        now_us: u64,
    ) !DispatchOutcome {
        self.stun_requests += 1;
        const now_ns = std.math.mul(
            u64,
            now_us,
            std.time.ns_per_us,
        ) catch std.math.maxInt(u64);
        var outcome = try self.session.handleBindingRequest(
            input,
            endpointFromAddress(peer),
            now_ns,
        );
        defer outcome.deinit(self.allocator);
        try self.send(peer, outcome.wire, now_us);
        return .stun;
    }

    fn dispatchTransport(
        self: *WebRtcUdpPeerAdapter,
        input: []const u8,
        peer: Address,
        now_us: u64,
    ) !DispatchOutcome {
        var outcome = try self.session.handleTransportDatagram(
            self.allocator,
            input,
            now_us,
        );
        defer outcome.deinit(self.allocator);
        switch (outcome) {
            .dtls => |*dtls| {
                self.dtls_datagrams_received += 1;
                if (dtls.datagram) |wire| {
                    try self.send(peer, wire, now_us);
                    if (!dtls.completed) self.noteDtlsFlightSent(now_us);
                }
                if (dtls.data_channel) |*data_channel| {
                    self.data_channel_datagrams_received += 1;
                    for (data_channel.datagrams) |wire| {
                        try self.send(peer, wire, now_us);
                        self.data_channel_datagrams_sent += 1;
                    }
                    try self.captureDataChannelMessages(data_channel);
                }
                if (dtls.application_data != null) {
                    return .ignored;
                }
                if (dtls.completed) {
                    self.clearDtlsRetransmission();
                    return .dtls_established;
                }
                return .dtls;
            },
            .media => |*media_outcome| {
                self.media_datagrams_received += 1;
                switch (media_outcome.*) {
                    .nack => |*nack| {
                        for (nack.response.packets) |wire| {
                            try self.send(peer, wire, now_us);
                        }
                        return .control;
                    },
                    .rtcp, .twcc, .feedback => return .control,
                    .rtp_published,
                    .rtp_keyframe,
                    .rtp_buffered,
                    .rtp_duplicate,
                    => return .media,
                    .stun, .unknown => return .ignored,
                }
            },
            .unknown => {
                self.unknown_datagrams_received += 1;
                return .ignored;
            },
        }
    }

    fn captureDataChannelMessages(
        self: *WebRtcUdpPeerAdapter,
        data_channel: *crypto.webrtc_dtls_transport.DataChannelOutcome,
    ) !void {
        if (data_channel.received.len == 0) return;
        const available = max_data_channel_messages -| self.data_channel_inbox.items.len;
        const accept_count = @min(data_channel.received.len, available);
        if (accept_count != 0) {
            try self.data_channel_inbox.ensureUnusedCapacity(
                self.allocator,
                accept_count,
            );
        }
        for (data_channel.received, 0..) |*message, index| {
            if (index < accept_count) {
                self.data_channel_inbox.appendAssumeCapacity(message.*);
                self.data_channel_messages_received += 1;
            } else {
                self.data_channel_messages_dropped += 1;
                message.deinit(self.allocator);
            }
        }
        self.allocator.free(data_channel.received);
        data_channel.received = &.{};
    }

    fn noteDtlsFlightSent(self: *WebRtcUdpPeerAdapter, now_us: u64) void {
        if (self.peerTerminated()) {
            self.clearDtlsRetransmission();
            return;
        }
        const transport = self.session.dtlsTransport() orelse {
            self.clearDtlsRetransmission();
            return;
        };
        if (transport.dtlsEstablished() and !transport.renegotiating()) {
            self.clearDtlsRetransmission();
            return;
        }
        self.dtls_retry_interval_us = self.options.initial_dtls_retry_us;
        self.dtls_retransmit_attempts = 0;
        self.dtls_retransmission_exhausted = false;
        self.dtls_next_retransmit_us = addSaturating(
            now_us,
            self.dtls_retry_interval_us,
        );
    }

    fn clearDtlsRetransmission(self: *WebRtcUdpPeerAdapter) void {
        self.dtls_retry_interval_us = self.options.initial_dtls_retry_us;
        self.dtls_next_retransmit_us = null;
        self.dtls_retransmit_attempts = 0;
        self.dtls_retransmission_exhausted = false;
    }

    fn send(
        self: *WebRtcUdpPeerAdapter,
        destination: Address,
        wire: []const u8,
        now_us: u64,
    ) !void {
        if (self.sender) |sender| {
            try sender.send(destination, wire, now_us);
            self.datagrams_sent += 1;
            return;
        }
        const socket = if (self.socket) |*value| value else return error.InvalidState;
        try socket.send(self.io, destination, wire);
        self.datagrams_sent += 1;
    }
};

fn addSaturating(a: u64, b: u64) u64 {
    return std.math.add(u64, a, b) catch std.math.maxInt(u64);
}

fn isStunMessage(input: []const u8) bool {
    return input.len >= crypto.webrtc_stun.header_length and
        std.mem.readInt(u32, input[4..8], .big) == crypto.webrtc_stun.magic_cookie;
}

fn endpointFromAddress(address: Address) crypto.webrtc_stun.Endpoint {
    return .{
        .address = switch (address) {
            .ip4 => |ipv4| .{ .ipv4 = ipv4.bytes },
            .ip6 => |ipv6| .{ .ipv6 = ipv6.bytes },
        },
        .port = address.getPort(),
    };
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
            "a=rtpmap:96 H264/90000\r\n" ++
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
            "c=IN IP4 0.0.0.0\r\n" ++
            "a=mid:data-0\r\n" ++
            "a=sctp-port:5000\r\n" ++
            "a=max-message-size:262144\r\n",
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

test "WebRTC UDP peer adapter routes STUN, DTLS retransmissions and SRTP media" {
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
    const peer_fingerprint = crypto.webrtc_sdp.Fingerprint{
        .bytes = try decodeTestFixed(32, test_fingerprint_hex),
    };
    const suites = [_]u16{
        crypto.webrtc_dtls_handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
    };
    const profiles = [_]u16{crypto.webrtc_dtls_handshake.srtp_profile_aes_128_gcm};

    var event_random = std.Random.DefaultPrng.init(7101);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        32,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(7102);
    var registry = @import("registry.zig").Registry.init(
        allocator,
        4,
        4,
        4,
        registry_random.random(),
        &events,
    );
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "webrtc-udp",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);

    var server_pipeline = media.Pipeline.init(allocator, 8);
    defer server_pipeline.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try server_pipeline.subscribe(&consumer);
    var client_pipeline = media.Pipeline.init(allocator, 8);
    defer client_pipeline.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]crypto.webrtc_rtp.Binding{
        .{ .track_id = 1, .payload_type = 96, .clock_rate = 90_000, .codec = .generic },
    };

    const server_media_config = crypto.webrtc_session.Config{
        .role = .publish,
        .signaling = .{
            .local_ice_ufrag = "serverufrag",
            .local_ice_password = "serverpassword",
            .local_fingerprint = peer_fingerprint,
            .session_name = "Rivulet DTLS WHIP",
        },
        .ice = .{
            .local_ufrag = "serverufrag",
            .local_password = "serverpassword",
        },
        .remote_fingerprint = peer_fingerprint,
        .producer = &server_pipeline,
        .tracks = &tracks,
        .bindings = &bindings,
    };
    const server_dtls_config = crypto.webrtc_dtls_handshake_state.Config{
        .role = .server,
        .local_random = testSequence(0x10, crypto.webrtc_dtls_handshake.random_length),
        .ephemeral_seed = testSequence(0x40, 32),
        .cookie_secret = testSequence(0x70, crypto.webrtc_dtls_hello.cookie_length),
        .cipher_suites = &suites,
        .srtp_profiles = &profiles,
        .local_certificate_der = certificate,
        .local_private_key = private_key,
        .expected_peer_fingerprint = crypto.webrtc_dtls_srtp.fromSdpFingerprint(
            peer_fingerprint,
        ),
        .peer_context = "client",
        .now_unix_seconds = test_now_unix_seconds,
        .renegotiation = .{
            .local_random = testSequence(0x80, crypto.webrtc_dtls_handshake.random_length),
            .ephemeral_seed = testSequence(0xa0, 32),
        },
    };
    const client_media_config = crypto.webrtc_session.Config{
        .role = .play,
        .signaling = .{
            .local_ice_ufrag = "clientufrag",
            .local_ice_password = "clientpassword",
            .local_fingerprint = peer_fingerprint,
            .session_name = "Rivulet DTLS WHEP",
        },
        .ice = .{
            .local_ufrag = "clientufrag",
            .local_password = "clientpassword",
        },
        .remote_fingerprint = peer_fingerprint,
        .producer = &client_pipeline,
        .tracks = &tracks,
        .bindings = &bindings,
    };
    const client_dtls_config = crypto.webrtc_dtls_handshake_state.Config{
        .role = .client,
        .local_random = testSequence(0x20, crypto.webrtc_dtls_handshake.random_length),
        .ephemeral_seed = testSequence(0x60, 32),
        .cipher_suites = &suites,
        .srtp_profiles = &profiles,
        .local_certificate_der = certificate,
        .local_private_key = private_key,
        .expected_peer_fingerprint = crypto.webrtc_dtls_srtp.fromSdpFingerprint(
            peer_fingerprint,
        ),
        .now_unix_seconds = test_now_unix_seconds,
        .renegotiation = .{
            .local_random = testSequence(0x90, crypto.webrtc_dtls_handshake.random_length),
            .ephemeral_seed = testSequence(0xb0, 32),
        },
    };
    const server_data_channel_config = crypto.webrtc_datachannel.Config{
        .association = .{
            .role = .server,
            .local_port = 5000,
            .remote_port = 5000,
            .local_verification_tag = 0x2222_2222,
            .local_initial_tsn = 200,
            .outbound_streams = 8,
            .inbound_streams = 8,
        },
        .dtls_role = .server,
        .data_options = .{
            .maximum_sent_chunks = 16,
            .retransmission_timeout_us = 100_000,
            .maximum_retransmits = 3,
        },
        .assembler_options = .{
            .maximum_message_bytes = 4096,
            .maximum_streams = 4,
            .maximum_fragments_per_message = 16,
        },
    };
    const client_data_channel_config = crypto.webrtc_datachannel.Config{
        .association = .{
            .role = .client,
            .local_port = 5000,
            .remote_port = 5000,
            .local_verification_tag = 0x1111_1111,
            .local_initial_tsn = 100,
            .outbound_streams = 8,
            .inbound_streams = 8,
        },
        .dtls_role = .client,
        .data_options = .{
            .maximum_sent_chunks = 16,
            .retransmission_timeout_us = 100_000,
            .maximum_retransmits = 3,
        },
        .assembler_options = .{
            .maximum_message_bytes = 4096,
            .maximum_streams = 4,
            .maximum_fragments_per_message = 16,
        },
    };

    var server_random = std.Random.DefaultPrng.init(7103);
    var server_session = try session_mod.WebRtcRegistrySession.init(
        allocator,
        server_random.random(),
        &registry,
        .{
            .stream_id = registry.streamByKey(&stream_key).?.id,
            .media = server_media_config,
            .dtls = server_dtls_config,
            .data_channel = server_data_channel_config,
        },
    );
    defer server_session.deinit();
    var client_random = std.Random.DefaultPrng.init(7104);
    var client = try crypto.webrtc_dtls_transport.WebRtcDtlsTransport.init(
        allocator,
        client_random.random(),
        .{
            .media = client_media_config,
            .dtls = client_dtls_config,
            .data_channel = client_data_channel_config,
        },
    );
    defer client.deinit();

    const server_offer = try buildOfferSdp(
        allocator,
        peer_fingerprint,
        "clientufrag",
        "clientpassword",
    );
    defer allocator.free(server_offer);
    const client_offer = try buildOfferSdp(
        allocator,
        peer_fingerprint,
        "serverufrag",
        "serverpassword",
    );
    defer allocator.free(client_offer);
    var server_answer = try server_session.handleOffer(allocator, server_offer, 2);
    defer server_answer.deinit(allocator);
    var client_answer = try client.handleOffer(allocator, client_offer);
    defer client_answer.deinit(allocator);

    const client_local_binding = try buildBindingRequest(
        allocator,
        "clientufrag",
        "serverufrag",
        "clientpassword",
        2,
    );
    defer allocator.free(client_local_binding);
    var client_binding = try client.handleBindingRequest(
        client_local_binding,
        .{ .address = .{ .ipv4 = .{ 192, 0, 2, 20 } }, .port = 50_001 },
        4,
    );
    defer client_binding.deinit(allocator);
    try std.testing.expect(client_binding.nominated);

    var server_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 1, .low = 1 },
        .{},
    );
    const server_address = server_socket.localAddress();
    var adapter = WebRtcUdpPeerAdapter.init(
        allocator,
        io,
        server_socket,
        &server_session,
    );
    defer adapter.deinit();
    try adapter.setDtlsRetransmissionPolicy(500_000, 2_000_000, 3);
    try std.testing.expectError(
        error.InvalidArgument,
        adapter.setDtlsRetransmissionPolicy(0, 2_000_000, 3),
    );
    try std.testing.expectError(
        error.InvalidArgument,
        adapter.setDtlsRetransmissionPolicy(500_000, 400_000, 3),
    );
    try std.testing.expectError(
        error.InvalidArgument,
        adapter.setDtlsRetransmissionPolicy(500_000, 2_000_000, 0),
    );

    var client_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 2, .low = 2 },
        .{},
    );
    defer client_socket.close(io);

    const server_binding_request = try buildBindingRequest(
        allocator,
        "serverufrag",
        "clientufrag",
        "serverpassword",
        1,
    );
    defer allocator.free(server_binding_request);
    try client_socket.send(io, server_address, server_binding_request);
    try std.testing.expectEqual(
        DispatchOutcome.stun,
        try adapter.receiveAndDispatch(100),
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
    try std.testing.expectEqual(session_mod.State.ready, server_session.state);
    try std.testing.expectEqual(@as(u64, 1), adapter.stun_requests);
    try std.testing.expectEqual(@as(u64, 1), adapter.datagrams_received);
    try std.testing.expectEqual(@as(u64, 1), adapter.datagrams_sent);

    try std.testing.expect(!(try adapter.startDtls(150)));
    var client_start = try client.startDtls();
    defer client_start.deinit(allocator);
    const client_hello = client_start.datagram orelse
        return error.TestExpectedDatagram;
    try client_socket.send(io, server_address, client_hello);
    try std.testing.expectEqual(
        DispatchOutcome.dtls,
        try adapter.receiveAndDispatch(200),
    );
    var hvr = try client_socket.receive(io, allocator, 65_535);
    defer hvr.packet.release();
    var second_hello = try client.handleDatagram(hvr.packet.bytes(), 300);
    defer second_hello.deinit(allocator);
    try std.testing.expect(second_hello == .dtls);
    try client_socket.send(
        io,
        server_address,
        second_hello.dtls.datagram.?,
    );
    try std.testing.expectEqual(
        DispatchOutcome.dtls,
        try adapter.receiveAndDispatch(400),
    );

    var dropped_renegotiation_server_flight = try client_socket.receive(
        io,
        allocator,
        65_535,
    );
    dropped_renegotiation_server_flight.packet.release();
    try std.testing.expectEqual(@as(?u64, 500_400), adapter.nextTimerDeadlineUs());
    const not_due = try adapter.pollTimers(500_399);
    try std.testing.expect(!not_due.dtls_retransmitted);
    const due = try adapter.pollTimers(500_400);
    try std.testing.expect(due.dtls_retransmitted);
    try std.testing.expectEqual(@as(u64, 1), adapter.dtls_retransmissions_sent);
    try std.testing.expectEqual(@as(?u64, 1_500_400), adapter.dtls_next_retransmit_us);
    const second_retry = try adapter.pollTimers(1_500_400);
    try std.testing.expect(second_retry.dtls_retransmitted);
    try std.testing.expectEqual(@as(?u64, 3_500_400), adapter.dtls_next_retransmit_us);
    const final_retry = try adapter.pollTimers(3_500_400);
    try std.testing.expect(final_retry.dtls_retransmitted);
    try std.testing.expect(final_retry.dtls_retransmission_exhausted);
    try std.testing.expect(adapter.dtlsRetransmissionExhausted());
    try std.testing.expect(adapter.dtls_next_retransmit_us == null);
    try std.testing.expect(!(try adapter.pollDtlsRetransmission(10_000_000)));

    var first_retry_flight = try client_socket.receive(io, allocator, 65_535);
    first_retry_flight.packet.release();
    var second_retry_flight = try client_socket.receive(io, allocator, 65_535);
    second_retry_flight.packet.release();
    var server_flight = try client_socket.receive(io, allocator, 65_535);
    defer server_flight.packet.release();
    var client_flight = try client.handleDatagram(
        server_flight.packet.bytes(),
        500_500,
    );
    defer client_flight.deinit(allocator);
    try std.testing.expect(client_flight == .dtls);
    try client_socket.send(
        io,
        server_address,
        client_flight.dtls.datagram.?,
    );
    try std.testing.expectEqual(
        DispatchOutcome.dtls_established,
        try adapter.receiveAndDispatch(500_600),
    );
    var server_finished = try client_socket.receive(io, allocator, 65_535);
    defer server_finished.packet.release();
    var client_done = try client.handleDatagram(
        server_finished.packet.bytes(),
        500_700,
    );
    defer client_done.deinit(allocator);
    try std.testing.expect(client_done == .dtls);
    try std.testing.expect(client_done.dtls.completed);
    try std.testing.expect(server_session.dtlsTransport().?.dtlsEstablished());
    try std.testing.expect(client.dtlsEstablished());
    try std.testing.expect(server_session.media.sessionKeys() != null);
    try std.testing.expect(client.mediaSession().sessionKeys() != null);
    try std.testing.expect(adapter.dtls_next_retransmit_us == null);

    const client_rtp = try client.mediaSession().protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = true,
            .payload_type = 96,
            .sequence = 1,
            .timestamp = 90_000,
            .ssrc = 0x1234_5678,
            .payload = "udp DTLS media",
        },
    );
    defer allocator.free(client_rtp);
    try client_socket.send(io, server_address, client_rtp);
    try std.testing.expectEqual(
        DispatchOutcome.media,
        try adapter.receiveAndDispatch(500_800),
    );
    try std.testing.expectEqual(@as(usize, 1), counting.frames);

    const server_rtp = try server_session.protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = true,
            .payload_type = 96,
            .sequence = 1,
            .timestamp = 90_000,
            .ssrc = 0x1234_5678,
            .payload = "udp DTLS reply",
        },
    );
    defer allocator.free(server_rtp);
    try adapter.sendToPeer(server_rtp, 500_850);
    var client_reply = try client_socket.receive(io, allocator, 65_535);
    defer client_reply.packet.release();
    var client_incoming = try client.handleDatagram(
        client_reply.packet.bytes(),
        500_900,
    );
    defer client_incoming.deinit(allocator);
    try std.testing.expect(client_incoming == .media);
    try std.testing.expectEqual(
        crypto.webrtc_session.IncomingOutcome.rtp_published,
        client_incoming.media,
    );

    try server_session.requestKeyframe(.pli, 510_000);
    const pli_timer = try adapter.pollTimers(510_000);
    try std.testing.expectEqual(
        @as(?crypto.webrtc_keyframe.Kind, .pli),
        pli_timer.media.keyframe_request,
    );
    var pli_wire = try client_socket.receive(io, allocator, 65_535);
    defer pli_wire.packet.release();
    var pli_incoming = try client.handleDatagram(pli_wire.packet.bytes(), 510_100);
    defer pli_incoming.deinit(allocator);
    try std.testing.expect(pli_incoming == .media);
    try std.testing.expect(pli_incoming.media.feedback == .pli);
    try std.testing.expectEqual(
        @as(?crypto.webrtc_keyframe.Kind, .pli),
        client.mediaSession().takeRemoteKeyframeRequest(),
    );

    try server_session.requestKeyframe(.fir, 710_000);
    const fir_timer = try adapter.pollTimers(710_000);
    try std.testing.expectEqual(
        @as(?crypto.webrtc_keyframe.Kind, .fir),
        fir_timer.media.keyframe_request,
    );
    var fir_wire = try client_socket.receive(io, allocator, 65_535);
    defer fir_wire.packet.release();
    var fir_incoming = try client.handleDatagram(fir_wire.packet.bytes(), 710_100);
    defer fir_incoming.deinit(allocator);
    try std.testing.expect(fir_incoming == .media);
    try std.testing.expect(fir_incoming.media.feedback == .fir);
    try std.testing.expectEqual(
        @as(?crypto.webrtc_keyframe.Kind, .fir),
        client.mediaSession().takeRemoteKeyframeRequest(),
    );

    try std.testing.expect(client_done.dtls.data_channel != null);
    try std.testing.expectEqual(
        @as(usize, 1),
        client_done.dtls.data_channel.?.datagrams.len,
    );
    try client_socket.send(
        io,
        server_address,
        client_done.dtls.data_channel.?.datagrams[0],
    );
    try std.testing.expectEqual(
        DispatchOutcome.dtls,
        try adapter.receiveAndDispatch(500_750),
    );
    var server_init_ack = try client_socket.receive(io, allocator, 65_535);
    defer server_init_ack.packet.release();
    var client_cookie_echo = try client.handleDatagram(
        server_init_ack.packet.bytes(),
        500_760,
    );
    defer client_cookie_echo.deinit(allocator);
    try std.testing.expect(client_cookie_echo == .dtls);
    try std.testing.expect(client_cookie_echo.dtls.data_channel != null);
    try std.testing.expectEqual(
        @as(usize, 1),
        client_cookie_echo.dtls.data_channel.?.datagrams.len,
    );
    try client_socket.send(
        io,
        server_address,
        client_cookie_echo.dtls.data_channel.?.datagrams[0],
    );
    try std.testing.expectEqual(
        DispatchOutcome.dtls,
        try adapter.receiveAndDispatch(500_770),
    );
    var server_cookie_ack = try client_socket.receive(io, allocator, 65_535);
    defer server_cookie_ack.packet.release();
    var client_established = try client.handleDatagram(
        server_cookie_ack.packet.bytes(),
        500_780,
    );
    defer client_established.deinit(allocator);
    try std.testing.expect(client_established == .dtls);
    try std.testing.expect(client_established.dtls.data_channel != null);
    try std.testing.expect(client_established.dtls.data_channel.?.association_completed);
    try std.testing.expect(client_established.dtls.data_channel.?.data_channel_established);
    try std.testing.expect(adapter.dataChannelEstablished());
    try std.testing.expect(client.dataChannelEstablished());

    const stream_id = try adapter.openDataChannel(.{
        .channel_type = .reliable,
        .label = "udp",
        .protocol = "text",
    }, 500_800);
    try std.testing.expectEqual(@as(u16, 1), stream_id);
    var client_open = try client_socket.receive(io, allocator, 65_535);
    defer client_open.packet.release();
    var client_open_outcome = try client.handleDatagram(
        client_open.packet.bytes(),
        500_810,
    );
    defer client_open_outcome.deinit(allocator);
    try std.testing.expect(client_open_outcome == .dtls);
    try std.testing.expect(client_open_outcome.dtls.data_channel != null);
    try std.testing.expect(client_open_outcome.dtls.data_channel.?.datagrams.len >= 1);
    for (client_open_outcome.dtls.data_channel.?.datagrams) |wire| {
        try client_socket.send(io, server_address, wire);
        try std.testing.expectEqual(
            DispatchOutcome.dtls,
            try adapter.receiveAndDispatch(500_820),
        );
    }
    var server_dcep_sack = try client_socket.receive(io, allocator, 65_535);
    defer server_dcep_sack.packet.release();
    var client_sack_outcome = try client.handleDatagram(
        server_dcep_sack.packet.bytes(),
        500_830,
    );
    defer client_sack_outcome.deinit(allocator);
    try std.testing.expect(client_sack_outcome == .dtls);
    try std.testing.expectEqual(
        crypto.webrtc_dcep.ChannelState.open,
        server_session.dataChannelChannel(1).?.state,
    );
    try std.testing.expectEqual(
        crypto.webrtc_dcep.ChannelState.open,
        client.dataChannelChannel(1).?.state,
    );

    var sent = try client.sendDataChannelMessage(.{
        .stream_id = 1,
        .kind = .string,
        .user_data = "hello over UDP DataChannel",
        .maximum_fragment_bytes = 8,
    }, 500_900);
    defer sent.deinit(allocator);
    try std.testing.expect(sent.packets.len > 1);
    for (sent.packets) |packet| {
        try client_socket.send(io, server_address, packet.datagram);
        try std.testing.expectEqual(
            DispatchOutcome.dtls,
            try adapter.receiveAndDispatch(500_910),
        );
        var sack_packet = try client_socket.receive(io, allocator, 65_535);
        defer sack_packet.packet.release();
        var sack_outcome = try client.handleDatagram(
            sack_packet.packet.bytes(),
            500_920,
        );
        defer sack_outcome.deinit(allocator);
        try std.testing.expect(sack_outcome == .dtls);
    }
    try std.testing.expectEqual(@as(usize, 1), adapter.dataChannelInboxCount());
    var received = adapter.takeDataChannelMessage() orelse
        return error.TestExpectedDataChannelMessage;
    defer received.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 1), received.stream_id);
    try std.testing.expectEqual(
        @as(u32, crypto.webrtc_sctp.ppid_webrtc_string),
        received.ppid,
    );
    try std.testing.expectEqualStrings("hello over UDP DataChannel", received.user_data);
    try std.testing.expectEqual(@as(usize, 0), adapter.dataChannelInboxCount());

    const server_packets = try adapter.sendDataChannelMessage(.{
        .stream_id = 1,
        .kind = .string,
        .user_data = "server retransmit",
    }, 501_000);
    try std.testing.expectEqual(@as(usize, 1), server_packets);
    var dropped = try client_socket.receive(io, allocator, 65_535);
    dropped.packet.release();
    try std.testing.expectEqual(
        @as(?u64, 601_000),
        server_session.nextDataChannelRetransmitDeadlineUs(),
    );
    try std.testing.expectEqual(@as(?u64, 601_000), adapter.nextTimerDeadlineUs());
    try std.testing.expect(try adapter.pollDataChannelRetransmission(601_000));
    try std.testing.expectEqual(@as(u64, 1), adapter.data_channel_retransmissions_sent);
    var retransmit_packet = try client_socket.receive(io, allocator, 65_535);
    defer retransmit_packet.packet.release();
    var client_retransmit = try client.handleDatagram(
        retransmit_packet.packet.bytes(),
        601_010,
    );
    defer client_retransmit.deinit(allocator);
    try std.testing.expect(client_retransmit == .dtls);
    try std.testing.expect(client_retransmit.dtls.data_channel != null);
    try std.testing.expectEqual(
        @as(usize, 1),
        client_retransmit.dtls.data_channel.?.received.len,
    );
    try std.testing.expectEqualStrings(
        "server retransmit",
        client_retransmit.dtls.data_channel.?.received[0].user_data,
    );
    try std.testing.expectEqual(
        @as(usize, 1),
        client_retransmit.dtls.data_channel.?.datagrams.len,
    );
    try client_socket.send(
        io,
        server_address,
        client_retransmit.dtls.data_channel.?.datagrams[0],
    );
    try std.testing.expectEqual(
        DispatchOutcome.dtls,
        try adapter.receiveAndDispatch(601_020),
    );
    try std.testing.expect(server_session.nextDataChannelRetransmitDeadlineUs() == null);
    var data_channel_metrics = @import("rivulet-observability").MetricRegistry.init(
        allocator,
    );
    defer data_channel_metrics.deinit();
    try server_session.recordMetrics(&data_channel_metrics, "webrtc_udp_dc");
    try std.testing.expectEqual(
        @as(f64, 1),
        data_channel_metrics.value(
            "webrtc_udp_dc_data_channel_messages_received_total",
        ).?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        data_channel_metrics.value(
            "webrtc_udp_dc_data_channel_messages_sent_total",
        ).?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        data_channel_metrics.value(
            "webrtc_udp_dc_data_channel_retransmissions_total",
        ).?,
    );
    try std.testing.expect(
        data_channel_metrics.value(
            "webrtc_udp_dc_data_channel_sent_chunks_total",
        ).? > 0,
    );
    try std.testing.expect(
        data_channel_metrics.value(
            "webrtc_udp_dc_data_channel_received_chunks_total",
        ).? > 0,
    );

    const queued_packets = try adapter.sendDataChannelMessage(.{
        .stream_id = 1,
        .kind = .string,
        .user_data = "queued across renegotiation",
    }, 601_030);
    try std.testing.expectEqual(@as(usize, 1), queued_packets);
    var dropped_queued_packet = try client_socket.receive(io, allocator, 65_535);
    dropped_queued_packet.packet.release();
    try std.testing.expectEqual(
        @as(?u64, 701_030),
        server_session.nextDataChannelRetransmitDeadlineUs(),
    );

    const pre_renegotiation_salt =
        server_session.media.sessionKeys().?.srtp_send.salt;
    const dtls_retransmissions_before_renegotiation =
        adapter.dtls_retransmissions_sent;
    var renegotiation_start = try client.startRenegotiation();
    defer renegotiation_start.deinit(allocator);
    try std.testing.expect(client.renegotiating());
    const renegotiation_hello = renegotiation_start.datagram orelse
        return error.TestExpectedDatagram;
    try client_socket.send(io, server_address, renegotiation_hello);
    try std.testing.expectEqual(
        DispatchOutcome.dtls,
        try adapter.receiveAndDispatch(601_040),
    );
    var renegotiation_hvr_packet = try client_socket.receive(
        io,
        allocator,
        65_535,
    );
    defer renegotiation_hvr_packet.packet.release();
    var client_second_hello = try client.handleDatagram(
        renegotiation_hvr_packet.packet.bytes(),
        601_050,
    );
    defer client_second_hello.deinit(allocator);
    try std.testing.expect(client_second_hello == .dtls);
    try std.testing.expect(client_second_hello.dtls.datagram != null);
    try std.testing.expect(!client_second_hello.dtls.renegotiated);
    try client_socket.send(
        io,
        server_address,
        client_second_hello.dtls.datagram.?,
    );
    try std.testing.expectEqual(
        DispatchOutcome.dtls,
        try adapter.receiveAndDispatch(601_060),
    );
    const server_transport = server_session.dtlsTransport().?;
    try std.testing.expect(server_transport.renegotiating());
    try std.testing.expect(server_session.nextDataChannelRetransmitDeadlineUs() == null);
    try std.testing.expect(
        !(try adapter.pollDataChannelRetransmission(701_030)),
    );
    const renegotiation_server_flight_deadline: u64 = 1_101_060;
    try std.testing.expectEqual(
        @as(?u64, renegotiation_server_flight_deadline),
        adapter.nextTimerDeadlineUs(),
    );

    var dropped_server_flight = try client_socket.receive(io, allocator, 65_535);
    dropped_server_flight.packet.release();
    const renegotiation_not_due = try adapter.pollTimers(
        renegotiation_server_flight_deadline - 1,
    );
    try std.testing.expect(!renegotiation_not_due.dtls_retransmitted);
    const renegotiation_due = try adapter.pollTimers(
        renegotiation_server_flight_deadline,
    );
    try std.testing.expect(renegotiation_due.dtls_retransmitted);
    try std.testing.expect(!renegotiation_due.data_channel_retransmitted);
    try std.testing.expectEqual(
        dtls_retransmissions_before_renegotiation + 1,
        adapter.dtls_retransmissions_sent,
    );
    var retransmitted_server_flight = try client_socket.receive(
        io,
        allocator,
        65_535,
    );
    defer retransmitted_server_flight.packet.release();
    var client_renegotiation_flight = try client.handleDatagram(
        retransmitted_server_flight.packet.bytes(),
        1_101_070,
    );
    defer client_renegotiation_flight.deinit(allocator);
    try std.testing.expect(client_renegotiation_flight == .dtls);
    try std.testing.expect(client_renegotiation_flight.dtls.datagram != null);
    try client_socket.send(
        io,
        server_address,
        client_renegotiation_flight.dtls.datagram.?,
    );
    try std.testing.expectEqual(
        DispatchOutcome.dtls,
        try adapter.receiveAndDispatch(1_101_080),
    );
    var server_final_packet = try client_socket.receive(io, allocator, 65_535);
    defer server_final_packet.packet.release();
    var client_final_outcome = try client.handleDatagram(
        server_final_packet.packet.bytes(),
        1_101_090,
    );
    defer client_final_outcome.deinit(allocator);
    try std.testing.expect(client_final_outcome == .dtls);
    try std.testing.expect(!client_final_outcome.dtls.completed);
    try std.testing.expect(client_final_outcome.dtls.renegotiated);
    try std.testing.expect(client_final_outcome.dtls.datagram == null);
    try std.testing.expect(!client.renegotiating());
    try std.testing.expect(!server_transport.renegotiating());
    try std.testing.expect(adapter.dtls_next_retransmit_us == null);

    const post_renegotiation_salt =
        server_session.media.sessionKeys().?.srtp_send.salt;
    try std.testing.expect(!std.mem.eql(
        u8,
        &pre_renegotiation_salt,
        &post_renegotiation_salt,
    ));
    try std.testing.expectEqualSlices(
        u8,
        &post_renegotiation_salt,
        &client.mediaSession().sessionKeys().?.srtp_receive.salt,
    );
    try std.testing.expectEqual(
        @as(?u64, 701_030),
        server_session.nextDataChannelRetransmitDeadlineUs(),
    );
    try std.testing.expect(try adapter.pollDataChannelRetransmission(1_101_100));
    try std.testing.expectEqual(
        @as(u64, 2),
        adapter.data_channel_retransmissions_sent,
    );
    var rekeyed_retransmit_packet = try client_socket.receive(
        io,
        allocator,
        65_535,
    );
    defer rekeyed_retransmit_packet.packet.release();
    var client_rekeyed_retransmit = try client.handleDatagram(
        rekeyed_retransmit_packet.packet.bytes(),
        1_101_110,
    );
    defer client_rekeyed_retransmit.deinit(allocator);
    try std.testing.expect(client_rekeyed_retransmit == .dtls);
    try std.testing.expect(client_rekeyed_retransmit.dtls.data_channel != null);
    try std.testing.expectEqual(
        @as(usize, 1),
        client_rekeyed_retransmit.dtls.data_channel.?.received.len,
    );
    try std.testing.expectEqualStrings(
        "queued across renegotiation",
        client_rekeyed_retransmit.dtls.data_channel.?.received[0].user_data,
    );
    try std.testing.expect(
        client_rekeyed_retransmit.dtls.data_channel.?.datagrams.len >= 1,
    );
    for (client_rekeyed_retransmit.dtls.data_channel.?.datagrams) |wire| {
        try client_socket.send(io, server_address, wire);
        try std.testing.expectEqual(
            DispatchOutcome.dtls,
            try adapter.receiveAndDispatch(1_101_120),
        );
    }
    try std.testing.expect(server_session.nextDataChannelRetransmitDeadlineUs() == null);

    try adapter.closeDataChannel(1, 601_100);
    try std.testing.expectEqual(
        @as(?u64, 701_100),
        server_session.nextDataChannelRetransmitDeadlineUs(),
    );
    var client_reset_packet = try client_socket.receive(io, allocator, 65_535);
    defer client_reset_packet.packet.release();
    var client_reset = try client.handleDatagram(
        client_reset_packet.packet.bytes(),
        601_100,
    );
    defer client_reset.deinit(allocator);
    try std.testing.expect(client_reset == .dtls);
    try std.testing.expect(client_reset.dtls.data_channel != null);
    try std.testing.expectEqual(
        @as(usize, 1),
        client_reset.dtls.data_channel.?.datagrams.len,
    );
    try client_socket.send(
        io,
        server_address,
        client_reset.dtls.data_channel.?.datagrams[0],
    );
    try std.testing.expectEqual(
        DispatchOutcome.dtls,
        try adapter.receiveAndDispatch(601_110),
    );
    try std.testing.expect(
        server_session.nextDataChannelRetransmitDeadlineUs() == null,
    );
    var server_reset_packet = try client_socket.receive(io, allocator, 65_535);
    defer server_reset_packet.packet.release();
    var client_reset_done = try client.handleDatagram(
        server_reset_packet.packet.bytes(),
        601_120,
    );
    defer client_reset_done.deinit(allocator);
    try std.testing.expect(client_reset_done == .dtls);
    try std.testing.expect(client_reset_done.dtls.data_channel != null);
    try std.testing.expectEqual(
        @as(usize, 1),
        client_reset_done.dtls.data_channel.?.closed_streams.len,
    );
    try std.testing.expectEqual(
        @as(u16, 1),
        client_reset_done.dtls.data_channel.?.closed_streams[0],
    );
    try std.testing.expect(server_session.dataChannelChannel(1) == null);
    try std.testing.expect(client.dataChannelChannel(1) == null);

    try server_session.close(server_session.resourceId(), 711_000);
    try std.testing.expect(adapter.peerTerminated());
    try std.testing.expectError(
        error.InvalidState,
        adapter.receiveAndDispatch(711_100),
    );
}
