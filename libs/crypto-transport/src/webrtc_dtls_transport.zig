const std = @import("std");
const dtls_pkg = @import("rivulet_dtls");
const dtls_handshake = dtls_pkg.handshake_state;
const dtls_srtp = @import("webrtc_dtls_srtp.zig");
const webrtc_session = @import("webrtc_session.zig");
const sdp = @import("webrtc_sdp.zig");
const stun = @import("webrtc_stun.zig");
const ice = @import("webrtc_ice_lite.zig");
const signaling = @import("webrtc_signaling.zig");
const media_mod = @import("rivulet-media");
const rtp_mod = @import("webrtc_rtp.zig");
const dtls_protocol = dtls_pkg.handshake;
const dtls_hello = dtls_pkg.hello;
const datachannel = @import("webrtc_datachannel.zig");
const dcep = @import("webrtc_dcep.zig");
const sctp = @import("webrtc_sctp.zig");

/// Sans-I/O WebRTC transport facade combining DTLS 1.2 handshake completion
/// with deferred SRTP/SRTCP media security, optional SCTP/DataChannel traffic
/// and datagram routing.
pub const TransportError = dtls_handshake.DtlsHandshakeError ||
    webrtc_session.SessionError || datachannel.Error || error{
    InvalidConfig,
    UnexpectedState,
    HandshakeNotEstablished,
    DataChannelNotEstablished,
    UnexpectedDatagram,
};

pub const Config = struct {
    media: webrtc_session.Config,
    dtls: dtls_handshake.Config,
    data_channel: ?datachannel.Config = null,
};

pub const DataChannelDatagram = struct {
    datagram: []u8,
    tsn: u32,

    pub fn deinit(self: *DataChannelDatagram, allocator: std.mem.Allocator) void {
        allocator.free(self.datagram);
        self.* = undefined;
    }
};

pub const DataChannelOpenOutcome = struct {
    stream_id: u16,
    packet: DataChannelDatagram,

    pub fn deinit(self: *DataChannelOpenOutcome, allocator: std.mem.Allocator) void {
        self.packet.deinit(allocator);
        self.* = undefined;
    }
};

pub const DataChannelSendOutcome = struct {
    packets: []DataChannelDatagram,

    pub fn deinit(self: *DataChannelSendOutcome, allocator: std.mem.Allocator) void {
        for (self.packets) |*packet| packet.deinit(allocator);
        if (self.packets.len != 0) allocator.free(self.packets);
        self.* = undefined;
    }
};

pub const DataChannelCloseOutcome = struct {
    stream_id: u16,
    request_sequence: u32,
    datagram: []u8,

    pub fn deinit(self: *DataChannelCloseOutcome, allocator: std.mem.Allocator) void {
        allocator.free(self.datagram);
        self.* = undefined;
    }
};

pub const DataChannelOutcome = struct {
    /// Owned encrypted DTLS application-data records carrying SCTP packets.
    datagrams: [][]u8 = &.{},
    received: []datachannel.ReceivedMessage = &.{},
    closed_streams: []u16 = &.{},
    association_completed: bool = false,
    data_channel_established: bool = false,
    data_chunks: usize = 0,
    duplicates: usize = 0,
    buffered_out_of_order: usize = 0,
    dropped_out_of_order: usize = 0,
    sacked_sent_chunks: usize = 0,
    close_failures: usize = 0,

    pub fn deinit(self: *DataChannelOutcome, allocator: std.mem.Allocator) void {
        for (self.datagrams) |bytes| allocator.free(bytes);
        if (self.datagrams.len != 0) allocator.free(self.datagrams);
        for (self.received) |*message| message.deinit(allocator);
        if (self.received.len != 0) allocator.free(self.received);
        if (self.closed_streams.len != 0) allocator.free(self.closed_streams);
        self.* = undefined;
    }
};

/// Owned DTLS-layer result carrying an optional outbound flight, optional
/// decrypted application-data payload and optional DataChannel outcome.
pub const DtlsOutcome = struct {
    datagram: ?[]u8 = null,
    application_data: ?[]u8 = null,
    data_channel: ?DataChannelOutcome = null,
    /// True only when this datagram completed the DTLS handshake.
    completed: bool = false,
    /// True when this datagram completed a renegotiation handshake.
    renegotiated: bool = false,

    pub fn deinit(self: *DtlsOutcome, allocator: std.mem.Allocator) void {
        if (self.datagram) |bytes| allocator.free(bytes);
        if (self.application_data) |bytes| allocator.free(bytes);
        if (self.data_channel) |*outcome| outcome.deinit(allocator);
        self.* = undefined;
    }
};

pub const IncomingOutcome = union(enum) {
    dtls: DtlsOutcome,
    media: webrtc_session.IncomingOutcome,
    unknown,

    pub fn deinit(self: *IncomingOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .dtls => |*outcome| outcome.deinit(allocator),
            .media => |*outcome| outcome.deinit(allocator),
            .unknown => {},
        }
        self.* = undefined;
    }
};

pub const WebRtcDtlsTransport = struct {
    allocator: std.mem.Allocator,
    media: webrtc_session.WebRtcMediaSession,
    handshake: dtls_handshake.DtlsHandshake,
    data_channel: ?datachannel.DataChannelSession = null,
    data_channel_started: bool = false,
    dtls_established: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        random: std.Random,
        config: Config,
    ) TransportError!WebRtcDtlsTransport {
        if (config.media.security != null) return error.InvalidConfig;
        const remote_fingerprint = config.media.remote_fingerprint orelse
            return error.InvalidConfig;
        if (!dtls_srtp.matchesSdpFingerprint(
            config.dtls.expected_peer_fingerprint,
            remote_fingerprint,
        )) {
            return error.InvalidConfig;
        }
        try config.media.validate();
        if (config.data_channel) |data_channel_config| {
            try data_channel_config.validate();
            const dcep_role: dcep.DtlsRole = switch (config.dtls.role) {
                .client => .client,
                .server => .server,
            };
            if (data_channel_config.dtls_role != dcep_role) return error.InvalidConfig;
            const association_role: sctp.AssociationRole = switch (config.dtls.role) {
                .client => .client,
                .server => .server,
            };
            if (data_channel_config.association.role != association_role) {
                return error.InvalidConfig;
            }
        }

        var media = try webrtc_session.WebRtcMediaSession.init(
            allocator,
            random,
            config.media,
        );
        errdefer media.deinit();
        var handshake = try dtls_handshake.DtlsHandshake.init(allocator, config.dtls);
        errdefer handshake.deinit();
        var data_channel: ?datachannel.DataChannelSession = null;
        if (config.data_channel) |data_channel_config| {
            data_channel = try datachannel.DataChannelSession.init(
                allocator,
                data_channel_config,
            );
        }
        errdefer {
            if (data_channel) |*session| session.deinit();
        }
        return .{
            .allocator = allocator,
            .media = media,
            .handshake = handshake,
            .data_channel = data_channel,
        };
    }

    pub fn deinit(self: *WebRtcDtlsTransport) void {
        if (self.data_channel) |*session| session.deinit();
        self.handshake.deinit();
        self.media.deinit();
        self.* = undefined;
    }

    pub fn mediaSession(self: *WebRtcDtlsTransport) *webrtc_session.WebRtcMediaSession {
        return &self.media;
    }

    pub fn mediaSessionConst(
        self: *const WebRtcDtlsTransport,
    ) *const webrtc_session.WebRtcMediaSession {
        return &self.media;
    }

    pub fn handleOffer(
        self: *WebRtcDtlsTransport,
        allocator: std.mem.Allocator,
        offer: []const u8,
    ) TransportError!signaling.AnsweredResource {
        return self.media.handleOffer(allocator, offer);
    }

    pub fn handleBindingRequest(
        self: *WebRtcDtlsTransport,
        input: []const u8,
        source: stun.Endpoint,
        now_us: u64,
    ) TransportError!ice.BindingOutcome {
        return self.media.handleBindingRequest(input, source, now_us);
    }

    pub fn startDtls(self: *WebRtcDtlsTransport) TransportError!DtlsOutcome {
        if (self.dtls_established) return error.UnexpectedState;
        if (self.media.state != .answered and self.media.state != .ready) {
            return error.UnexpectedState;
        }
        var outcome = try self.handshake.start();
        defer outcome.deinit(self.allocator);
        var dtls_outcome: DtlsOutcome = .{ .completed = outcome.completed };
        errdefer dtls_outcome.deinit(self.allocator);
        if (outcome.completed) {
            try self.finishHandshake();
            if (!self.data_channel_started and
                self.data_channel != null and
                self.media.dataChannelNegotiated())
            {
                try self.startDataChannel(&dtls_outcome);
            }
        }
        if (outcome.application_data != null) return error.UnexpectedDatagram;
        if (outcome.datagram) |wire| {
            dtls_outcome.datagram = wire;
            outcome.datagram = null;
        }
        return dtls_outcome;
    }

    pub fn retransmitDtls(self: *WebRtcDtlsTransport) TransportError!?[]u8 {
        if (self.dtls_established and !self.handshake.isRenegotiating()) return null;
        return self.handshake.retransmit();
    }

    pub fn startRenegotiation(self: *WebRtcDtlsTransport) TransportError!DtlsOutcome {
        if (!self.dtls_established) return error.HandshakeNotEstablished;
        var outcome = try self.handshake.startRenegotiation();
        defer outcome.deinit(self.allocator);
        var dtls_outcome: DtlsOutcome = .{
            .completed = outcome.completed,
            .renegotiated = outcome.renegotiated,
        };
        errdefer dtls_outcome.deinit(self.allocator);
        if (outcome.application_data != null) return error.UnexpectedDatagram;
        if (outcome.datagram) |wire| {
            dtls_outcome.datagram = wire;
            outcome.datagram = null;
        }
        return dtls_outcome;
    }

    pub fn handleDatagram(
        self: *WebRtcDtlsTransport,
        input: []const u8,
        now_us: u64,
    ) TransportError!IncomingOutcome {
        if (input.len == 0) return error.UnexpectedDatagram;
        switch (classifyDatagram(input)) {
            .dtls => {
                const was_established = self.dtls_established;
                var outcome = try self.handshake.handleDatagram(input);
                defer outcome.deinit(self.allocator);
                if (outcome.completed and !self.dtls_established) {
                    try self.finishHandshake();
                } else if (outcome.renegotiated) {
                    try self.finishRenegotiation();
                }
                const completed_now = !was_established and self.dtls_established;
                var dtls_outcome: DtlsOutcome = .{
                    .completed = completed_now,
                    .renegotiated = outcome.renegotiated,
                };
                errdefer dtls_outcome.deinit(self.allocator);
                const data_channel_enabled =
                    self.data_channel != null and self.media.dataChannelNegotiated();

                if (self.dtls_established and
                    !self.data_channel_started and
                    data_channel_enabled)
                {
                    try self.startDataChannel(&dtls_outcome);
                }
                if (outcome.application_data) |plaintext| {
                    if (self.data_channel) |*session| {
                        if (!data_channel_enabled) return error.UnexpectedDatagram;
                        if (!self.data_channel_started) {
                            return error.DataChannelNotEstablished;
                        }
                        var session_outcome = try session.handlePacket(plaintext, now_us);
                        defer session_outcome.deinit(self.allocator);
                        try self.absorbDataChannelOutcome(
                            &session_outcome,
                            &dtls_outcome,
                        );
                    } else {
                        dtls_outcome.application_data = outcome.application_data;
                        outcome.application_data = null;
                    }
                }
                if (outcome.datagram) |wire| {
                    dtls_outcome.datagram = wire;
                    outcome.datagram = null;
                }
                if (was_established and
                    dtls_outcome.datagram == null and
                    dtls_outcome.application_data == null and
                    dtls_outcome.data_channel == null and
                    !dtls_outcome.renegotiated)
                {
                    return .unknown;
                }
                return .{ .dtls = dtls_outcome };
            },
            .srtp => {
                if (!self.dtls_established) return error.HandshakeNotEstablished;
                const outcome = try self.media.handleMediaDatagramAt(
                    self.allocator,
                    input,
                    now_us,
                );
                return .{ .media = outcome };
            },
            .unknown => return .unknown,
        }
    }

    pub fn protectApplicationData(
        self: *WebRtcDtlsTransport,
        allocator: std.mem.Allocator,
        plaintext: []const u8,
    ) TransportError![]u8 {
        if (!self.dtls_established) return error.HandshakeNotEstablished;
        return self.handshake.protectApplicationData(allocator, plaintext);
    }

    pub fn openDataChannel(
        self: *WebRtcDtlsTransport,
        message: dcep.OpenMessage,
        now_us: u64,
    ) TransportError!DataChannelOpenOutcome {
        const session = try self.requireDataChannel();
        var raw = try session.openChannel(message, now_us);
        defer raw.deinit(self.allocator);
        const encrypted = try self.handshake.protectApplicationData(
            self.allocator,
            raw.data.datagram,
        );
        return .{
            .stream_id = raw.stream_id,
            .packet = .{ .datagram = encrypted, .tsn = raw.data.tsn },
        };
    }

    pub fn sendDataChannelMessage(
        self: *WebRtcDtlsTransport,
        request: datachannel.SendMessageRequest,
        now_us: u64,
    ) TransportError!DataChannelSendOutcome {
        const session = try self.requireDataChannel();
        var raw = try session.sendMessage(request, now_us);
        defer raw.deinit(self.allocator);
        if (raw.packets.len == 0) return .{ .packets = &.{} };
        const packets = try self.allocator.alloc(
            DataChannelDatagram,
            raw.packets.len,
        );
        var count: usize = 0;
        errdefer {
            for (packets[0..count]) |*packet| packet.deinit(self.allocator);
            self.allocator.free(packets);
        }
        for (raw.packets, 0..) |packet, index| {
            const encrypted = try self.handshake.protectApplicationData(
                self.allocator,
                packet.datagram,
            );
            packets[index] = .{ .datagram = encrypted, .tsn = packet.tsn };
            count += 1;
        }
        return .{ .packets = packets };
    }

    pub fn closeDataChannel(
        self: *WebRtcDtlsTransport,
        stream_id: u16,
        now_us: u64,
    ) TransportError!DataChannelCloseOutcome {
        const session = try self.requireDataChannel();
        var raw = try session.closeChannel(stream_id, now_us);
        defer raw.deinit(self.allocator);
        const encrypted = try self.handshake.protectApplicationData(
            self.allocator,
            raw.datagram,
        );
        return .{
            .stream_id = raw.stream_id,
            .request_sequence = raw.request_sequence,
            .datagram = encrypted,
        };
    }

    pub fn pollDataChannelRetransmit(
        self: *WebRtcDtlsTransport,
        now_us: u64,
    ) TransportError!?DataChannelDatagram {
        if (self.handshake.isRenegotiating()) return null;
        const session = if (self.data_channel) |*value| value else return null;
        var raw = (try session.pollRetransmit(now_us)) orelse return null;
        defer raw.deinit(self.allocator);
        const encrypted = try self.handshake.protectApplicationData(
            self.allocator,
            raw.datagram,
        );
        return .{ .datagram = encrypted, .tsn = raw.tsn };
    }

    pub fn nextDataChannelRetransmitDeadlineUs(
        self: *const WebRtcDtlsTransport,
    ) ?u64 {
        if (self.handshake.isRenegotiating()) return null;
        if (self.data_channel) |*session| return session.nextRetransmitDeadlineUs();
        return null;
    }

    pub fn dataChannelEstablished(
        self: *const WebRtcDtlsTransport,
    ) bool {
        if (self.data_channel) |*session| return session.isEstablished();
        return false;
    }

    pub fn dataChannelStats(
        self: *const WebRtcDtlsTransport,
    ) ?datachannel.Stats {
        if (self.data_channel) |*session| return session.stats();
        return null;
    }

    pub fn dataChannelChannel(
        self: *const WebRtcDtlsTransport,
        stream_id: u16,
    ) ?*const dcep.Channel {
        if (self.data_channel) |*session| return session.channel(stream_id);
        return null;
    }

    pub fn dataChannelCount(
        self: *const WebRtcDtlsTransport,
    ) usize {
        if (self.data_channel) |*session| return session.channelCount();
        return 0;
    }

    pub fn dtlsEstablished(self: *const WebRtcDtlsTransport) bool {
        return self.dtls_established;
    }

    pub fn renegotiating(self: *const WebRtcDtlsTransport) bool {
        return self.handshake.isRenegotiating();
    }

    pub fn currentDtlsState(self: *const WebRtcDtlsTransport) dtls_handshake.State {
        return self.handshake.currentState();
    }

    pub fn selectedCipherSuite(self: *const WebRtcDtlsTransport) ?u16 {
        return self.handshake.selectedCipherSuite();
    }

    pub fn selectedSrtpProfile(self: *const WebRtcDtlsTransport) ?u16 {
        return self.handshake.selectedSrtpProfile();
    }

    pub fn verifiedPeerFingerprint(self: *const WebRtcDtlsTransport) ?sdp.Fingerprint {
        const fingerprint = self.handshake.verifiedPeerFingerprint() orelse
            return null;
        return .{ .bytes = fingerprint.bytes };
    }

    pub fn nextTimerDeadlineUs(self: *const WebRtcDtlsTransport) ?u64 {
        var earliest = self.media.nextTimerDeadlineUs();
        if (self.nextDataChannelRetransmitDeadlineUs()) |deadline| {
            if (earliest == null or deadline < earliest.?) earliest = deadline;
        }
        return earliest;
    }

    fn requireDataChannel(
        self: *WebRtcDtlsTransport,
    ) TransportError!*datachannel.DataChannelSession {
        if (!self.dtls_established) return error.HandshakeNotEstablished;
        if (!self.media.dataChannelNegotiated()) return error.DataChannelNotEstablished;
        const session = if (self.data_channel) |*value| value else return error.DataChannelNotEstablished;
        if (!session.isEstablished()) return error.DataChannelNotEstablished;
        return session;
    }

    fn startDataChannel(
        self: *WebRtcDtlsTransport,
        destination: *DtlsOutcome,
    ) TransportError!void {
        const session = if (self.data_channel) |*value| value else return;
        var session_outcome = try session.start();
        defer session_outcome.deinit(self.allocator);
        self.data_channel_started = true;
        try self.absorbDataChannelOutcome(&session_outcome, destination);
    }

    fn absorbDataChannelOutcome(
        self: *WebRtcDtlsTransport,
        source: *datachannel.SessionOutcome,
        destination: *DtlsOutcome,
    ) TransportError!void {
        if (destination.data_channel == null) destination.data_channel = .{};
        const outcome = if (destination.data_channel) |*value| value else unreachable;
        outcome.association_completed =
            outcome.association_completed or source.handshake_completed;
        outcome.data_channel_established =
            outcome.data_channel_established or source.established;
        outcome.data_chunks += source.data_chunks;
        outcome.duplicates += source.duplicates;
        outcome.buffered_out_of_order += source.buffered_out_of_order;
        outcome.dropped_out_of_order += source.dropped_out_of_order;
        outcome.sacked_sent_chunks += source.sacked_sent_chunks;
        outcome.close_failures += source.close_failures;

        try self.appendDataChannelDatagrams(outcome, source.datagrams);
        try self.appendDataChannelReceived(outcome, &source.received);
        try self.appendDataChannelClosedStreams(outcome, &source.closed_streams);
    }

    fn appendDataChannelDatagrams(
        self: *WebRtcDtlsTransport,
        destination: *DataChannelOutcome,
        raw_datagrams: []const []u8,
    ) TransportError!void {
        if (raw_datagrams.len == 0) return;
        const existing_len = destination.datagrams.len;
        const combined = try self.allocator.alloc(
            []u8,
            existing_len + raw_datagrams.len,
        );
        var encrypted_count: usize = 0;
        errdefer {
            for (combined[existing_len..][0..encrypted_count]) |bytes| {
                self.allocator.free(bytes);
            }
            self.allocator.free(combined);
        }
        @memcpy(combined[0..existing_len], destination.datagrams);
        for (raw_datagrams, existing_len..) |raw, index| {
            combined[index] = try self.handshake.protectApplicationData(
                self.allocator,
                raw,
            );
            encrypted_count += 1;
        }
        if (existing_len != 0) self.allocator.free(destination.datagrams);
        destination.datagrams = combined;
    }

    fn appendDataChannelReceived(
        self: *WebRtcDtlsTransport,
        destination: *DataChannelOutcome,
        incoming: *[]datachannel.ReceivedMessage,
    ) TransportError!void {
        if (incoming.*.len == 0) return;
        if (destination.received.len == 0) {
            destination.received = incoming.*;
            incoming.* = &.{};
            return;
        }
        const combined = try self.allocator.alloc(
            datachannel.ReceivedMessage,
            destination.received.len + incoming.*.len,
        );
        @memcpy(combined[0..destination.received.len], destination.received);
        @memcpy(combined[destination.received.len..], incoming.*);
        self.allocator.free(destination.received);
        self.allocator.free(incoming.*);
        destination.received = combined;
        incoming.* = &.{};
    }

    fn appendDataChannelClosedStreams(
        self: *WebRtcDtlsTransport,
        destination: *DataChannelOutcome,
        incoming: *[]u16,
    ) TransportError!void {
        if (incoming.*.len == 0) return;
        if (destination.closed_streams.len == 0) {
            destination.closed_streams = incoming.*;
            incoming.* = &.{};
            return;
        }
        const combined = try self.allocator.alloc(
            u16,
            destination.closed_streams.len + incoming.*.len,
        );
        @memcpy(combined[0..destination.closed_streams.len], destination.closed_streams);
        @memcpy(combined[destination.closed_streams.len..], incoming.*);
        self.allocator.free(destination.closed_streams);
        self.allocator.free(incoming.*);
        destination.closed_streams = combined;
        incoming.* = &.{};
    }

    fn finishHandshake(self: *WebRtcDtlsTransport) TransportError!void {
        if (self.dtls_established) return;
        var keys = try self.handshake.deriveSrtpSessionKeys();
        errdefer keys.deinit();
        try self.media.installSessionKeys(&keys);
        self.dtls_established = true;
    }

    fn finishRenegotiation(self: *WebRtcDtlsTransport) TransportError!void {
        var keys = try self.handshake.deriveSrtpSessionKeys();
        errdefer keys.deinit();
        try self.media.installSessionKeys(&keys);
    }
};

const DatagramKind = enum {
    dtls,
    srtp,
    unknown,
};

fn classifyDatagram(input: []const u8) DatagramKind {
    if (input.len == 0) return .unknown;
    const first = input[0];
    if (first >= 20 and first <= 24) return .dtls;
    if ((first & 0xC0) == 0x80) return .srtp;
    return .unknown;
}

const test_server_certificate_hex =
    "3082018b30820130a00302010202101112131415161718191a1b1c1d1e1f20300a06082a8648ce3d040302301e311c30" ++
    "1a06035504030c13526976756c65742044544c53205365727665723020170d3236313232303033343434355a180f3230" ++
    "3534303530373033343434355a301e311c301a06035504030c13526976756c65742044544c5320536572766572305930" ++
    "1306072a8648ce3d020106082a8648ce3d030107034200040a728e4994bcb73a1e7707cc829701acb4412f23b54927da" ++
    "5e418b77b744358dc5b830dcbab7a3368542c32132c72f69dc1ad76d65add821938634c4193a38d8a34e304c301d0603" ++
    "551d0e04160414ff01f201a1e54e92ebee3db9a3881ba7dba2fc27300f0603551d130101ff040530030101ff301a0603" ++
    "551d1104133011820f726976756c65742e696e76616c6964300a06082a8648ce3d0403020349003046022100a54b41c1" ++
    "da5703edec49970bacf8ca07daeb8abc1ac0dd1bd1798d2dcae33d7002210094f4d5641f81f65f79a1150180f1981115" ++
    "c0135e9bc9f006ae041948a4fb3371";

const test_client_certificate_hex =
    "3082018b30820130a00302010202102122232425262728292a2b2c2d2e2f30300a06082a8648ce3d040302301e311c30" ++
    "1a06035504030c13526976756c65742044544c5320436c69656e743020170d3236313232303033343434355a180f3230" ++
    "3534303530373033343434355a301e311c301a06035504030c13526976756c65742044544c5320436c69656e74305930" ++
    "1306072a8648ce3d020106082a8648ce3d0301070342000489df94f4bc34823dc0e1113b42b4522890d48f1eb502ebc0" ++
    "ba0c0ebecefae5d502e737f3d869e7a90c651e991f15b3c2e746f8c8b5ae72b7111b975a248644f2a34e304c301d0603" ++
    "551d0e04160414dc5d801c5c548cdef7076e2563e197c4adcf2fbb300f0603551d130101ff040530030101ff301a0603" ++
    "551d1104133011820f726976756c65742e696e76616c6964300a06082a8648ce3d0403020349003046022100c3ce97a7" ++
    "8501f18d7e03d9118998741388d91432a3a8d4bf1159742caef36c32022100f306143de56a09ea89f5ec1bc7d02df05e" ++
    "ebec01e84ccd7430d44cbffd44cded";

const test_server_private_key_hex =
    "3cd8a5f268b9811f488c3b91fac2d1676c2af8d40392f45a0634d1feb8c9230a";
const test_client_private_key_hex =
    "37fd07f82c6bb216effd1ec7eb644e299a5b5d0cf1066563e6196566507eca85";
const test_server_fingerprint_hex =
    "7e4903830ba7abd192bf828d60382db60e8b64ce9f22bb336c868c07a28e89f9";
const test_client_fingerprint_hex =
    "19a5d9ae2a23cc15ba4f59c6352738bfca352fbbe46ca3e0f1c911bd92fa28dc";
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

fn testFingerprint(hex: []const u8) !sdp.Fingerprint {
    return .{ .bytes = try decodeTestFixed(32, hex) };
}

fn testTransaction(value: u8) [stun.transaction_id_length]u8 {
    var transaction: [stun.transaction_id_length]u8 = @splat(value);
    transaction[0] = value;
    transaction[stun.transaction_id_length - 1] = value +% 1;
    return transaction;
}

fn buildOfferSdp(
    allocator: std.mem.Allocator,
    fingerprint: sdp.Fingerprint,
    ufrag: []const u8,
    password: []const u8,
) ![]u8 {
    const fingerprint_text = try fingerprint.format(allocator);
    defer allocator.free(fingerprint_text);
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
        .{ ufrag, password, fingerprint_text },
    );
}

fn nominate(
    allocator: std.mem.Allocator,
    transport: *WebRtcDtlsTransport,
    local_ufrag: []const u8,
    remote_ufrag: []const u8,
    local_password: []const u8,
    transaction_value: u8,
    source: stun.Endpoint,
    now_us: u64,
) !void {
    var username_buffer: [256]u8 = undefined;
    const username = try std.fmt.bufPrint(
        &username_buffer,
        "{s}:{s}",
        .{ local_ufrag, remote_ufrag },
    );
    var builder = try stun.Builder.init(
        allocator,
        .request,
        .binding,
        testTransaction(transaction_value),
    );
    defer builder.deinit();
    try builder.addText(stun.attribute_username, username);
    var priority: [4]u8 = undefined;
    const priority_value: u32 = 1_000_000 + @as(u32, transaction_value);
    std.mem.writeInt(u32, &priority, priority_value, .big);
    try builder.addAttribute(stun.attribute_priority, &priority);
    var tie_breaker: [8]u8 = undefined;
    const tie_breaker_value: u64 = 0x1234_5678_9abc_def0 ^ @as(u64, transaction_value);
    std.mem.writeInt(
        u64,
        &tie_breaker,
        tie_breaker_value,
        .big,
    );
    try builder.addAttribute(stun.attribute_ice_controlling, &tie_breaker);
    try builder.addAttribute(stun.attribute_use_candidate, &.{});
    try builder.addMessageIntegrity(local_password);
    try builder.addFingerprint();
    const request = try builder.finish();
    defer allocator.free(request);
    var outcome = try transport.handleBindingRequest(request, source, now_us);
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(ice.BindingKind.success, outcome.kind);
    try std.testing.expect(outcome.nominated);
}

fn dtlsDatagram(outcome: *const IncomingOutcome) ![]const u8 {
    try std.testing.expect(outcome.* == .dtls);
    return outcome.dtls.datagram orelse error.TestExpectedDatagram;
}

test "WebRTC DTLS transport installs SRTP keys and routes media after handshake" {
    var safe_allocator: std.heap.SafeAllocator = .init(std.testing.allocator, .{});
    defer std.debug.assert(safe_allocator.deinit() == 0);
    const allocator = safe_allocator.allocator();

    var server_certificate_buffer: [512]u8 = undefined;
    var client_certificate_buffer: [512]u8 = undefined;
    const server_certificate = try decodeTestHex(
        &server_certificate_buffer,
        test_server_certificate_hex,
    );
    const client_certificate = try decodeTestHex(
        &client_certificate_buffer,
        test_client_certificate_hex,
    );
    const server_key = try decodeTestFixed(32, test_server_private_key_hex);
    const client_key = try decodeTestFixed(32, test_client_private_key_hex);
    const server_fingerprint = try testFingerprint(test_server_fingerprint_hex);
    const client_fingerprint = try testFingerprint(test_client_fingerprint_hex);
    const suites = [_]u16{dtls_protocol.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256};
    const profiles = [_]u16{dtls_protocol.srtp_profile_aes_128_gcm};

    var server_producer = media_mod.Pipeline.init(allocator, 8);
    defer server_producer.deinit();
    var client_producer = media_mod.Pipeline.init(allocator, 8);
    defer client_producer.deinit();
    const tracks = [_]media_mod.Track{
        media_mod.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]rtp_mod.Binding{
        .{ .track_id = 1, .payload_type = 96, .clock_rate = 90_000, .codec = .generic },
    };

    const server_media_config = webrtc_session.Config{
        .role = .publish,
        .signaling = .{
            .local_ice_ufrag = "serverufrag",
            .local_ice_password = "serverpassword",
            .local_fingerprint = server_fingerprint,
            .session_name = "Rivulet DTLS server",
        },
        .ice = .{
            .local_ufrag = "serverufrag",
            .local_password = "serverpassword",
        },
        .remote_fingerprint = client_fingerprint,
        .producer = &server_producer,
        .tracks = &tracks,
        .bindings = &bindings,
    };
    const client_media_config = webrtc_session.Config{
        .role = .play,
        .signaling = .{
            .local_ice_ufrag = "clientufrag",
            .local_ice_password = "clientpassword",
            .local_fingerprint = client_fingerprint,
            .session_name = "Rivulet DTLS client",
        },
        .ice = .{
            .local_ufrag = "clientufrag",
            .local_password = "clientpassword",
        },
        .remote_fingerprint = server_fingerprint,
        .producer = &client_producer,
        .tracks = &tracks,
        .bindings = &bindings,
    };
    const server_dtls_config = dtls_handshake.Config{
        .role = .server,
        .local_random = testSequence(0x10, dtls_protocol.random_length),
        .ephemeral_seed = testSequence(0x40, 32),
        .cookie_secret = testSequence(0x70, dtls_hello.cookie_length),
        .cipher_suites = &suites,
        .srtp_profiles = &profiles,
        .local_certificate_der = server_certificate,
        .local_private_key = server_key,
        .expected_peer_fingerprint = dtls_srtp.fromSdpFingerprint(
            client_fingerprint,
        ),
        .peer_context = "client",
        .now_unix_seconds = test_now_unix_seconds,
        .renegotiation = .{
            .local_random = testSequence(0x80, dtls_protocol.random_length),
            .ephemeral_seed = testSequence(0xa0, 32),
        },
    };
    const client_dtls_config = dtls_handshake.Config{
        .role = .client,
        .local_random = testSequence(0x20, dtls_protocol.random_length),
        .ephemeral_seed = testSequence(0x60, 32),
        .cipher_suites = &suites,
        .srtp_profiles = &profiles,
        .local_certificate_der = client_certificate,
        .local_private_key = client_key,
        .expected_peer_fingerprint = dtls_srtp.fromSdpFingerprint(
            server_fingerprint,
        ),
        .now_unix_seconds = test_now_unix_seconds,
        .renegotiation = .{
            .local_random = testSequence(0x90, dtls_protocol.random_length),
            .ephemeral_seed = testSequence(0xb0, 32),
        },
    };

    var random = std.Random.DefaultPrng.init(0x5744544c);
    var invalid_media = server_media_config;
    invalid_media.security = .{
        .profile = .aes_128_gcm,
        .dtls_role = .server,
        .exported_keying_material = &.{},
        .remote_fingerprint = client_fingerprint,
    };
    try std.testing.expectError(
        error.InvalidConfig,
        WebRtcDtlsTransport.init(allocator, random.random(), .{
            .media = invalid_media,
            .dtls = server_dtls_config,
        }),
    );
    invalid_media = server_media_config;
    invalid_media.remote_fingerprint = null;
    try std.testing.expectError(
        error.InvalidConfig,
        WebRtcDtlsTransport.init(allocator, random.random(), .{
            .media = invalid_media,
            .dtls = server_dtls_config,
        }),
    );
    var invalid_dtls = server_dtls_config;
    invalid_dtls.expected_peer_fingerprint = dtls_srtp.fromSdpFingerprint(
        server_fingerprint,
    );
    try std.testing.expectError(
        error.InvalidConfig,
        WebRtcDtlsTransport.init(allocator, random.random(), .{
            .media = server_media_config,
            .dtls = invalid_dtls,
        }),
    );

    var server = try WebRtcDtlsTransport.init(allocator, random.random(), .{
        .media = server_media_config,
        .dtls = server_dtls_config,
    });
    defer server.deinit();
    var client = try WebRtcDtlsTransport.init(allocator, random.random(), .{
        .media = client_media_config,
        .dtls = client_dtls_config,
    });
    defer client.deinit();

    const client_offer = try buildOfferSdp(
        allocator,
        client_fingerprint,
        "clientufrag",
        "clientpassword",
    );
    defer allocator.free(client_offer);
    const server_offer = try buildOfferSdp(
        allocator,
        server_fingerprint,
        "serverufrag",
        "serverpassword",
    );
    defer allocator.free(server_offer);
    var server_answer = try server.handleOffer(allocator, client_offer);
    defer server_answer.deinit(allocator);
    var client_answer = try client.handleOffer(allocator, server_offer);
    defer client_answer.deinit(allocator);

    try nominate(
        allocator,
        &server,
        "serverufrag",
        "clientufrag",
        "serverpassword",
        1,
        .{ .address = .{ .ipv4 = .{ 192, 0, 2, 10 } }, .port = 50_000 },
        1_000,
    );
    try nominate(
        allocator,
        &client,
        "clientufrag",
        "serverufrag",
        "clientpassword",
        2,
        .{ .address = .{ .ipv4 = .{ 192, 0, 2, 20 } }, .port = 50_001 },
        1_100,
    );
    try std.testing.expectEqual(webrtc_session.SessionState.ready, server.media.state);
    try std.testing.expectEqual(webrtc_session.SessionState.ready, client.media.state);
    try std.testing.expectError(
        error.HandshakeNotEstablished,
        server.handleDatagram(&.{0x80}, 1_200),
    );
    try std.testing.expectError(
        error.HandshakeNotEstablished,
        server.protectApplicationData(allocator, "early application data"),
    );

    var server_start = try server.startDtls();
    defer server_start.deinit(allocator);
    try std.testing.expect(server_start.datagram == null);
    var client_start = try client.startDtls();
    defer client_start.deinit(allocator);
    const client_hello = client_start.datagram orelse return error.TestExpectedDatagram;

    var hvr_outcome = try server.handleDatagram(client_hello, 1_300);
    defer hvr_outcome.deinit(allocator);
    const hvr = try dtlsDatagram(&hvr_outcome);
    var second_hello_outcome = try client.handleDatagram(hvr, 1_400);
    defer second_hello_outcome.deinit(allocator);
    const second_hello = try dtlsDatagram(&second_hello_outcome);
    var server_flight_outcome = try server.handleDatagram(second_hello, 1_500);
    defer server_flight_outcome.deinit(allocator);
    const server_flight = try dtlsDatagram(&server_flight_outcome);
    var client_flight_outcome = try client.handleDatagram(server_flight, 1_600);
    defer client_flight_outcome.deinit(allocator);
    const client_flight = try dtlsDatagram(&client_flight_outcome);
    var server_finished_outcome = try server.handleDatagram(client_flight, 1_700);
    defer server_finished_outcome.deinit(allocator);
    try std.testing.expect(server_finished_outcome == .dtls);
    try std.testing.expect(server_finished_outcome.dtls.completed);
    const server_finished = server_finished_outcome.dtls.datagram orelse
        return error.TestExpectedDatagram;
    try std.testing.expect(server.dtlsEstablished());
    try std.testing.expect(server.media.sessionKeys() != null);

    var client_done = try client.handleDatagram(server_finished, 1_800);
    defer client_done.deinit(allocator);
    try std.testing.expect(client_done == .dtls);
    try std.testing.expect(client_done.dtls.completed);
    try std.testing.expect(client_done.dtls.datagram == null);
    try std.testing.expect(client.dtlsEstablished());
    try std.testing.expect(client.media.sessionKeys() != null);
    try std.testing.expectEqual(
        @as(?u16, dtls_protocol.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256),
        server.selectedCipherSuite(),
    );
    try std.testing.expectEqual(
        @as(?u16, dtls_protocol.srtp_profile_aes_128_gcm),
        client.selectedSrtpProfile(),
    );

    const outbound_rtp = try client.mediaSession().protectOutboundRtp(allocator, 1, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = "hello over SRTP",
    });
    defer allocator.free(outbound_rtp);
    var incoming = try server.handleDatagram(outbound_rtp, 2_000);
    defer incoming.deinit(allocator);
    try std.testing.expect(incoming == .media);
    try std.testing.expectEqual(webrtc_session.IncomingOutcome.rtp_published, incoming.media);

    const outbound_reply = try server.mediaSession().protectOutboundRtp(allocator, 1, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = "reply over SRTP",
    });
    defer allocator.free(outbound_reply);
    var reply = try client.handleDatagram(outbound_reply, 2_100);
    defer reply.deinit(allocator);
    try std.testing.expect(reply == .media);
    try std.testing.expectEqual(webrtc_session.IncomingOutcome.rtp_published, reply.media);

    var duplicate_final = try client.handleDatagram(server_finished, 2_200);
    defer duplicate_final.deinit(allocator);
    try std.testing.expect(duplicate_final == .dtls);
    try std.testing.expect(duplicate_final.dtls.datagram != null);
    try std.testing.expect((try server.retransmitDtls()) == null);
    try std.testing.expect((try client.retransmitDtls()) == null);

    const application_record = try server.protectApplicationData(
        allocator,
        "server data channel payload",
    );
    defer allocator.free(application_record);
    var application_incoming = try client.handleDatagram(application_record, 2_300);
    defer application_incoming.deinit(allocator);
    try std.testing.expect(application_incoming == .dtls);
    try std.testing.expect(!application_incoming.dtls.completed);
    try std.testing.expect(application_incoming.dtls.datagram == null);
    try std.testing.expect(application_incoming.dtls.application_data != null);
    try std.testing.expectEqualStrings(
        "server data channel payload",
        application_incoming.dtls.application_data.?,
    );
    var replayed_application = try client.handleDatagram(application_record, 2_400);
    defer replayed_application.deinit(allocator);
    try std.testing.expect(replayed_application == .unknown);
    try std.testing.expect(client.dtlsEstablished());

    const reverse_application = try client.protectApplicationData(
        allocator,
        "client data channel payload",
    );
    defer allocator.free(reverse_application);
    var reverse_incoming = try server.handleDatagram(reverse_application, 2_500);
    defer reverse_incoming.deinit(allocator);
    try std.testing.expect(reverse_incoming == .dtls);
    try std.testing.expect(reverse_incoming.dtls.application_data != null);
    try std.testing.expectEqualStrings(
        "client data channel payload",
        reverse_incoming.dtls.application_data.?,
    );

    const pre_renegotiation_salt =
        server.mediaSession().sessionKeys().?.srtp_send.salt;
    var renegotiation_start = try client.startRenegotiation();
    defer renegotiation_start.deinit(allocator);
    try std.testing.expect(client.renegotiating());
    const client_renegotiation_hello = renegotiation_start.datagram orelse
        return error.TestExpectedDatagram;
    const retransmitted_renegotiation_hello =
        (try client.retransmitDtls()) orelse return error.TestExpectedDatagram;
    defer allocator.free(retransmitted_renegotiation_hello);
    try std.testing.expectEqualSlices(
        u8,
        client_renegotiation_hello,
        retransmitted_renegotiation_hello,
    );

    var server_hvr_outcome = try server.handleDatagram(
        client_renegotiation_hello,
        2_600,
    );
    defer server_hvr_outcome.deinit(allocator);
    const renegotiation_hvr = try dtlsDatagram(&server_hvr_outcome);
    try std.testing.expect(!server_hvr_outcome.dtls.completed);
    try std.testing.expect(!server_hvr_outcome.dtls.renegotiated);
    try std.testing.expect(server.renegotiating());

    var client_second_hello_outcome = try client.handleDatagram(
        renegotiation_hvr,
        2_700,
    );
    defer client_second_hello_outcome.deinit(allocator);
    const renegotiation_second_hello =
        try dtlsDatagram(&client_second_hello_outcome);

    var server_renegotiation_flight = try server.handleDatagram(
        renegotiation_second_hello,
        2_800,
    );
    defer server_renegotiation_flight.deinit(allocator);
    const renegotiation_server_flight =
        try dtlsDatagram(&server_renegotiation_flight);
    try std.testing.expect(!server_renegotiation_flight.dtls.completed);
    try std.testing.expect(!server_renegotiation_flight.dtls.renegotiated);

    var client_renegotiation_flight = try client.handleDatagram(
        renegotiation_server_flight,
        2_900,
    );
    defer client_renegotiation_flight.deinit(allocator);
    const renegotiation_client_flight =
        try dtlsDatagram(&client_renegotiation_flight);

    var server_final_outcome = try server.handleDatagram(
        renegotiation_client_flight,
        3_000,
    );
    defer server_final_outcome.deinit(allocator);
    const renegotiation_server_final =
        try dtlsDatagram(&server_final_outcome);
    try std.testing.expect(!server_final_outcome.dtls.completed);
    try std.testing.expect(server_final_outcome.dtls.renegotiated);
    try std.testing.expect(!server.renegotiating());

    var client_final_outcome = try client.handleDatagram(
        renegotiation_server_final,
        3_100,
    );
    defer client_final_outcome.deinit(allocator);
    try std.testing.expect(client_final_outcome == .dtls);
    try std.testing.expect(!client_final_outcome.dtls.completed);
    try std.testing.expect(client_final_outcome.dtls.renegotiated);
    try std.testing.expect(client_final_outcome.dtls.datagram == null);
    try std.testing.expect(!client.renegotiating());
    try std.testing.expect((try server.retransmitDtls()) == null);
    try std.testing.expect((try client.retransmitDtls()) == null);

    const post_renegotiation_salt =
        server.mediaSession().sessionKeys().?.srtp_send.salt;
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

    const post_renegotiation_rtp = try server.mediaSession().protectOutboundRtp(
        allocator,
        1,
        .{
            .marker = true,
            .payload_type = 96,
            .sequence = 2,
            .timestamp = 93_000,
            .ssrc = 0x1234_5678,
            .payload = "rekeyed SRTP",
        },
    );
    defer allocator.free(post_renegotiation_rtp);
    var post_renegotiation_media = try client.handleDatagram(
        post_renegotiation_rtp,
        3_200,
    );
    defer post_renegotiation_media.deinit(allocator);
    try std.testing.expect(post_renegotiation_media == .media);
    try std.testing.expectEqual(
        webrtc_session.IncomingOutcome.rtp_published,
        post_renegotiation_media.media,
    );

    const post_renegotiation_application = try server.protectApplicationData(
        allocator,
        "rekeyed application data",
    );
    defer allocator.free(post_renegotiation_application);
    var post_renegotiation_application_outcome = try client.handleDatagram(
        post_renegotiation_application,
        3_300,
    );
    defer post_renegotiation_application_outcome.deinit(allocator);
    try std.testing.expect(post_renegotiation_application_outcome == .dtls);
    try std.testing.expect(
        post_renegotiation_application_outcome.dtls.application_data != null,
    );
    try std.testing.expectEqualStrings(
        "rekeyed application data",
        post_renegotiation_application_outcome.dtls.application_data.?,
    );
    try std.testing.expectError(
        error.RenegotiationUnsupported,
        client.startRenegotiation(),
    );
    try std.testing.expect(client.dtlsEstablished());

    const tampered_application = try client.protectApplicationData(
        allocator,
        "tampered data channel payload",
    );
    defer allocator.free(tampered_application);
    const tampered = try allocator.dupe(u8, tampered_application);
    defer allocator.free(tampered);
    tampered[tampered.len - 1] ^= 1;
    try std.testing.expectError(
        error.AuthenticationFailed,
        server.handleDatagram(tampered, 3_400),
    );
    try std.testing.expectEqual(
        dtls_handshake.State.failed,
        server.currentDtlsState(),
    );
}
