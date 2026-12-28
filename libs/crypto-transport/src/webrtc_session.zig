const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const net = @import("rivulet-net");
const stun = @import("webrtc_stun.zig");
const sdp_mod = @import("webrtc_sdp.zig");
const signaling_mod = @import("webrtc_signaling.zig");
const ice_mod = @import("webrtc_ice_lite.zig");
const dtls_mod = @import("webrtc_dtls_srtp.zig");
const srtp_mod = @import("webrtc_srtp.zig");
const rtp_mod = @import("webrtc_rtp.zig");
const rtp_analysis = @import("rivulet_rtp_analysis");
const rtp_pkg = @import("rivulet_rtp");
const rtcp_pkg = @import("rivulet_rtcp");
const feedback_mod = rtcp_pkg.feedback;
const schedule_mod = rtp_analysis.rtcp_schedule;
const keyframe_mod = rtp_analysis.keyframe;
const twcc_mod = rtcp_pkg.twcc;
const rtx_mod = rtp_pkg.rtx;
const rtx_suppress = rtp_analysis.rtx_suppress;
const bandwidth_mod = rtp_analysis.bandwidth;
const rtp_extensions = rtp_pkg.header_extensions;
const extension_map = rtp_pkg.extension_map;
const protocols = @import("rivulet-protocols");

/// A sans-I/O WebRTC media-session facade. It composes WHIP/WHEP signaling,
/// ICE-lite binding checks, DTLS-SRTP key configurations and RTP/RTCP media
/// handling. HTTP, UDP, DTLS and timers remain adapter responsibilities.
pub const SessionError = signaling_mod.SignalingError || ice_mod.IceError ||
    dtls_mod.DtlsSrtpError || srtp_mod.SrtpError || rtp_mod.WebRtcRtpError ||
    feedback_mod.Error || schedule_mod.Error || keyframe_mod.Error || twcc_mod.Error ||
    bandwidth_mod.Error ||
    error{UnexpectedState};

pub const SessionState = enum(u8) {
    created,
    answered,
    ready,
    failed,
    closed,
};

pub const SessionRole = signaling_mod.SignalingRole;

pub const Config = struct {
    role: SessionRole,
    signaling: signaling_mod.Config,
    ice: ice_mod.Config,
    security: ?SecurityConfig = null,
    remote_fingerprint: ?sdp_mod.Fingerprint = null,
    producer: *media.Pipeline,
    tracks: []const media.Track,
    bindings: []const rtp_mod.Binding,
    maximum_packets: usize = 4096,
    maximum_bytes: usize = 1_048_576,
    replay_window_packets: u32 = 128,
    maximum_rtp_payload: usize = 1200,
    maximum_rtp_packets_per_frame: usize = 1_024,
    sender_report_interval_us: u32 = 1_000_000,
    receiver_report_interval_us: u32 = 1_000_000,
    feedback_interval_us: u32 = 100_000,
    keyframe_minimum_interval_us: u64 = 200_000,
    keyframe_fir_fallback_us: u64 = 1_000_000,
    maximum_rtx_response_packets: usize = 16,

    pub fn validate(self: *const Config) SessionError!void {
        try self.signaling.validate();
        try self.ice.validate();
        if (self.security) |security| {
            if (self.remote_fingerprint) |remote| {
                if (!remote.eql(security.remote_fingerprint)) return error.InvalidArgument;
            }
        } else if (self.remote_fingerprint == null) {
            return error.InvalidArgument;
        }
        if (self.signaling.local_ice_ufrag.len != self.ice.local_ufrag.len or
            !std.mem.eql(u8, self.signaling.local_ice_ufrag, self.ice.local_ufrag)) return error.InvalidArgument;
        if (self.signaling.local_ice_password.len != self.ice.local_password.len or
            !std.mem.eql(u8, self.signaling.local_ice_password, self.ice.local_password)) return error.InvalidArgument;
        if (self.maximum_packets == 0 or self.maximum_packets > rtp_mod.max_tracks * 4096) return error.InvalidArgument;
        if (self.maximum_bytes == 0 or self.maximum_bytes > 256 * 1024 * 1024) return error.InvalidArgument;
        if (self.replay_window_packets == 0 or self.replay_window_packets > 65_536) return error.InvalidArgument;
        if (self.maximum_rtp_payload == 0 or self.maximum_rtp_payload > srtp_mod.maximum_packet) {
            return error.InvalidArgument;
        }
        if (self.maximum_rtp_packets_per_frame == 0 or
            self.maximum_rtp_packets_per_frame > 4_096) return error.InvalidArgument;
        try (schedule_mod.Config{
            .sender_report_interval_us = self.sender_report_interval_us,
            .receiver_report_interval_us = self.receiver_report_interval_us,
            .feedback_interval_us = self.feedback_interval_us,
        }).validate();
        if (self.maximum_rtx_response_packets > 256) return error.InvalidArgument;
        _ = self.producer;
        _ = self.tracks;
        _ = self.bindings;
    }
};

pub const SecurityConfig = struct {
    profile: dtls_mod.ProtectionProfile,
    dtls_role: dtls_mod.DtlsRole,
    exported_keying_material: []const u8,
    remote_fingerprint: sdp_mod.Fingerprint,
};

pub const BindingOutcome = ice_mod.BindingOutcome;

pub const TimerOutcome = struct {
    consent_expired: bool = false,
    rtcp: schedule_mod.Due = .{},
    keyframe_request: ?keyframe_mod.Kind = null,

    pub fn any(self: *const TimerOutcome) bool {
        return self.consent_expired or self.rtcp.any() or
            self.keyframe_request != null;
    }
};

pub const IncomingOutcome = union(enum) {
    rtp_published,
    rtp_keyframe,
    rtp_buffered,
    rtp_duplicate,
    rtcp: rtp_mod.RtcpSummary,
    twcc: twcc_mod.Summary,
    feedback: feedback_mod.Summary,
    nack: struct {
        summary: feedback_mod.Summary,
        response: ProtectedFrame,
    },
    stun,
    unknown,

    pub fn deinit(self: *IncomingOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .nack => |*nack| nack.response.deinit(allocator),
            else => {},
        }
        self.* = undefined;
    }
};

pub const ProtectedFrame = struct {
    packets: [][]u8,

    pub fn deinit(self: *ProtectedFrame, allocator: std.mem.Allocator) void {
        for (self.packets) |wire| allocator.free(wire);
        allocator.free(self.packets);
        self.* = undefined;
    }
};

pub const Stats = struct {
    role: SessionRole,
    state: SessionState,
    rtp_published_packets: u64,
    rtp_keyframe_packets: u64,
    rtcp_packets: u64,
    rtp_unknown_packets: u64,
    srtp_send_protected_packets: u64,
    srtp_receive_unprotected_packets: u64,
    srtcp_send_protected_packets: u64,
    srtcp_receive_unprotected_packets: u64,
    sender_reports: u64,
    receiver_reports: u64,
    feedback_reports: u64,
    keyframe_requests_sent: u64,
    keyframe_requests_suppressed: u64,
    rtx_cache_misses: u64,
    rtx_requests_suppressed: u64,
    remb_updates: u64,
    twcc_updates: u64,
    target_bitrate: u64,
};

pub const WebRtcMediaSession = struct {
    allocator: std.mem.Allocator,
    role: SessionRole,
    state: SessionState = .created,
    data_channel_negotiated: bool = false,
    signaling: signaling_mod.WebRtcSignalingSession,
    ice: ice_mod.IceLiteSession,
    keys: ?dtls_mod.SessionKeys = null,
    srtp_send: ?srtp_mod.SrtpRtpContext = null,
    srtp_receive: ?srtp_mod.SrtpRtpContext = null,
    srtcp_send: ?srtp_mod.SrtcpContext = null,
    srtcp_receive: ?srtp_mod.SrtcpContext = null,
    remote_fingerprint: sdp_mod.Fingerprint,
    replay_window_packets: u32,
    rtp: rtp_mod.WebRtcRtpTransport,
    maximum_rtp_payload: usize,
    maximum_rtp_packets_per_frame: usize,
    rtcp_scheduler: schedule_mod.Scheduler,
    keyframe_requester: keyframe_mod.Requester,
    bandwidth_controller: bandwidth_mod.Controller,
    rtx_suppressor: rtx_suppress.Suppressor,
    maximum_rtx_response_packets: usize,
    feedback_packet_count: u8 = 0,
    rtx_cache_misses: u64 = 0,
    remote_keyframe_request: ?keyframe_mod.Kind = null,

    pub fn init(
        allocator: std.mem.Allocator,
        random: std.Random,
        config: Config,
    ) SessionError!WebRtcMediaSession {
        try config.validate();
        const remote_fingerprint = if (config.security) |security|
            security.remote_fingerprint
        else
            config.remote_fingerprint.?;

        var signaling = try signaling_mod.WebRtcSignalingSession.init(
            allocator,
            random,
            config.signaling,
            config.role,
        );
        errdefer signaling.deinit();

        var ice_config = config.ice;
        ice_config.software = "Rivulet WebRTC";
        var ice = try ice_mod.IceLiteSession.init(allocator, ice_config);
        errdefer ice.deinit();

        var rtp = try rtp_mod.WebRtcRtpTransport.init(
            allocator,
            config.producer,
            config.tracks,
            config.bindings,
        );
        errdefer rtp.deinit();

        const rtcp_scheduler = try schedule_mod.Scheduler.init(.{
            .sender_report_interval_us = config.sender_report_interval_us,
            .receiver_report_interval_us = config.receiver_report_interval_us,
            .feedback_interval_us = config.feedback_interval_us,
        });
        const keyframe_requester = try keyframe_mod.Requester.init(.{
            .minimum_interval_us = config.keyframe_minimum_interval_us,
            .fir_fallback_us = config.keyframe_fir_fallback_us,
        });
        const bandwidth_controller = try bandwidth_mod.Controller.init(.{}, 0);
        const rtx_suppressor = rtx_suppress.Suppressor.init(.{});

        var keys: ?dtls_mod.SessionKeys = null;
        var srtp_send: ?srtp_mod.SrtpRtpContext = null;
        var srtp_receive: ?srtp_mod.SrtpRtpContext = null;
        var srtcp_send: ?srtp_mod.SrtcpContext = null;
        var srtcp_receive: ?srtp_mod.SrtcpContext = null;
        if (config.security) |security| {
            var derived_keys = try dtls_mod.deriveSessionKeys(
                security.profile,
                security.dtls_role,
                security.exported_keying_material,
                security.remote_fingerprint,
            );
            errdefer derived_keys.deinit();
            var send_config = derived_keys.srtp_send;
            send_config.replay_window_packets = config.replay_window_packets;
            var send_context = try srtp_mod.SrtpRtpContext.init(allocator, send_config);
            errdefer send_context.deinit();
            var receive_config = derived_keys.srtp_receive;
            receive_config.replay_window_packets = config.replay_window_packets;
            var receive_context = try srtp_mod.SrtpRtpContext.init(allocator, receive_config);
            errdefer receive_context.deinit();
            var rtcp_send_context = try srtp_mod.SrtcpContext.init(
                allocator,
                derived_keys.srtcp_send,
            );
            errdefer rtcp_send_context.deinit();
            var rtcp_receive_context = try srtp_mod.SrtcpContext.init(
                allocator,
                derived_keys.srtcp_receive,
            );
            errdefer rtcp_receive_context.deinit();
            keys = derived_keys;
            srtp_send = send_context;
            srtp_receive = receive_context;
            srtcp_send = rtcp_send_context;
            srtcp_receive = rtcp_receive_context;
        }

        return .{
            .allocator = allocator,
            .role = signaling.role,
            .signaling = signaling,
            .ice = ice,
            .keys = keys,
            .srtp_send = srtp_send,
            .srtp_receive = srtp_receive,
            .srtcp_send = srtcp_send,
            .srtcp_receive = srtcp_receive,
            .remote_fingerprint = remote_fingerprint,
            .replay_window_packets = config.replay_window_packets,
            .rtp = rtp,
            .maximum_rtp_payload = config.maximum_rtp_payload,
            .maximum_rtp_packets_per_frame = config.maximum_rtp_packets_per_frame,
            .rtcp_scheduler = rtcp_scheduler,
            .keyframe_requester = keyframe_requester,
            .bandwidth_controller = bandwidth_controller,
            .rtx_suppressor = rtx_suppressor,
            .maximum_rtx_response_packets = config.maximum_rtx_response_packets,
        };
    }

    pub fn deinit(self: *WebRtcMediaSession) void {
        self.rtp.deinit();
        if (self.srtcp_receive) |*context| context.deinit();
        if (self.srtcp_send) |*context| context.deinit();
        if (self.srtp_receive) |*context| context.deinit();
        if (self.srtp_send) |*context| context.deinit();
        self.ice.deinit();
        self.signaling.deinit();
        if (self.keys) |*keys| keys.deinit();
        self.* = undefined;
    }

    pub fn sessionKeys(self: *const WebRtcMediaSession) ?*const dtls_mod.SessionKeys {
        if (self.keys) |*keys| return keys;
        return null;
    }

    /// Installs or replaces DTLS-derived SRTP/SRTCP keys after an offer has
    /// been answered. Ownership of `keys` transfers only on success; on success
    /// the caller's copy is zeroized and invalidated.
    pub fn installSessionKeys(
        self: *WebRtcMediaSession,
        keys: *dtls_mod.SessionKeys,
    ) SessionError!void {
        if (self.state != .answered and self.state != .ready) return error.UnexpectedState;
        if (!keys.remote_fingerprint.eql(self.remote_fingerprint)) {
            return error.FingerprintMismatch;
        }

        var send_config = keys.srtp_send;
        send_config.replay_window_packets = self.replay_window_packets;
        var srtp_send = try srtp_mod.SrtpRtpContext.init(self.allocator, send_config);
        errdefer srtp_send.deinit();
        var receive_config = keys.srtp_receive;
        receive_config.replay_window_packets = self.replay_window_packets;
        var srtp_receive = try srtp_mod.SrtpRtpContext.init(self.allocator, receive_config);
        errdefer srtp_receive.deinit();
        var srtcp_send = try srtp_mod.SrtcpContext.init(self.allocator, keys.srtcp_send);
        errdefer srtcp_send.deinit();
        var srtcp_receive = try srtp_mod.SrtcpContext.init(self.allocator, keys.srtcp_receive);
        errdefer srtcp_receive.deinit();

        if (self.srtp_send) |*previous| srtp_send.adoptState(previous);
        if (self.srtp_receive) |*previous| srtp_receive.adoptState(previous);
        if (self.srtcp_send) |*previous| srtcp_send.adoptState(previous);
        if (self.srtcp_receive) |*previous| srtcp_receive.adoptState(previous);
        if (self.srtcp_receive) |*context| {
            context.deinit();
            self.srtcp_receive = null;
        }
        if (self.srtcp_send) |*context| {
            context.deinit();
            self.srtcp_send = null;
        }
        if (self.srtp_receive) |*context| {
            context.deinit();
            self.srtp_receive = null;
        }
        if (self.srtp_send) |*context| {
            context.deinit();
            self.srtp_send = null;
        }
        if (self.keys) |*old| {
            old.deinit();
            self.keys = null;
        }
        self.keys = keys.*;
        keys.deinit();
        self.srtp_send = srtp_send;
        self.srtp_receive = srtp_receive;
        self.srtcp_send = srtcp_send;
        self.srtcp_receive = srtcp_receive;
    }

    pub fn resourceId(self: *const WebRtcMediaSession) core.StableId {
        return self.signaling.resourceId();
    }

    pub fn localIceUfrag(self: *const WebRtcMediaSession) []const u8 {
        return self.signaling.config.local_ice_ufrag;
    }

    pub fn applyTrickleIce(
        self: *WebRtcMediaSession,
        fragment: []const u8,
    ) SessionError!void {
        if (self.state != .answered and self.state != .ready) {
            return error.UnexpectedState;
        }
        try self.signaling.applyTrickleIce(fragment);
    }

    pub fn handleOffer(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        offer: []const u8,
    ) SessionError!signaling_mod.AnsweredResource {
        if (self.state != .created) return error.UnexpectedState;
        var remote = try sdp_mod.parseOfferWithOptions(
            offer,
            allocator,
            .{
                .codec_preference = self.signaling.config.codec_preference,
                .allow_partial_media = true,
                .maximum_media_tracks = self.signaling.config.maximum_media_tracks,
            },
        );
        defer remote.deinit(allocator);
        try dtls_mod.verifyRemoteFingerprint(
            self.remote_fingerprint,
            remote.fingerprint,
        );
        if (remote.tracks.len == 1 and self.rtp.bindings.len == 1) {
            try self.rtp.setPayloadTypeForTrack(
                self.rtp.bindings[0].track_id,
                @intCast(remote.tracks[0].payload_type),
            );
            if (findMidExtensionId(remote.tracks[0].extensions)) |mid_id| {
                try self.rtp.setMidExtensionForTrack(
                    self.rtp.bindings[0].track_id,
                    mid_id,
                    remote.tracks[0].mid,
                );
            }
        }
        const outcome = try self.signaling.handleOffer(offer);
        self.data_channel_negotiated = remote.data_channel != null;
        self.state = .answered;
        return outcome;
    }

    pub fn dataChannelNegotiated(self: *const WebRtcMediaSession) bool {
        return self.data_channel_negotiated;
    }

    pub fn handleBindingRequest(
        self: *WebRtcMediaSession,
        input: []const u8,
        source: stun.Endpoint,
        now_us: u64,
    ) SessionError!ice_mod.BindingOutcome {
        if (self.state != .answered and self.state != .ready) return error.UnexpectedState;
        if (self.state == .ready and self.ice.consentExpiredAt(now_us)) {
            _ = self.ice.expireConsent(now_us);
            self.state = .failed;
            return error.UnexpectedState;
        }
        const outcome = try self.ice.handleBindingRequestAt(input, source, now_us);
        if (outcome.nominated and self.state == .answered) {
            self.state = .ready;
            try self.signaling.markReady();
        }
        return outcome;
    }

    pub fn consentExpiresAtUs(self: *const WebRtcMediaSession) ?u64 {
        if (self.state != .ready) return null;
        return self.ice.consentExpiresAtUs();
    }

    pub fn pollConsent(self: *WebRtcMediaSession, now_us: u64) bool {
        if (self.state != .ready) return false;
        if (!self.ice.expireConsent(now_us)) return false;
        self.state = .failed;
        return true;
    }

    pub fn nextTimerDeadlineUs(self: *const WebRtcMediaSession) ?u64 {
        if (self.state != .ready) return null;
        var earliest: ?u64 = null;
        considerDeadline(&earliest, self.ice.consentExpiresAtUs());
        considerDeadline(&earliest, self.rtcp_scheduler.nextSenderDeadline());
        considerDeadline(&earliest, self.rtcp_scheduler.nextReceiverDeadline());
        considerDeadline(&earliest, self.rtcp_scheduler.nextFeedbackDeadline());
        considerDeadline(&earliest, self.keyframe_requester.nextDeadlineUs());
        return earliest;
    }

    pub fn pollTimers(self: *WebRtcMediaSession, now_us: u64) SessionError!TimerOutcome {
        if (self.state != .ready) return .{};
        var outcome: TimerOutcome = .{};
        if (self.pollConsent(now_us)) {
            outcome.consent_expired = true;
            return outcome;
        }
        outcome.rtcp = self.rtcp_scheduler.poll(now_us);
        outcome.keyframe_request = self.keyframe_requester.poll(now_us);
        return outcome;
    }

    /// Handles one already-decrypted SRTP/SRTCP datagram after ICE acceptance.
    pub fn handleMediaDatagramAt(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        input: []const u8,
        now_us: u64,
    ) SessionError!IncomingOutcome {
        if (self.state != .ready) return error.UnexpectedState;
        if (self.ice.consentExpiredAt(now_us)) {
            _ = self.ice.expireConsent(now_us);
            self.state = .failed;
            return error.UnexpectedState;
        }
        switch (rtp_mod.WebRtcRtpTransport.classify(input)) {
            .rtp => {
                const plaintext = try (try self.activeSrtpReceive()).unprotectRtpDatagram(
                    allocator,
                    input,
                );
                defer self.allocator.free(plaintext);
                const wallclock_ns = std.math.mul(
                    u64,
                    now_us,
                    std.time.ns_per_us,
                ) catch std.math.maxInt(u64);
                switch (try self.rtp.publishRtpAtTime(plaintext, null, wallclock_ns)) {
                    .published => return .rtp_published,
                    .published_keyframe => {
                        self.keyframe_requester.noteKeyframe(now_us);
                        return .rtp_keyframe;
                    },
                    .buffered => return .rtp_buffered,
                    .duplicate => return .rtp_duplicate,
                    .unknown => return .unknown,
                    .rtcp => return error.ProtocolViolation,
                }
            },
            .rtcp => {
                const plaintext = try (try self.activeSrtcpReceive()).unprotectRtcp(
                    allocator,
                    input,
                );
                defer self.allocator.free(plaintext);
                if (plaintext.len >= 2 and plaintext[1] == twcc_mod.rtpfb and
                    (plaintext[0] & 0x1f) == twcc_mod.fmt)
                {
                    const summary = twcc_mod.parse(plaintext) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return .unknown,
                    };
                    self.bandwidth_controller.onTwcc(summary);
                    return .{ .twcc = summary };
                }
                if (plaintext.len >= 2 and
                    (plaintext[1] == feedback_mod.rtpfb or plaintext[1] == feedback_mod.psfb))
                {
                    const summary = feedback_mod.parse(plaintext) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return .unknown,
                    };
                    if (summary == .remb) self.bandwidth_controller.onRemb(summary.remb.bitrate);
                    switch (summary) {
                        .pli => self.remote_keyframe_request = .pli,
                        .fir => self.remote_keyframe_request = .fir,
                        else => {},
                    }
                    if (summary == .nack) {
                        if (self.maximum_rtx_response_packets == 0) {
                            return .{ .feedback = summary };
                        }
                        const response = try self.protectPacedNackRtxResponses(
                            allocator,
                            plaintext,
                            now_us,
                            self.maximum_rtx_response_packets,
                        );
                        return .{ .nack = .{ .summary = summary, .response = response } };
                    }
                    return .{ .feedback = summary };
                }
                const summary = self.rtp.handleRtcp(allocator, plaintext) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return .unknown,
                };
                if (summary) |value| return .{ .rtcp = value };
                return .unknown;
            },
            .unknown => return .unknown,
        }
    }

    pub fn handleMediaDatagram(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) SessionError!IncomingOutcome {
        return self.handleMediaDatagramAt(allocator, input, 0);
    }

    /// Encodes and protects one outbound RTP datagram.
    pub fn protectOutboundRtp(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        track_id: u16,
        packet: protocols.rtsp.rtp.Outbound,
    ) SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        const plain = try self.rtp.encodeRtp(track_id, packet);
        defer self.allocator.free(plain);
        const wire = (try self.activeSrtpSend()).protectRtp(allocator, plain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
        try self.rtp.recordSentRtp(track_id, plain);
        return wire;
    }

    /// Protects an outbound RTCP compound packet.
    pub fn protectOutboundRtcp(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return (try self.activeSrtcpSend()).protectRtcp(allocator, input) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
    }

    /// Builds one RTCP Receiver Report from the RTP receive statistics and
    /// protects it with the outbound SRTCP context.
    pub fn protectReceiverReport(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        local_ssrc: u32,
    ) SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        const plain = try self.rtp.encodeReceiverReport(allocator, local_ssrc);
        defer self.allocator.free(plain);
        return (try self.activeSrtcpSend()).protectRtcp(allocator, plain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
    }

    pub fn protectNack(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        sender_ssrc: u32,
        track_id: u16,
        maximum_fcis: usize,
    ) SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        const plain = try self.rtp.encodeNackForTrack(
            allocator,
            sender_ssrc,
            track_id,
            maximum_fcis,
        );
        defer self.allocator.free(plain);
        return (try self.activeSrtcpSend()).protectRtcp(allocator, plain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
    }

    pub fn protectPli(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        sender_ssrc: u32,
        media_ssrc: u32,
    ) SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        const plain = try feedback_mod.encodePli(allocator, sender_ssrc, media_ssrc);
        defer self.allocator.free(plain);
        return (try self.activeSrtcpSend()).protectRtcp(allocator, plain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
    }

    /// Decodes an inbound Generic NACK and emits SRTP-protected RTX packets from
    /// the bounded retransmission cache.
    pub fn protectNackRtxResponses(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        nack_wire: []const u8,
    ) SessionError!ProtectedFrame {
        if (self.state != .ready) return error.UnexpectedState;
        var details = try feedback_mod.decodeNack(allocator, nack_wire);
        defer details.deinit(allocator);
        const packets = allocator.alloc([]u8, details.packet_ids.len) catch |err| {
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
            };
        };
        var protected_count: usize = 0;
        errdefer {
            for (packets[0..protected_count]) |wire| allocator.free(wire);
            allocator.free(packets);
        }
        for (details.packet_ids) |original_sequence| {
            const rtx_wire = self.rtp.encodeRtxForMediaSsrc(
                allocator,
                details.media_ssrc,
                original_sequence,
            ) catch |err| switch (err) {
                error.CachedPacketNotFound => {
                    self.rtx_cache_misses += 1;
                    continue;
                },
                error.OutOfMemory => return error.OutOfMemory,
                else => return err,
            };
            defer allocator.free(rtx_wire);
            packets[protected_count] = (try self.activeSrtpSend()).protectRtp(
                allocator,
                rtx_wire,
            ) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return err,
            };
            protected_count += 1;
        }
        return .{ .packets = packets };
    }

    pub fn protectPacedNackRtxResponses(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        nack_wire: []const u8,
        now_us: u64,
        maximum_packets: usize,
    ) SessionError!ProtectedFrame {
        if (self.state != .ready) return error.UnexpectedState;
        if (maximum_packets == 0) {
            // Keep an allocator-owned zero slice so deinit follows one contract.
            return .{ .packets = allocator.alloc([]u8, 0) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
            } };
        }
        var details = try feedback_mod.decodeNack(allocator, nack_wire);
        defer details.deinit(allocator);
        var packets: std.ArrayListUnmanaged([]u8) = .empty;
        errdefer {
            for (packets.items) |wire| allocator.free(wire);
            packets.deinit(allocator);
        }
        for (details.packet_ids) |original_sequence| {
            if (packets.items.len >= maximum_packets) break;
            if (self.rtx_suppressor.isSuppressed(
                details.media_ssrc,
                original_sequence,
                now_us,
            )) continue;
            const rtx_wire = self.rtp.encodeRtxForMediaSsrc(
                allocator,
                details.media_ssrc,
                original_sequence,
            ) catch |err| switch (err) {
                error.CachedPacketNotFound => {
                    self.rtx_cache_misses += 1;
                    continue;
                },
                error.OutOfMemory => return error.OutOfMemory,
                else => return err,
            };
            defer allocator.free(rtx_wire);
            const estimated_wire = rtx_wire.len + srtp_mod.tag_length;
            if (!self.canSendPaced(estimated_wire, now_us)) break;
            const protected_wire = (try self.activeSrtpSend()).protectRtp(
                allocator,
                rtx_wire,
            ) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return err,
            };
            self.consumePaced(protected_wire.len) catch |err| {
                allocator.free(protected_wire);
                return err;
            };
            try packets.append(allocator, protected_wire);
            self.rtx_suppressor.mark(details.media_ssrc, original_sequence, now_us);
        }
        return .{ .packets = try packets.toOwnedSlice(allocator) };
    }

    pub fn protectRemb(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        sender_ssrc: u32,
        bitrate: u32,
        ssrcs: []const u32,
    ) SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        const plain = try feedback_mod.encodeRemb(allocator, sender_ssrc, bitrate, ssrcs);
        defer self.allocator.free(plain);
        return (try self.activeSrtcpSend()).protectRtcp(allocator, plain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
    }

    pub fn protectFir(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        sender_ssrc: u32,
        target_ssrc: u32,
        sequence_number: u8,
    ) SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        const plain = try feedback_mod.encodeFir(
            allocator,
            sender_ssrc,
            target_ssrc,
            sequence_number,
        );
        defer self.allocator.free(plain);
        return (try self.activeSrtcpSend()).protectRtcp(allocator, plain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
    }

    pub fn protectTwcc(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        supplied_header: twcc_mod.Header,
        statuses: []const u2,
    ) SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        var header = supplied_header;
        header.feedback_packet_count = self.takeFeedbackPacketCount();
        const plain = try twcc_mod.encode(allocator, header, statuses);
        defer self.allocator.free(plain);
        return (try self.activeSrtcpSend()).protectRtcp(allocator, plain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
    }

    pub fn protectTwccForTrack(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        track_id: u16,
        sender_ssrc: u32,
        reference_time: i32,
    ) SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        const feedback_packet_count = self.takeFeedbackPacketCount();
        const plain = try rtp_mod.encodeTwccForTrack(
            &self.rtp,
            allocator,
            track_id,
            sender_ssrc,
            reference_time,
            feedback_packet_count,
        );
        defer self.allocator.free(plain);
        return (try self.activeSrtcpSend()).protectRtcp(allocator, plain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
    }

    /// Derives TWCC reference time from an adapter-provided monotonic clock.
    pub fn protectTwccForTrackAt(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        track_id: u16,
        sender_ssrc: u32,
        now_us: u64,
    ) SessionError![]u8 {
        return self.protectTwccForTrack(
            allocator,
            track_id,
            sender_ssrc,
            twcc_mod.referenceTimeFromMonotonicUs(now_us),
        );
    }

    pub fn startRtcpSchedule(self: *WebRtcMediaSession, now_us: u64) SessionError!void {
        if (self.state != .ready) return error.UnexpectedState;
        self.rtcp_scheduler.start(now_us);
    }

    pub fn pollRtcpSchedule(self: *WebRtcMediaSession, now_us: u64) SessionError!schedule_mod.Due {
        if (self.state != .ready) return error.UnexpectedState;
        return self.rtcp_scheduler.poll(now_us);
    }

    pub fn noteKeyframeFeedback(
        self: *WebRtcMediaSession,
        summary: feedback_mod.Summary,
        now_us: u64,
    ) SessionError!void {
        if (self.state != .ready) return error.UnexpectedState;
        self.keyframe_requester.noteFeedback(summary, now_us);
    }

    pub fn requestKeyframe(
        self: *WebRtcMediaSession,
        kind: keyframe_mod.Kind,
        now_us: u64,
    ) SessionError!void {
        if (self.state != .ready) return error.UnexpectedState;
        switch (kind) {
            .pli => self.keyframe_requester.notePli(now_us),
            .fir => self.keyframe_requester.noteFir(now_us),
        }
    }

    pub fn takeRemoteKeyframeRequest(self: *WebRtcMediaSession) ?keyframe_mod.Kind {
        const request = self.remote_keyframe_request;
        self.remote_keyframe_request = null;
        return request;
    }

    pub fn localSsrc(self: *const WebRtcMediaSession) u32 {
        const ssrc: u32 = @truncate(self.signaling.resourceId().low);
        return if (ssrc == 0) 1 else ssrc;
    }

    pub fn primaryRemoteSsrc(self: *const WebRtcMediaSession) ?u32 {
        for (self.rtp.bindings) |binding| {
            if (binding.remote_ssrc) |ssrc| return ssrc;
        }
        return null;
    }

    pub fn pollKeyframeRequest(
        self: *WebRtcMediaSession,
        now_us: u64,
    ) SessionError!?keyframe_mod.Kind {
        if (self.state != .ready) return error.UnexpectedState;
        return self.keyframe_requester.poll(now_us);
    }

    pub fn noteKeyframeReceived(self: *WebRtcMediaSession, now_us: u64) SessionError!void {
        if (self.state != .ready) return error.UnexpectedState;
        self.keyframe_requester.noteKeyframe(now_us);
    }

    pub fn noteRemb(self: *WebRtcMediaSession, bitrate: u64) SessionError!void {
        if (self.state != .ready) return error.UnexpectedState;
        self.bandwidth_controller.onRemb(bitrate);
    }

    pub fn noteTwccFeedback(
        self: *WebRtcMediaSession,
        summary: twcc_mod.Summary,
    ) SessionError!void {
        if (self.state != .ready) return error.UnexpectedState;
        self.bandwidth_controller.onTwcc(summary);
    }

    pub fn targetBitrate(self: *const WebRtcMediaSession) u64 {
        return self.bandwidth_controller.target_bitrate;
    }

    pub fn canSendPaced(self: *WebRtcMediaSession, bytes: usize, now_us: u64) bool {
        return self.bandwidth_controller.canSend(bytes, now_us);
    }

    pub fn consumePaced(self: *WebRtcMediaSession, bytes: usize) SessionError!void {
        self.bandwidth_controller.consume(bytes) catch |err| return err;
    }

    fn activeSrtpSend(self: *WebRtcMediaSession) SessionError!*srtp_mod.SrtpRtpContext {
        return if (self.srtp_send) |*context| context else error.UnexpectedState;
    }

    fn activeSrtpReceive(self: *WebRtcMediaSession) SessionError!*srtp_mod.SrtpRtpContext {
        return if (self.srtp_receive) |*context| context else error.UnexpectedState;
    }

    fn activeSrtcpSend(self: *WebRtcMediaSession) SessionError!*srtp_mod.SrtcpContext {
        return if (self.srtcp_send) |*context| context else error.UnexpectedState;
    }

    fn activeSrtcpReceive(self: *WebRtcMediaSession) SessionError!*srtp_mod.SrtcpContext {
        return if (self.srtcp_receive) |*context| context else error.UnexpectedState;
    }

    fn takeFeedbackPacketCount(self: *WebRtcMediaSession) u8 {
        const feedback_packet_count = self.feedback_packet_count;
        self.feedback_packet_count +%= 1;
        return feedback_packet_count;
    }

    /// Returns a stable sans-I/O statistics snapshot. Adapters may map these
    /// counters into their own metrics registry with session-specific labels.
    pub fn stats(self: *const WebRtcMediaSession) Stats {
        return .{
            .role = self.role,
            .state = self.state,
            .rtp_published_packets = self.rtp.published_packets,
            .rtp_keyframe_packets = self.rtp.published_keyframe_packets,
            .rtcp_packets = self.rtp.rtcp_packets,
            .rtp_unknown_packets = self.rtp.unknown_packets,
            .srtp_send_protected_packets = if (self.srtp_send) |context|
                context.protected_packets
            else
                0,
            .srtp_receive_unprotected_packets = if (self.srtp_receive) |context|
                context.unprotected_packets
            else
                0,
            .srtcp_send_protected_packets = if (self.srtcp_send) |context|
                context.protected_packets
            else
                0,
            .srtcp_receive_unprotected_packets = if (self.srtcp_receive) |context|
                context.unprotected_packets
            else
                0,
            .sender_reports = self.rtcp_scheduler.sender_reports,
            .receiver_reports = self.rtcp_scheduler.receiver_reports,
            .feedback_reports = self.rtcp_scheduler.feedback_reports,
            .keyframe_requests_sent = self.keyframe_requester.requests_sent,
            .keyframe_requests_suppressed = self.keyframe_requester.requests_suppressed,
            .rtx_cache_misses = self.rtx_cache_misses,
            .rtx_requests_suppressed = self.rtx_suppressor.suppressed,
            .remb_updates = self.bandwidth_controller.remb_updates,
            .twcc_updates = self.bandwidth_controller.twcc_updates,
            .target_bitrate = self.bandwidth_controller.target_bitrate,
        };
    }

    /// Polls the keyframe requester and returns one protected PLI/FIR datagram
    /// when a request is due.
    pub fn protectPendingKeyframeRequest(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        sender_ssrc: u32,
        media_ssrc: u32,
        now_us: u64,
    ) SessionError!?[]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        const kind = self.keyframe_requester.poll(now_us) orelse return null;
        return switch (kind) {
            .pli => try self.protectPli(allocator, sender_ssrc, media_ssrc),
            .fir => try self.protectFir(
                allocator,
                sender_ssrc,
                media_ssrc,
                @truncate(now_us),
            ),
        };
    }

    pub fn protectSenderReports(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        ntp_msb: u32,
        ntp_lsb: u32,
    ) SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        const plain = try self.rtp.encodeSenderReports(allocator, ntp_msb, ntp_lsb);
        defer self.allocator.free(plain);
        return (try self.activeSrtcpSend()).protectRtcp(allocator, plain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
    }

    pub fn protectSenderReportCompound(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        ntp_msb: u32,
        ntp_lsb: u32,
        cname: []const u8,
    ) SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        const plain = try self.rtp.encodeSenderReportCompound(
            allocator,
            ntp_msb,
            ntp_lsb,
            cname,
        );
        defer self.allocator.free(plain);
        return (try self.activeSrtcpSend()).protectRtcp(allocator, plain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
    }

    /// Encodes one bounded media frame as a single RTP payload and protects the
    /// resulting datagram with the outbound SRTP key.
    pub fn protectOutboundFrame(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        frame: *const media.Frame,
    ) SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        var packet = try self.rtp.packetizeOwnedFrame(
            allocator,
            frame,
            self.maximum_rtp_payload,
        );
        defer packet.deinit(allocator);
        const plain = self.rtp.encodeRtp(frame.track_id, packet.packet) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
        defer self.allocator.free(plain);
        const wire = (try self.activeSrtpSend()).protectRtp(allocator, plain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
        try self.rtp.recordSentRtp(frame.track_id, plain);
        return wire;
    }

    /// Packetizes one H264 frame into RTP payloads and protects every resulting
    /// datagram. The returned packet array is owned by the caller.
    pub fn protectOutboundFramePackets(
        self: *WebRtcMediaSession,
        allocator: std.mem.Allocator,
        frame: *const media.Frame,
    ) SessionError!ProtectedFrame {
        if (self.state != .ready) return error.UnexpectedState;
        var packetized = try self.rtp.packetizeH264Frame(
            allocator,
            frame,
            self.maximum_rtp_payload,
            self.maximum_rtp_packets_per_frame,
        );
        defer packetized.deinit(allocator);
        const packets = allocator.alloc([]u8, packetized.packets.len) catch |err| {
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
            };
        };
        var protected_count: usize = 0;
        errdefer {
            for (packets[0..protected_count]) |wire| allocator.free(wire);
            allocator.free(packets);
        }
        for (packetized.packets) |packet| {
            const plain = self.rtp.encodeRtp(frame.track_id, packet.packet) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return err,
            };
            defer self.allocator.free(plain);
            packets[protected_count] = (try self.activeSrtpSend()).protectRtp(
                allocator,
                plain,
            ) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return err,
            };
            try self.rtp.recordSentRtp(frame.track_id, plain);
            protected_count += 1;
        }
        return .{ .packets = packets };
    }

    pub fn close(self: *WebRtcMediaSession, resource_id: core.StableId) SessionError!void {
        if (self.state == .closed) return error.UnexpectedState;
        try self.signaling.close(resource_id);
        self.state = .closed;
    }
};

fn considerDeadline(earliest: *?u64, candidate: ?u64) void {
    if (candidate) |value| {
        if (earliest.* == null or value < earliest.*.?) earliest.* = value;
    }
}

const mid_rtp_header_extension_uri =
    "urn:ietf:params:rtp-hdrext:sdes:mid";

fn findMidExtensionId(
    extensions: []const sdp_mod.RtpHeaderExtension,
) ?u8 {
    for (extensions) |extension| {
        if (extension.id == 0 or extension.id > 14) continue;
        if (std.mem.eql(u8, extension.uri, mid_rtp_header_extension_uri)) {
            return extension.id;
        }
    }
    return null;
}

fn fingerprint(seed: u8) sdp_mod.Fingerprint {
    var value: sdp_mod.Fingerprint = .{ .bytes = undefined };
    for (&value.bytes, 0..) |*byte, index| byte.* = seed +% @as(u8, @intCast(index));
    return value;
}

const offer_sdp = "v=0\r\n" ++
    "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
    "s=WebRTC\r\n" ++
    "t=0 0\r\n" ++
    "a=ice-ufrag:remoteufrag\r\n" ++
    "a=ice-pwd:remoteicepassword\r\n" ++
    "a=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\n" ++
    "a=setup:actpass\r\n" ++
    "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
    "c=IN IP4 0.0.0.0\r\n" ++
    "a=mid:0\r\n" ++
    "a=sendrecv\r\n" ++
    "a=rtcp-mux\r\n" ++
    "a=rtpmap:96 H264/90000\r\n";

const CountingConsumer = struct {
    frames: usize = 0,
    bytes: usize = 0,

    fn consumer(self: *CountingConsumer) media.Consumer {
        return .{
            .id = 1,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = accepts,
                .onFrame = consume,
            },
        };
    }

    fn accepts(_: *anyopaque, _: *const media.Track) bool {
        return true;
    }

    fn consume(pointer: *anyopaque, frame: *const media.Frame) core.Error!void {
        const self: *CountingConsumer = @ptrCast(@alignCast(pointer));
        self.frames += 1;
        self.bytes += frame.bytes().len;
    }
};

test "WebRTC media session answers offer, accepts ICE and protects media" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 8);
    defer producer.deinit();
    var counting: CountingConsumer = .{};
    var consumer = counting.consumer();
    try producer.subscribe(&consumer);

    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]rtp_mod.Binding{
        .{
            .track_id = 1,
            .payload_type = 96,
            .clock_rate = 90_000,
            .codec = .h264,
            .rtx = .{ .payload_type = 97, .ssrc = 0x8765_4321, .initial_sequence = 50 },
            .extension_map = .{
                .mid_id = 1,
                .mid = "video",
                .transport_wide_cc_id = 3,
                .initial_transport_sequence = 700,
            },
        },
    };
    var exported = try dtls_mod.createExportedKeyingMaterial(allocator, .aes_128_gcm);
    defer exported.deinit(allocator);
    for (exported.bytes, 0..) |*byte, index| byte.* = @truncate(index + 1);

    var random = std.Random.DefaultPrng.init(0x57484950);
    var session = try WebRtcMediaSession.init(allocator, random.random(), .{
        .role = .publish,
        .signaling = .{
            .local_ice_ufrag = "localufrag",
            .local_ice_password = "localicepassword",
            .local_fingerprint = fingerprint(0x10),
            .session_name = "Rivulet WHIP",
        },
        .ice = .{
            .local_ufrag = "localufrag",
            .local_password = "localicepassword",
        },
        .security = .{
            .profile = .aes_128_gcm,
            .dtls_role = .client,
            .exported_keying_material = exported.bytes,
            .remote_fingerprint = fingerprint(0x20),
        },
        .producer = &producer,
        .tracks = &tracks,
        .bindings = &bindings,
    });
    defer session.deinit();
    try std.testing.expectEqual(SessionState.created, session.state);

    var outcome = try session.handleOffer(allocator, offer_sdp);
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(SessionState.answered, session.state);
    try std.testing.expect(std.mem.indexOf(u8, outcome.answer, "a=fingerprint:sha-256 10") != null);

    // Nominated ICE-lite binding request moves the facade to ready.
    var builder = try stun.Builder.init(allocator, .request, .binding, makeTransaction(1));
    defer builder.deinit();
    try builder.addText(stun.attribute_username, "localufrag:remoteufrag");
    var priority: [4]u8 = undefined;
    std.mem.writeInt(u32, &priority, 1234567, .big);
    try builder.addAttribute(stun.attribute_priority, &priority);
    var tie_breaker: [8]u8 = undefined;
    std.mem.writeInt(u64, &tie_breaker, 0x1234_5678_9abc_def0, .big);
    try builder.addAttribute(stun.attribute_ice_controlling, &tie_breaker);
    try builder.addAttribute(stun.attribute_use_candidate, &.{});
    try builder.addMessageIntegrity("localicepassword");
    try builder.addFingerprint();
    const request = try builder.finish();
    defer allocator.free(request);
    const source = stun.Endpoint{ .address = .{ .ipv4 = .{ 192, 0, 2, 10 } }, .port = 50_000 };
    var binding = try session.handleBindingRequest(request, source, 1_000);
    defer binding.deinit(allocator);
    try std.testing.expectEqual(ice_mod.BindingKind.success, binding.kind);
    try std.testing.expect(binding.nominated);
    try std.testing.expectEqual(SessionState.ready, session.state);
    try session.startRtcpSchedule(10_000);
    try std.testing.expectEqual(@as(?u64, 110_000), session.nextTimerDeadlineUs());
    try std.testing.expect(!(try session.pollTimers(99_999)).any());
    const timer_due = try session.pollTimers(1_010_000);
    try std.testing.expect(timer_due.rtcp.sender_report);
    try std.testing.expect(timer_due.rtcp.receiver_report);
    try std.testing.expect(timer_due.rtcp.feedback);
    try std.testing.expect(!timer_due.consent_expired);
    try std.testing.expect(timer_due.keyframe_request == null);
    try std.testing.expectEqual(@as(?u64, 1_110_000), session.nextTimerDeadlineUs());
    try session.noteKeyframeFeedback(.{ .pli = .{
        .sender_ssrc = 0x1111_1111,
        .media_ssrc = 0x1234_5678,
    } }, 20_000);
    try std.testing.expectEqual(
        keyframe_mod.Kind.pli,
        (try session.pollKeyframeRequest(20_000)).?,
    );
    try session.noteRemb(4_000_000);
    try std.testing.expectEqual(@as(u64, 4_000_000), session.targetBitrate());
    try session.noteTwccFeedback(.{
        .sender_ssrc = 1,
        .media_ssrc = 2,
        .base_sequence = 0,
        .status_count = 10,
        .reference_time = 0,
        .feedback_packet_count = 0,
        .received_count = 8,
        .missing_count = 2,
        .chunk_count = 1,
    });
    try std.testing.expectEqual(@as(u64, 3_400_000), session.targetBitrate());

    // Peer protects with its send key (our receive key); facade unprotects and fans out.
    var peer_srtp = try srtp_mod.SrtpRtpContext.init(
        allocator,
        session.sessionKeys().?.srtp_receive,
    );
    defer peer_srtp.deinit();
    const first_rtp = try protocols.rtsp.rtp.encode(allocator, .{
        .marker = false,
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = &.{ 0x7c, 0x85, 1, 2 },
    });
    defer allocator.free(first_rtp);
    const protected_first = try peer_srtp.protectRtp(allocator, first_rtp);
    defer allocator.free(protected_first);
    try std.testing.expect((try session.handleMediaDatagram(allocator, protected_first)) == .rtp_buffered);

    const last_rtp = try protocols.rtsp.rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 3,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = &.{ 0x7c, 0x45, 5, 6 },
    });
    defer allocator.free(last_rtp);
    const protected_last = try peer_srtp.protectRtp(allocator, last_rtp);
    defer allocator.free(protected_last);
    try std.testing.expect((try session.handleMediaDatagram(allocator, protected_last)) == .rtp_buffered);

    const middle_rtp = try protocols.rtsp.rtp.encode(allocator, .{
        .marker = false,
        .payload_type = 96,
        .sequence = 2,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = &.{ 0x7c, 0x05, 3, 4 },
    });
    defer allocator.free(middle_rtp);
    const middle_rtx = try rtx_mod.encode(allocator, middle_rtp, 50, 0x8765_4321, 97);
    defer allocator.free(middle_rtx);
    const protected_middle_rtx = try peer_srtp.protectRtp(allocator, middle_rtx);
    defer allocator.free(protected_middle_rtx);
    try std.testing.expect((try session.handleMediaDatagram(allocator, protected_middle_rtx)) == .rtp_keyframe);
    try std.testing.expectEqual(@as(usize, 1), counting.frames);

    const outbound = try session.protectOutboundRtp(allocator, 1, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 10,
        .timestamp = 90_300,
        .ssrc = 0x1234_5678,
        .payload = "outbound",
    });
    defer allocator.free(outbound);
    var peer_receive = try srtp_mod.SrtpRtpContext.init(
        allocator,
        session.sessionKeys().?.srtp_send,
    );
    defer peer_receive.deinit();
    const plain_outbound = try peer_receive.unprotectRtpDatagram(allocator, outbound);
    defer allocator.free(plain_outbound);
    const parsed_outbound = try protocols.rtsp.rtp.parse(plain_outbound);
    try std.testing.expect(parsed_outbound.marker);
    try std.testing.expectEqualStrings("outbound", parsed_outbound.payload);

    var frame_payload = try net.Packet.allocate(allocator, 5);
    defer frame_payload.release();
    @memcpy(frame_payload.bytes(), "frame");
    const frame: media.Frame = .{
        .track_id = 1,
        .sequence = 1,
        .presentation = .{ .ticks = 180_000, .clock_rate = 90_000 },
        .duration_ticks = 3_000,
        .wallclock_ns = 1,
        .flags = .{ .ends_access_unit = true },
        .payload = frame_payload,
    };
    const protected_frame = try session.protectOutboundFrame(allocator, &frame);
    defer allocator.free(protected_frame);
    var frame_receive = try srtp_mod.SrtpRtpContext.init(
        allocator,
        session.sessionKeys().?.srtp_send,
    );
    defer frame_receive.deinit();
    const plain_frame = try frame_receive.unprotectRtpDatagram(allocator, protected_frame);
    defer allocator.free(plain_frame);
    const parsed_frame = try protocols.rtsp.rtp.parse(plain_frame);
    try std.testing.expectEqual(@as(u16, 0), parsed_frame.sequence);
    try std.testing.expectEqual(@as(u32, 180_000), parsed_frame.timestamp);
    try std.testing.expect(parsed_frame.marker);
    try std.testing.expectEqualStrings("frame", parsed_frame.payload);
    try std.testing.expectEqual(
        @as(u16, rtp_extensions.one_byte_profile),
        parsed_frame.extension.?.profile,
    );
    try std.testing.expectEqualStrings(
        "video",
        (try rtp_extensions.findOneByte(
            parsed_frame.extension.?.bytes,
            1,
        )).?,
    );
    try std.testing.expectEqual(
        @as(u16, 700),
        std.mem.readInt(
            u16,
            (try rtp_extensions.findOneByte(
                parsed_frame.extension.?.bytes,
                3,
            )).?[0..2],
            .big,
        ),
    );

    const sender_reports = try session.protectSenderReports(allocator, 1, 2);
    defer allocator.free(sender_reports);
    var peer_srtcp = try srtp_mod.SrtcpContext.init(
        allocator,
        session.sessionKeys().?.srtcp_send,
    );
    defer peer_srtcp.deinit();
    const plain_sender_reports = try peer_srtcp.unprotectRtcp(allocator, sender_reports);
    defer allocator.free(plain_sender_reports);
    var sender_compound = try protocols.rtsp.rtcp.parseCompound(allocator, plain_sender_reports);
    defer sender_compound.deinit(allocator);
    const sender_report = sender_compound.packets[0].sender_report;
    try std.testing.expectEqual(@as(u32, 0x1234_5678), sender_report.sender_ssrc);
    try std.testing.expectEqual(@as(u32, 1), sender_report.ntp_msb);
    try std.testing.expectEqual(@as(u32, 2), sender_report.ntp_lsb);
    try std.testing.expectEqual(@as(u32, 180_000), sender_report.rtp_timestamp);
    try std.testing.expectEqual(@as(u32, 2), sender_report.packet_count);
    try std.testing.expectEqual(@as(u32, 13), sender_report.octet_count);

    const sender_compound_wire = try session.protectSenderReportCompound(allocator, 3, 4, "rivulet");
    defer allocator.free(sender_compound_wire);
    const plain_sender_compound = try peer_srtcp.unprotectRtcp(allocator, sender_compound_wire);
    defer allocator.free(plain_sender_compound);
    var compound_packets = try protocols.rtsp.rtcp.parseCompound(allocator, plain_sender_compound);
    defer compound_packets.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), compound_packets.packets.len);
    try std.testing.expectEqual(@as(u32, 3), compound_packets.packets[0].sender_report.ntp_msb);
    const sdes = compound_packets.packets[1].source_description;
    try std.testing.expectEqual(@as(usize, 1), sdes.chunks.len);
    try std.testing.expectEqualStrings("rivulet", sdes.chunks[0].items[0].text);

    const remb_wire = try session.protectRemb(allocator, 0xabcdef01, 1_000_000, &.{0x1234_5678});
    defer allocator.free(remb_wire);
    const plain_remb = try peer_srtcp.unprotectRtcp(allocator, remb_wire);
    defer allocator.free(plain_remb);
    const remb = try feedback_mod.parse(plain_remb);
    try std.testing.expectEqual(@as(usize, 1), remb.remb.ssrc_count);
    try std.testing.expectEqual(@as(u32, 1_000_000), remb.remb.bitrate);

    const fir_wire = try session.protectFir(allocator, 0xabcdef01, 0x1234_5678, 7);
    defer allocator.free(fir_wire);
    const plain_fir = try peer_srtcp.unprotectRtcp(allocator, fir_wire);
    defer allocator.free(plain_fir);
    const fir = try feedback_mod.parse(plain_fir);
    try std.testing.expectEqual(@as(usize, 1), fir.fir.fci_count);

    const twcc_wire = try session.protectTwcc(allocator, .{
        .sender_ssrc = 0xabcdef01,
        .base_sequence = 100,
        .reference_time = 42,
        .feedback_packet_count = 9,
    }, &.{ 1, 0, 1, 1 });
    defer allocator.free(twcc_wire);
    const plain_twcc = try peer_srtcp.unprotectRtcp(allocator, twcc_wire);
    defer allocator.free(plain_twcc);
    const twcc = try twcc_mod.parse(plain_twcc);
    try std.testing.expectEqual(@as(u16, 4), twcc.status_count);
    try std.testing.expectEqual(@as(usize, 3), twcc.received_count);
    try std.testing.expectEqual(@as(usize, 1), twcc.missing_count);

    var extension_builder = try extension_map.Builder.init(
        session.rtp.bindings[0].extension_map.?,
    );
    const extension_bytes = try extension_builder.build(allocator, 1);
    defer allocator.free(extension_bytes);
    const extension_rtp = try protocols.rtsp.rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 4,
        .timestamp = 90_600,
        .ssrc = 0x1234_5678,
        .payload = &.{ 0x67, 0x88 },
        .extension_profile = rtp_extensions.one_byte_profile,
        .extension_bytes = extension_bytes,
    });
    defer allocator.free(extension_rtp);
    const protected_extension_rtp = try peer_srtp.protectRtp(allocator, extension_rtp);
    defer allocator.free(protected_extension_rtp);
    try std.testing.expect((try session.handleMediaDatagram(
        allocator,
        protected_extension_rtp,
    )) == .rtp_published);

    const timed_twcc = try session.protectTwccForTrackAt(
        allocator,
        1,
        0xabcdef01,
        3 * 64,
    );
    defer allocator.free(timed_twcc);
    const plain_timed_twcc = try peer_srtcp.unprotectRtcp(allocator, timed_twcc);
    defer allocator.free(plain_timed_twcc);
    const timed_parsed_twcc = try twcc_mod.parse(plain_timed_twcc);
    try std.testing.expectEqual(@as(i32, 3), timed_parsed_twcc.reference_time);
    try std.testing.expectEqual(@as(u8, 1), timed_parsed_twcc.feedback_packet_count);

    var peer_inbound_srtcp = try srtp_mod.SrtcpContext.init(
        allocator,
        session.sessionKeys().?.srtcp_receive,
    );
    defer peer_inbound_srtcp.deinit();
    const inbound_plain_twcc = try twcc_mod.encode(allocator, .{
        .sender_ssrc = 0x2222_2222,
        .media_ssrc = 0x1234_5678,
        .base_sequence = 10,
        .reference_time = 7,
        .feedback_packet_count = 0,
    }, &.{ 1, 0, 1, 0, 1 });
    defer allocator.free(inbound_plain_twcc);
    const inbound_twcc = try peer_inbound_srtcp.protectRtcp(allocator, inbound_plain_twcc);
    defer allocator.free(inbound_twcc);
    const target_before_inbound_twcc = session.targetBitrate();
    const twcc_outcome = try session.handleMediaDatagram(allocator, inbound_twcc);
    try std.testing.expectEqual(@as(u16, 5), twcc_outcome.twcc.status_count);
    try std.testing.expectEqual(@as(usize, 3), twcc_outcome.twcc.received_count);
    try std.testing.expectEqual(@as(usize, 2), twcc_outcome.twcc.missing_count);
    try std.testing.expectEqual(
        target_before_inbound_twcc * 17 / 20,
        session.targetBitrate(),
    );

    const inbound_plain_remb = try feedback_mod.encodeRemb(
        allocator,
        0x3333_3333,
        7_000_000,
        &.{0x1234_5678},
    );
    defer allocator.free(inbound_plain_remb);
    const inbound_remb = try peer_inbound_srtcp.protectRtcp(allocator, inbound_plain_remb);
    defer allocator.free(inbound_remb);
    const remb_feedback = try session.handleMediaDatagram(allocator, inbound_remb);
    try std.testing.expect(remb_feedback.feedback == .remb);
    try std.testing.expectEqual(@as(u64, 7_000_000), session.targetBitrate());

    const inbound_plain_pli = try feedback_mod.encodePli(
        allocator,
        0x3333_3333,
        0x1234_5678,
    );
    defer allocator.free(inbound_plain_pli);
    const inbound_pli = try peer_inbound_srtcp.protectRtcp(allocator, inbound_plain_pli);
    defer allocator.free(inbound_pli);
    const pli_feedback = try session.handleMediaDatagram(allocator, inbound_pli);
    try std.testing.expect(pli_feedback.feedback == .pli);
    try std.testing.expectEqual(
        @as(?keyframe_mod.Kind, .pli),
        session.takeRemoteKeyframeRequest(),
    );
    try std.testing.expect(session.takeRemoteKeyframeRequest() == null);

    try session.noteKeyframeFeedback(.{ .pli = .{
        .sender_ssrc = 0xabcdef01,
        .media_ssrc = 0x1234_5678,
    } }, 220_000);
    const pending_keyframe = (try session.protectPendingKeyframeRequest(
        allocator,
        0xabcdef01,
        0x1234_5678,
        220_000,
    )).?;
    defer allocator.free(pending_keyframe);
    const plain_pending = try peer_srtcp.unprotectRtcp(allocator, pending_keyframe);
    defer allocator.free(plain_pending);
    const pending_feedback = try feedback_mod.parse(plain_pending);
    try std.testing.expect(pending_feedback == .pli);

    const keyframe_rtp = try protocols.rtsp.rtp.encode(allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 5,
        .timestamp = 90_900,
        .ssrc = 0x1234_5678,
        .payload = &.{ 0x65, 0x88 },
    });
    defer allocator.free(keyframe_rtp);
    const protected_keyframe_rtp = try peer_srtp.protectRtp(allocator, keyframe_rtp);
    defer allocator.free(protected_keyframe_rtp);
    const keyframe_outcome = try session.handleMediaDatagramAt(
        allocator,
        protected_keyframe_rtp,
        230_000,
    );
    try std.testing.expectEqual(
        IncomingOutcome.rtp_keyframe,
        keyframe_outcome,
    );
    try std.testing.expectEqual(
        @as(?keyframe_mod.Kind, null),
        try session.pollKeyframeRequest(230_000),
    );

    const nack = try feedback_mod.encodeNack(allocator, 0xabcdef01, 0x1234_5678, &.{
        .{ .packet_id = 10, .bitmask = 0 },
        .{ .packet_id = 0, .bitmask = 0 },
    });
    defer allocator.free(nack);
    const inbound_nack = try peer_inbound_srtcp.protectRtcp(allocator, nack);
    defer allocator.free(inbound_nack);
    var nack_outcome = try session.handleMediaDatagramAt(allocator, inbound_nack, 230_000);
    defer nack_outcome.deinit(allocator);
    try std.testing.expect(nack_outcome == .nack);
    try std.testing.expectEqual(@as(usize, 2), nack_outcome.nack.response.packets.len);
    var rtx_receive = try srtp_mod.SrtpRtpContext.init(
        allocator,
        session.sessionKeys().?.srtp_send,
    );
    defer rtx_receive.deinit();
    const first_rtx = try rtx_receive.unprotectRtpDatagram(allocator, nack_outcome.nack.response.packets[0]);
    defer allocator.free(first_rtx);
    const second_rtx = try rtx_receive.unprotectRtpDatagram(allocator, nack_outcome.nack.response.packets[1]);
    defer allocator.free(second_rtx);
    const first_original = try rtx_mod.decode(first_rtx);
    const second_original = try rtx_mod.decode(second_rtx);
    try std.testing.expectEqual(@as(u16, 10), first_original.original_sequence);
    try std.testing.expectEqual(@as(u16, 0), second_original.original_sequence);

    const nack_ten = try feedback_mod.encodeNack(allocator, 0xabcdef01, 0x1234_5678, &.{
        .{ .packet_id = 10, .bitmask = 0 },
    });
    defer allocator.free(nack_ten);
    var paced_rtx = try session.protectPacedNackRtxResponses(
        allocator,
        nack_ten,
        250_000,
        1,
    );
    defer paced_rtx.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), paced_rtx.packets.len);
    var duplicate_paced_rtx = try session.protectPacedNackRtxResponses(
        allocator,
        nack_ten,
        251_000,
        1,
    );
    defer duplicate_paced_rtx.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), duplicate_paced_rtx.packets.len);
    try std.testing.expectEqual(@as(u64, 1), session.rtx_suppressor.suppressed);
    const nack_zero = try feedback_mod.encodeNack(allocator, 0xabcdef01, 0x1234_5678, &.{
        .{ .packet_id = 10, .bitmask = 0 },
    });
    defer allocator.free(nack_zero);
    session.bandwidth_controller.tokens = 0;
    session.bandwidth_controller.last_refill_us = 251_000;
    var blocked_rtx = try session.protectPacedNackRtxResponses(
        allocator,
        nack_zero,
        251_000,
        1,
    );
    defer blocked_rtx.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), blocked_rtx.packets.len);
    try std.testing.expectEqual(@as(u64, 2), session.rtx_suppressor.suppressed);

    const partial_nack = try feedback_mod.encodeNack(allocator, 0xabcdef01, 0x1234_5678, &.{
        .{ .packet_id = 30, .bitmask = 0 },
        .{ .packet_id = 10, .bitmask = 0 },
    });
    defer allocator.free(partial_nack);
    const partial_inbound_nack = try peer_inbound_srtcp.protectRtcp(allocator, partial_nack);
    defer allocator.free(partial_inbound_nack);
    var partial_outcome = try session.handleMediaDatagramAt(
        allocator,
        partial_inbound_nack,
        271_001,
    );
    defer partial_outcome.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 1), partial_outcome.nack.response.packets.len);
    try std.testing.expectEqual(@as(u64, 1), session.rtx_cache_misses);

    const stats_snapshot = session.stats();
    try std.testing.expectEqual(@as(u64, 2), stats_snapshot.rtp_keyframe_packets);
    try std.testing.expectEqual(@as(u64, 1), stats_snapshot.rtx_cache_misses);
    try std.testing.expectEqual(@as(u64, 2), stats_snapshot.keyframe_requests_sent);
    try std.testing.expectEqual(@as(?u64, 30_001_000), session.consentExpiresAtUs());
    try std.testing.expect(!session.pollConsent(30_000_999));
    const expired_timers = try session.pollTimers(30_001_000);
    try std.testing.expect(expired_timers.consent_expired);
    try std.testing.expectEqual(SessionState.failed, session.state);
    try std.testing.expectEqual(@as(?u64, null), session.nextTimerDeadlineUs());
    try std.testing.expectError(
        error.UnexpectedState,
        session.handleMediaDatagramAt(allocator, protected_first, 30_001_000),
    );
    try std.testing.expectError(
        error.UnexpectedState,
        session.handleBindingRequest(request, source, 30_001_000),
    );

    try session.close(session.resourceId());
    try std.testing.expectEqual(SessionState.closed, session.state);
    try std.testing.expectError(error.UnexpectedState, session.handleMediaDatagram(allocator, protected_first));
}

test "WebRTC media session defers SRTP security until DTLS keys are installed" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 8);
    defer producer.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]rtp_mod.Binding{
        .{ .track_id = 1, .payload_type = 96, .clock_rate = 90_000, .codec = .generic },
    };
    var random = std.Random.DefaultPrng.init(0x44544c53);
    var session = try WebRtcMediaSession.init(allocator, random.random(), .{
        .role = .publish,
        .signaling = .{
            .local_ice_ufrag = "localufrag",
            .local_ice_password = "localicepassword",
            .local_fingerprint = fingerprint(0x10),
            .session_name = "Rivulet deferred DTLS",
        },
        .ice = .{
            .local_ufrag = "localufrag",
            .local_password = "localicepassword",
        },
        .remote_fingerprint = fingerprint(0x20),
        .producer = &producer,
        .tracks = &tracks,
        .bindings = &bindings,
    });
    defer session.deinit();
    try std.testing.expect(session.sessionKeys() == null);

    var answer = try session.handleOffer(allocator, offer_sdp);
    defer answer.deinit(allocator);
    var exported = try dtls_mod.createExportedKeyingMaterial(allocator, .aes_128_gcm);
    defer exported.deinit(allocator);
    for (exported.bytes, 0..) |*byte, index| byte.* = @truncate(index + 1);

    var wrong_keys = try dtls_mod.deriveSessionKeys(
        .aes_128_gcm,
        .client,
        exported.bytes,
        fingerprint(0x21),
    );
    defer wrong_keys.deinit();
    try std.testing.expectError(
        error.FingerprintMismatch,
        session.installSessionKeys(&wrong_keys),
    );
    try std.testing.expect(session.sessionKeys() == null);

    var keys = try dtls_mod.deriveSessionKeys(
        .aes_128_gcm,
        .client,
        exported.bytes,
        fingerprint(0x20),
    );
    try session.installSessionKeys(&keys);
    try std.testing.expect(session.sessionKeys() != null);
    try std.testing.expect(!session.sessionKeys().?.srtp_send.key.isZero());

    var duplicate_keys = try dtls_mod.deriveSessionKeys(
        .aes_128_gcm,
        .client,
        exported.bytes,
        fingerprint(0x20),
    );
    // Ownership transfers on success; clean up only if installation fails.
    errdefer duplicate_keys.deinit();
    try session.installSessionKeys(&duplicate_keys);
    try std.testing.expect(session.sessionKeys() != null);
}

test "WebRTC media session installs offered MID extension on outbound RTP" {
    const allocator = std.testing.allocator;
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]rtp_mod.Binding{
        .{
            .track_id = 1,
            .payload_type = 96,
            .clock_rate = 90_000,
            .codec = .h264,
            .remote_ssrc = 0x1122_3344,
        },
    };
    var random = std.Random.DefaultPrng.init(0x4d4944);
    var session = try WebRtcMediaSession.init(allocator, random.random(), .{
        .role = .play,
        .signaling = .{
            .local_ice_ufrag = "localufrag",
            .local_ice_password = "localicepassword",
            .local_fingerprint = fingerprint(0x10),
            .session_name = "Rivulet WHEP MID",
        },
        .ice = .{
            .local_ufrag = "localufrag",
            .local_password = "localicepassword",
        },
        .remote_fingerprint = fingerprint(0x20),
        .producer = &producer,
        .tracks = &tracks,
        .bindings = &bindings,
    });
    defer session.deinit();

    const offer_with_mid = offer_sdp ++
        "a=extmap:7 urn:ietf:params:rtp-hdrext:sdes:mid\r\n";
    var answer = try session.handleOffer(allocator, offer_with_mid);
    defer answer.deinit(allocator);

    const extension_config = session.rtp.bindings[0].extension_map.?;
    try std.testing.expectEqual(@as(?u8, 7), extension_config.mid_id);
    try std.testing.expectEqualStrings("0", extension_config.mid);

    var payload = try net.Packet.allocate(allocator, 4);
    defer payload.release();
    @memcpy(payload.bytes(), "mid!");
    const frame: media.Frame = .{
        .track_id = 1,
        .sequence = 1,
        .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
        .duration_ticks = 3_000,
        .wallclock_ns = 1_000_000,
        .flags = .{ .keyframe = true },
        .payload = payload,
    };
    var packet = try session.rtp.packetizeOwnedFrame(
        allocator,
        &frame,
        1_200,
    );
    defer packet.deinit(allocator);
    const wire = try protocols.rtsp.rtp.encode(allocator, packet.packet);
    defer allocator.free(wire);
    const parsed = try protocols.rtsp.rtp.parse(wire);
    const extension = parsed.extension.?;
    try std.testing.expectEqualStrings(
        "0",
        (try rtp_extensions.findOneByte(
            extension.bytes,
            7,
        )).?,
    );
}

fn makeTransaction(value: u8) [stun.transaction_id_length]u8 {
    var transaction: [stun.transaction_id_length]u8 = @splat(value);
    transaction[0] = value;
    transaction[11] = value +% 1;
    return transaction;
}
