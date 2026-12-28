const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const registry_mod = @import("registry.zig");
const model = @import("model.zig");
const crypto = @import("rivulet-crypto-transport");
const observability = @import("rivulet-observability");
const metrics_source = @import("metrics_source.zig");

pub const RegistryError = model.PolicyHookError || core.Error || error{
    UnexpectedState,
};

pub const State = enum(u8) {
    created,
    offered,
    ready,
    closed,
    failed,
};

pub const MetricsError = observability.PublicationError;

pub const Config = struct {
    stream_id: core.StableId,
    media: crypto.webrtc_session.Config,
    dtls: ?crypto.webrtc_dtls_handshake_state.Config = null,
    data_channel: ?crypto.webrtc_datachannel.Config = null,
};

pub const InitError = crypto.webrtc_dtls_transport.TransportError;
pub const DataChannelError = crypto.webrtc_dtls_transport.TransportError || RegistryError;

pub const TransportOutcome = union(enum) {
    dtls: crypto.webrtc_dtls_transport.DtlsOutcome,
    media: crypto.webrtc_session.IncomingOutcome,
    unknown,

    pub fn deinit(self: *TransportOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .dtls => |*outcome| outcome.deinit(allocator),
            .media => |*outcome| outcome.deinit(allocator),
            .unknown => {},
        }
        self.* = undefined;
    }
};

const Backend = union(enum) {
    media: *crypto.webrtc_session.WebRtcMediaSession,
    dtls: *crypto.webrtc_dtls_transport.WebRtcDtlsTransport,
};

/// Composes a WebRTC media session with Rivulet registry lifecycle. WHIP publish
/// sessions map to source roles and WHEP playback sessions map to consumer roles.
/// HTTP, UDP, candidate gathering and timers remain adapter concerns; the
/// optional DTLS backend owns a complete sans-I/O DTLS 1.2 handshake and routes
/// SRTP/SRTCP media and optional SCTP/DataChannel traffic after key
/// installation.
pub const WebRtcRegistrySession = struct {
    allocator: std.mem.Allocator,
    registry: *registry_mod.Registry,
    media: *crypto.webrtc_session.WebRtcMediaSession,
    backend: Backend,
    stream_id: core.StableId,
    registry_session_id: ?core.StableId = null,
    role: registry_mod.SessionRole,
    state: State = .created,
    metrics_registration: metrics_source.MetricsRegistration = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        random: std.Random,
        registry: *registry_mod.Registry,
        config: Config,
    ) InitError!WebRtcRegistrySession {
        const role: registry_mod.SessionRole = switch (config.media.role) {
            .publish => .source,
            .play => .consumer,
        };
        if (config.data_channel != null and config.dtls == null) {
            return error.InvalidConfig;
        }
        if (config.dtls) |dtls_config| {
            const transport = try allocator.create(
                crypto.webrtc_dtls_transport.WebRtcDtlsTransport,
            );
            errdefer allocator.destroy(transport);
            transport.* = try crypto.webrtc_dtls_transport.WebRtcDtlsTransport.init(
                allocator,
                random,
                .{
                    .media = config.media,
                    .dtls = dtls_config,
                    .data_channel = config.data_channel,
                },
            );
            return .{
                .allocator = allocator,
                .registry = registry,
                .media = transport.mediaSession(),
                .backend = .{ .dtls = transport },
                .stream_id = config.stream_id,
                .role = role,
            };
        }

        const media_session = try allocator.create(
            crypto.webrtc_session.WebRtcMediaSession,
        );
        errdefer allocator.destroy(media_session);
        media_session.* = try crypto.webrtc_session.WebRtcMediaSession.init(
            allocator,
            random,
            config.media,
        );
        return .{
            .allocator = allocator,
            .registry = registry,
            .media = media_session,
            .backend = .{ .media = media_session },
            .stream_id = config.stream_id,
            .role = role,
        };
    }

    pub fn deinit(self: *WebRtcRegistrySession) void {
        self.metrics_registration.deinit();
        switch (self.backend) {
            .media => |media_session| {
                media_session.deinit();
                self.allocator.destroy(media_session);
            },
            .dtls => |transport| {
                transport.deinit();
                self.allocator.destroy(transport);
            },
        }
        self.* = undefined;
    }

    pub fn dtlsTransport(
        self: *WebRtcRegistrySession,
    ) ?*crypto.webrtc_dtls_transport.WebRtcDtlsTransport {
        return switch (self.backend) {
            .media => null,
            .dtls => |transport| transport,
        };
    }

    pub fn handleTransportDatagram(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        input: []const u8,
        now_us: u64,
    ) (crypto.webrtc_dtls_transport.TransportError || RegistryError)!TransportOutcome {
        if (self.state != .offered and self.state != .ready) return error.UnexpectedState;
        switch (self.backend) {
            .media => |media_session| {
                const outcome = media_session.handleMediaDatagramAt(
                    allocator,
                    input,
                    now_us,
                ) catch |err| {
                    if (media_session.state == .failed) {
                        const now_ns = std.math.mul(
                            u64,
                            now_us,
                            std.time.ns_per_us,
                        ) catch std.math.maxInt(u64);
                        self.failConsent(now_ns) catch |close_err| return close_err;
                    }
                    return err;
                };
                return .{ .media = outcome };
            },
            .dtls => |transport| {
                const outcome = transport.handleDatagram(input, now_us) catch |err| {
                    const now_ns = std.math.mul(
                        u64,
                        now_us,
                        std.time.ns_per_us,
                    ) catch std.math.maxInt(u64);
                    self.failConsent(now_ns) catch |close_err| return close_err;
                    return err;
                };
                return switch (outcome) {
                    .dtls => |value| .{ .dtls = value },
                    .media => |value| .{ .media = value },
                    .unknown => .unknown,
                };
            },
        }
    }

    pub fn resourceId(self: *const WebRtcRegistrySession) core.StableId {
        return self.media.resourceId();
    }

    pub fn handleTrickleIce(
        self: *WebRtcRegistrySession,
        fragment: []const u8,
    ) (crypto.webrtc_session.SessionError || RegistryError)!void {
        if (self.state != .offered and self.state != .ready) {
            return error.UnexpectedState;
        }
        try self.media.applyTrickleIce(fragment);
    }

    pub fn localIceUfrag(self: *const WebRtcRegistrySession) []const u8 {
        return self.media.localIceUfrag();
    }

    /// Renders the WHIP/WHEP answer and opens the registry session. A registry
    /// failure leaves the wrapper failed and releases the answer allocation.
    pub fn handleOffer(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        offer: []const u8,
        now_ns: u64,
    ) (crypto.webrtc_session.SessionError || RegistryError)!crypto.webrtc_signaling.AnsweredResource {
        if (self.state != .created) return error.UnexpectedState;
        var answer = try self.media.handleOffer(allocator, offer);
        errdefer answer.deinit(allocator);
        const registry_session = self.registry.openSession(.{
            .stream_id = self.stream_id,
            .role = self.role,
            .protocol = .webrtc,
        }, now_ns) catch |err| {
            self.state = .failed;
            return err;
        };
        self.registry_session_id = registry_session.id;
        self.registry.setStreamState(self.stream_id, .ready, now_ns) catch |err| {
            self.registry.closeSession(registry_session.id, now_ns) catch |close_err| {
                self.state = .failed;
                return close_err;
            };
            self.registry_session_id = null;
            self.state = .failed;
            return err;
        };
        self.state = .offered;
        return answer;
    }

    /// Delegates ICE-lite handling and marks the registry session live when the
    /// remote nominates a candidate pair.
    pub fn handleBindingRequest(
        self: *WebRtcRegistrySession,
        input: []const u8,
        source: crypto.webrtc_stun.Endpoint,
        now_ns: u64,
    ) (crypto.webrtc_session.SessionError || RegistryError)!crypto.webrtc_ice_lite.BindingOutcome {
        if (self.state != .offered and self.state != .ready) return error.UnexpectedState;
        const now_us = @divTrunc(now_ns, std.time.ns_per_us);
        const outcome = self.media.handleBindingRequest(input, source, now_us) catch |err| {
            if (self.media.state == .failed) try self.failConsent(now_ns);
            return err;
        };
        if (outcome.nominated and self.state == .offered) {
            const registry_session_id = self.registry_session_id orelse return error.UnexpectedState;
            self.registry.setSessionState(registry_session_id, .live, now_ns) catch |err| {
                self.state = .failed;
                return err;
            };
            self.registry.setStreamState(self.stream_id, .live, now_ns) catch |err| {
                self.state = .failed;
                return err;
            };
            self.state = .ready;
        }
        return outcome;
    }

    pub fn consentExpiresAtUs(self: *const WebRtcRegistrySession) ?u64 {
        return self.media.consentExpiresAtUs();
    }

    pub fn nextTimerDeadlineUs(self: *const WebRtcRegistrySession) ?u64 {
        if (self.state != .ready) return null;
        return switch (self.backend) {
            .media => self.media.nextTimerDeadlineUs(),
            .dtls => |transport| transport.nextTimerDeadlineUs(),
        };
    }

    pub fn pollTimers(
        self: *WebRtcRegistrySession,
        now_us: u64,
    ) (crypto.webrtc_session.SessionError || RegistryError)!crypto.webrtc_session.TimerOutcome {
        if (self.state != .ready) return .{};
        const outcome = try self.media.pollTimers(now_us);
        if (outcome.consent_expired) {
            const now_ns = std.math.mul(
                u64,
                now_us,
                std.time.ns_per_us,
            ) catch std.math.maxInt(u64);
            try self.failConsent(now_ns);
        }
        return outcome;
    }

    pub fn pollConsent(
        self: *WebRtcRegistrySession,
        now_ns: u64,
    ) (crypto.webrtc_session.SessionError || RegistryError)!bool {
        if (self.state != .ready) return false;
        const now_us = @divTrunc(now_ns, std.time.ns_per_us);
        if (!self.media.pollConsent(now_us)) return false;
        try self.failConsent(now_ns);
        return true;
    }

    pub fn openDataChannel(
        self: *WebRtcRegistrySession,
        message: crypto.webrtc_dcep.OpenMessage,
        now_us: u64,
    ) DataChannelError!crypto.webrtc_dtls_transport.DataChannelOpenOutcome {
        if (self.state != .ready) return error.UnexpectedState;
        const transport = self.dtlsTransport() orelse
            return error.DataChannelNotEstablished;
        return transport.openDataChannel(message, now_us);
    }

    pub fn sendDataChannelMessage(
        self: *WebRtcRegistrySession,
        request: crypto.webrtc_datachannel.SendMessageRequest,
        now_us: u64,
    ) DataChannelError!crypto.webrtc_dtls_transport.DataChannelSendOutcome {
        if (self.state != .ready) return error.UnexpectedState;
        const transport = self.dtlsTransport() orelse
            return error.DataChannelNotEstablished;
        return transport.sendDataChannelMessage(request, now_us);
    }

    pub fn closeDataChannel(
        self: *WebRtcRegistrySession,
        stream_id: u16,
        now_us: u64,
    ) DataChannelError!crypto.webrtc_dtls_transport.DataChannelCloseOutcome {
        if (self.state != .ready) return error.UnexpectedState;
        const transport = self.dtlsTransport() orelse
            return error.DataChannelNotEstablished;
        return transport.closeDataChannel(stream_id, now_us);
    }

    pub fn pollDataChannelRetransmit(
        self: *WebRtcRegistrySession,
        now_us: u64,
    ) DataChannelError!?crypto.webrtc_dtls_transport.DataChannelDatagram {
        if (self.state != .ready) return null;
        const transport = self.dtlsTransport() orelse return null;
        return transport.pollDataChannelRetransmit(now_us);
    }

    pub fn nextDataChannelRetransmitDeadlineUs(
        self: *const WebRtcRegistrySession,
    ) ?u64 {
        if (self.state != .ready) return null;
        return switch (self.backend) {
            .media => null,
            .dtls => |transport| transport.nextDataChannelRetransmitDeadlineUs(),
        };
    }

    pub fn dataChannelEstablished(
        self: *const WebRtcRegistrySession,
    ) bool {
        return switch (self.backend) {
            .media => false,
            .dtls => |transport| transport.dataChannelEstablished(),
        };
    }

    pub fn dataChannelNegotiated(
        self: *const WebRtcRegistrySession,
    ) bool {
        return self.media.dataChannelNegotiated();
    }

    pub fn dataChannelChannel(
        self: *const WebRtcRegistrySession,
        stream_id: u16,
    ) ?*const crypto.webrtc_dcep.Channel {
        return switch (self.backend) {
            .media => null,
            .dtls => |transport| transport.dataChannelChannel(stream_id),
        };
    }

    pub fn dataChannelCount(
        self: *const WebRtcRegistrySession,
    ) usize {
        return switch (self.backend) {
            .media => 0,
            .dtls => |transport| transport.dataChannelCount(),
        };
    }

    pub fn handleMediaDatagram(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) crypto.webrtc_session.SessionError!crypto.webrtc_session.IncomingOutcome {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.handleMediaDatagram(allocator, input);
    }

    pub fn handleMediaDatagramAt(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        input: []const u8,
        now_us: u64,
    ) (crypto.webrtc_session.SessionError || RegistryError)!crypto.webrtc_session.IncomingOutcome {
        if (self.state != .ready) return error.UnexpectedState;
        const outcome = self.media.handleMediaDatagramAt(
            allocator,
            input,
            now_us,
        ) catch |err| {
            if (self.media.state == .failed) {
                const now_ns = std.math.mul(
                    u64,
                    now_us,
                    std.time.ns_per_us,
                ) catch std.math.maxInt(u64);
                self.failConsent(now_ns) catch |close_err| return close_err;
            }
            return err;
        };
        return outcome;
    }

    pub fn protectOutboundRtp(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        track_id: u16,
        packet: @import("rivulet-protocols").rtsp.rtp.Outbound,
    ) crypto.webrtc_session.SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectOutboundRtp(allocator, track_id, packet);
    }

    pub fn protectOutboundRtcp(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) crypto.webrtc_session.SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectOutboundRtcp(allocator, input);
    }

    pub fn protectReceiverReport(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        local_ssrc: u32,
    ) crypto.webrtc_session.SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectReceiverReport(allocator, local_ssrc);
    }

    pub fn protectNack(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        sender_ssrc: u32,
        track_id: u16,
        maximum_fcis: usize,
    ) crypto.webrtc_session.SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectNack(allocator, sender_ssrc, track_id, maximum_fcis);
    }

    pub fn protectPli(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        sender_ssrc: u32,
        media_ssrc: u32,
    ) crypto.webrtc_session.SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectPli(allocator, sender_ssrc, media_ssrc);
    }

    pub fn protectNackRtxResponses(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        nack_wire: []const u8,
    ) crypto.webrtc_session.SessionError!crypto.webrtc_session.ProtectedFrame {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectNackRtxResponses(allocator, nack_wire);
    }

    pub fn protectPacedNackRtxResponses(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        nack_wire: []const u8,
        now_us: u64,
        maximum_packets: usize,
    ) crypto.webrtc_session.SessionError!crypto.webrtc_session.ProtectedFrame {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectPacedNackRtxResponses(
            allocator,
            nack_wire,
            now_us,
            maximum_packets,
        );
    }

    pub fn protectRemb(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        sender_ssrc: u32,
        bitrate: u32,
        ssrcs: []const u32,
    ) crypto.webrtc_session.SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectRemb(allocator, sender_ssrc, bitrate, ssrcs);
    }

    pub fn protectFir(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        sender_ssrc: u32,
        target_ssrc: u32,
        sequence_number: u8,
    ) crypto.webrtc_session.SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectFir(allocator, sender_ssrc, target_ssrc, sequence_number);
    }

    pub fn protectTwcc(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        header: crypto.webrtc_twcc.Header,
        statuses: []const u2,
    ) crypto.webrtc_session.SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectTwcc(allocator, header, statuses);
    }

    pub fn protectTwccForTrack(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        track_id: u16,
        sender_ssrc: u32,
        reference_time: i32,
    ) crypto.webrtc_session.SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectTwccForTrack(
            allocator,
            track_id,
            sender_ssrc,
            reference_time,
        );
    }

    pub fn protectTwccForTrackAt(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        track_id: u16,
        sender_ssrc: u32,
        now_us: u64,
    ) crypto.webrtc_session.SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectTwccForTrackAt(
            allocator,
            track_id,
            sender_ssrc,
            now_us,
        );
    }

    pub fn protectSenderReports(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        ntp_msb: u32,
        ntp_lsb: u32,
    ) crypto.webrtc_session.SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectSenderReports(allocator, ntp_msb, ntp_lsb);
    }

    pub fn protectSenderReportCompound(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        ntp_msb: u32,
        ntp_lsb: u32,
        cname: []const u8,
    ) crypto.webrtc_session.SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectSenderReportCompound(
            allocator,
            ntp_msb,
            ntp_lsb,
            cname,
        );
    }

    pub fn startRtcpSchedule(self: *WebRtcRegistrySession, now_us: u64) crypto.webrtc_session.SessionError!void {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.startRtcpSchedule(now_us);
    }

    pub fn pollRtcpSchedule(
        self: *WebRtcRegistrySession,
        now_us: u64,
    ) crypto.webrtc_session.SessionError!crypto.webrtc_rtcp_schedule.Due {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.pollRtcpSchedule(now_us);
    }

    pub fn noteKeyframeFeedback(
        self: *WebRtcRegistrySession,
        summary: crypto.webrtc_rtcp_feedback.Summary,
        now_us: u64,
    ) crypto.webrtc_session.SessionError!void {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.noteKeyframeFeedback(summary, now_us);
    }

    pub fn requestKeyframe(
        self: *WebRtcRegistrySession,
        kind: crypto.webrtc_keyframe.Kind,
        now_us: u64,
    ) crypto.webrtc_session.SessionError!void {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.requestKeyframe(kind, now_us);
    }

    pub fn takeRemoteKeyframeRequest(
        self: *WebRtcRegistrySession,
    ) ?crypto.webrtc_keyframe.Kind {
        return self.media.takeRemoteKeyframeRequest();
    }

    pub fn localSsrc(self: *const WebRtcRegistrySession) u32 {
        return self.media.localSsrc();
    }

    pub fn primaryRemoteSsrc(self: *const WebRtcRegistrySession) ?u32 {
        return self.media.primaryRemoteSsrc();
    }

    pub fn pollKeyframeRequest(
        self: *WebRtcRegistrySession,
        now_us: u64,
    ) crypto.webrtc_session.SessionError!?crypto.webrtc_keyframe.Kind {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.pollKeyframeRequest(now_us);
    }

    pub fn noteKeyframeReceived(
        self: *WebRtcRegistrySession,
        now_us: u64,
    ) crypto.webrtc_session.SessionError!void {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.noteKeyframeReceived(now_us);
    }

    pub fn noteRemb(self: *WebRtcRegistrySession, bitrate: u64) crypto.webrtc_session.SessionError!void {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.noteRemb(bitrate);
    }

    pub fn noteTwccFeedback(
        self: *WebRtcRegistrySession,
        summary: crypto.webrtc_twcc.Summary,
    ) crypto.webrtc_session.SessionError!void {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.noteTwccFeedback(summary);
    }

    pub fn targetBitrate(self: *const WebRtcRegistrySession) u64 {
        return self.media.targetBitrate();
    }

    pub fn canSendPaced(
        self: *WebRtcRegistrySession,
        bytes: usize,
        now_us: u64,
    ) bool {
        return self.media.canSendPaced(bytes, now_us);
    }

    pub fn consumePaced(
        self: *WebRtcRegistrySession,
        bytes: usize,
    ) crypto.webrtc_session.SessionError!void {
        return self.media.consumePaced(bytes);
    }

    pub fn stats(self: *const WebRtcRegistrySession) crypto.webrtc_session.Stats {
        return self.media.stats();
    }

    pub fn dataChannelStats(
        self: *const WebRtcRegistrySession,
    ) ?crypto.webrtc_datachannel.Stats {
        return switch (self.backend) {
            .media => null,
            .dtls => |transport| transport.dataChannelStats(),
        };
    }

    pub fn recordMetricsStableId(
        self: *const WebRtcRegistrySession,
        metrics: *observability.MetricRegistry,
    ) MetricsError!void {
        const session_id = self.registry_session_id orelse return error.MetricsUnavailable;
        var prefix_buffer: [observability.metric_prefix_max_bytes + 1]u8 = undefined;
        const metric_prefix = try observability.stableIdMetricPrefix(
            &prefix_buffer,
            "webrtc",
            session_id,
        );
        try self.recordMetrics(metrics, metric_prefix);
    }

    /// Records counters into `metrics`. The prefix lets adapters provide a
    /// session/resource label without sharing one unlabelled metric.
    pub fn recordMetrics(
        self: *const WebRtcRegistrySession,
        metrics: *observability.MetricRegistry,
        metric_prefix: []const u8,
    ) MetricsError!void {
        try observability.validateMetricPrefix(metric_prefix);
        const stats_snapshot = self.stats();
        var name_buffer: [160]u8 = undefined;
        const counters = [_]struct { suffix: []const u8, value: u64, help: []const u8 }{
            .{ .suffix = "rtp_published_total", .value = stats_snapshot.rtp_published_packets, .help = "Published RTP access units." },
            .{ .suffix = "rtp_keyframes_total", .value = stats_snapshot.rtp_keyframe_packets, .help = "Published H264 IDR access units." },
            .{ .suffix = "rtcp_received_total", .value = stats_snapshot.rtcp_packets, .help = "Received RTCP packets." },
            .{ .suffix = "rtp_unknown_total", .value = stats_snapshot.rtp_unknown_packets, .help = "RTP packets with unknown payload types." },
            .{ .suffix = "srtp_protected_total", .value = stats_snapshot.srtp_send_protected_packets, .help = "SRTP packets protected." },
            .{ .suffix = "srtp_unprotected_total", .value = stats_snapshot.srtp_receive_unprotected_packets, .help = "SRTP packets unprotected." },
            .{ .suffix = "srtcp_protected_total", .value = stats_snapshot.srtcp_send_protected_packets, .help = "SRTCP packets protected." },
            .{ .suffix = "srtcp_unprotected_total", .value = stats_snapshot.srtcp_receive_unprotected_packets, .help = "SRTCP packets unprotected." },
            .{ .suffix = "sender_reports_total", .value = stats_snapshot.sender_reports, .help = "Scheduled sender reports." },
            .{ .suffix = "receiver_reports_total", .value = stats_snapshot.receiver_reports, .help = "Scheduled receiver reports." },
            .{ .suffix = "feedback_reports_total", .value = stats_snapshot.feedback_reports, .help = "Scheduled TWCC feedback reports." },
            .{ .suffix = "keyframe_requests_total", .value = stats_snapshot.keyframe_requests_sent, .help = "Keyframe requests emitted." },
            .{ .suffix = "keyframe_requests_suppressed_total", .value = stats_snapshot.keyframe_requests_suppressed, .help = "Keyframe requests suppressed by throttle." },
            .{ .suffix = "rtx_cache_misses_total", .value = stats_snapshot.rtx_cache_misses, .help = "NACK sequence IDs missing from RTX cache." },
            .{ .suffix = "rtx_requests_suppressed_total", .value = stats_snapshot.rtx_requests_suppressed, .help = "RTX requests suppressed by duplicate window." },
            .{ .suffix = "remb_updates_total", .value = stats_snapshot.remb_updates, .help = "REMB bandwidth updates applied." },
            .{ .suffix = "twcc_updates_total", .value = stats_snapshot.twcc_updates, .help = "TWCC feedback updates applied." },
        };
        for (counters) |counter| {
            try setSessionCounter(
                metrics,
                &name_buffer,
                metric_prefix,
                counter.suffix,
                counter.help,
                counter.value,
            );
        }
        try setSessionGauge(
            metrics,
            &name_buffer,
            metric_prefix,
            "target_bitrate",
            "Current WebRTC target bitrate in bits per second.",
            @floatFromInt(stats_snapshot.target_bitrate),
        );
        try setSessionGauge(
            metrics,
            &name_buffer,
            metric_prefix,
            "data_channel_negotiated",
            "Whether DataChannel was negotiated for this session (0 or 1).",
            @floatFromInt(@intFromBool(self.dataChannelNegotiated())),
        );
        try setSessionGauge(
            metrics,
            &name_buffer,
            metric_prefix,
            "data_channel_established",
            "Whether the SCTP DataChannel association is established (0 or 1).",
            @floatFromInt(@intFromBool(self.dataChannelEstablished())),
        );
        try setSessionGauge(
            metrics,
            &name_buffer,
            metric_prefix,
            "data_channel_channels",
            "Current DataChannel count for this session.",
            @floatFromInt(self.dataChannelCount()),
        );
        if (self.dataChannelStats()) |data_channel| {
            const data_channel_counters = [_]struct {
                suffix: []const u8,
                value: u64,
                help: []const u8,
            }{
                .{ .suffix = "data_channel_sent_chunks_total", .value = data_channel.sent_chunks, .help = "SCTP DATA chunks sent through DataChannel." },
                .{ .suffix = "data_channel_received_chunks_total", .value = data_channel.received_chunks, .help = "SCTP DATA chunks received through DataChannel." },
                .{ .suffix = "data_channel_duplicate_chunks_total", .value = data_channel.duplicate_chunks, .help = "Duplicate SCTP DATA chunks received." },
                .{ .suffix = "data_channel_buffered_out_of_order_total", .value = data_channel.buffered_out_of_order, .help = "SCTP DATA chunks buffered out of order." },
                .{ .suffix = "data_channel_dropped_out_of_order_total", .value = data_channel.dropped_out_of_order, .help = "SCTP DATA chunks dropped out of order." },
                .{ .suffix = "data_channel_retransmissions_total", .value = data_channel.retransmissions_sent, .help = "SCTP DATA retransmissions sent." },
                .{
                    .suffix = "data_channel_reconfig_retransmissions_total",
                    .value = data_channel.reconfig_retransmissions_sent,
                    .help = "SCTP RE-CONFIG retransmissions sent.",
                },
                .{ .suffix = "data_channel_sacked_chunks_total", .value = data_channel.sacked_sent_chunks, .help = "Sent SCTP DATA chunks acknowledged by SACK." },
                .{ .suffix = "data_channel_messages_sent_total", .value = data_channel.messages_sent, .help = "DataChannel user messages sent." },
                .{ .suffix = "data_channel_messages_received_total", .value = data_channel.messages_received, .help = "DataChannel user messages received." },
            };
            for (data_channel_counters) |counter| {
                try setSessionCounter(
                    metrics,
                    &name_buffer,
                    metric_prefix,
                    counter.suffix,
                    counter.help,
                    counter.value,
                );
            }
        }
    }

    pub fn metricsSource(
        self: *WebRtcRegistrySession,
    ) ?metrics_source.MetricsSource {
        const session_id = self.registry_session_id orelse return null;
        return .{
            .session_id = session_id,
            .context = self,
            .refresh = refreshMetrics,
        };
    }

    pub fn registerMetrics(
        self: *WebRtcRegistrySession,
        registry: *metrics_source.ProtocolMetricsRegistry,
    ) metrics_source.SessionAttachError!void {
        const source = self.metricsSource() orelse return error.MetricsUnavailable;
        try self.metrics_registration.attach(registry, source);
    }

    pub fn unregisterMetrics(self: *WebRtcRegistrySession) bool {
        return self.metrics_registration.detach();
    }

    pub fn protectPendingKeyframeRequest(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        sender_ssrc: u32,
        media_ssrc: u32,
        now_us: u64,
    ) crypto.webrtc_session.SessionError!?[]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectPendingKeyframeRequest(
            allocator,
            sender_ssrc,
            media_ssrc,
            now_us,
        );
    }

    pub fn protectOutboundFrame(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        frame: *const media.Frame,
    ) crypto.webrtc_session.SessionError![]u8 {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectOutboundFrame(allocator, frame);
    }

    pub fn protectOutboundFramePackets(
        self: *WebRtcRegistrySession,
        allocator: std.mem.Allocator,
        frame: *const media.Frame,
    ) crypto.webrtc_session.SessionError!crypto.webrtc_session.ProtectedFrame {
        if (self.state != .ready) return error.UnexpectedState;
        return self.media.protectOutboundFramePackets(allocator, frame);
    }

    pub fn close(
        self: *WebRtcRegistrySession,
        resource_id: core.StableId,
        now_ns: u64,
    ) (crypto.webrtc_session.SessionError || RegistryError)!void {
        if (self.state == .closed) return error.UnexpectedState;
        if (!resource_id.eql(self.media.resourceId())) return error.ResourceNotFound;
        self.metrics_registration.deinit();
        if (self.registry_session_id) |registry_session_id| {
            self.registry.closeSession(registry_session_id, now_ns) catch |err| {
                self.state = .failed;
                return err;
            };
            self.registry_session_id = null;
        }
        self.media.close(resource_id) catch |err| {
            self.state = .failed;
            return err;
        };
        self.state = .closed;
    }

    fn failConsent(
        self: *WebRtcRegistrySession,
        now_ns: u64,
    ) RegistryError!void {
        self.state = .failed;
        self.metrics_registration.deinit();
        if (self.registry_session_id) |registry_session_id| {
            try self.registry.closeSession(registry_session_id, now_ns);
            self.registry_session_id = null;
        }
    }

    fn refreshMetrics(
        context: *anyopaque,
        metrics: *observability.MetricRegistry,
    ) metrics_source.RefreshError!void {
        const self: *WebRtcRegistrySession = @ptrCast(@alignCast(context));
        try self.recordMetricsStableId(metrics);
    }
};

fn setSessionCounter(
    metrics: *observability.MetricRegistry,
    name_buffer: *[160]u8,
    metric_prefix: []const u8,
    suffix: []const u8,
    help: []const u8,
    value: u64,
) MetricsError!void {
    const name = std.fmt.bufPrint(name_buffer, "{s}_{s}", .{
        metric_prefix,
        suffix,
    }) catch return error.BufferTooSmall;
    try metrics.setCounter(name, help, value);
}

fn setSessionGauge(
    metrics: *observability.MetricRegistry,
    name_buffer: *[160]u8,
    metric_prefix: []const u8,
    suffix: []const u8,
    help: []const u8,
    value: f64,
) MetricsError!void {
    const name = std.fmt.bufPrint(name_buffer, "{s}_{s}", .{
        metric_prefix,
        suffix,
    }) catch return error.BufferTooSmall;
    try metrics.setGauge(name, help, value);
}

fn fingerprint(seed: u8) crypto.webrtc_sdp.Fingerprint {
    var value: crypto.webrtc_sdp.Fingerprint = .{ .bytes = undefined };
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

fn testTransaction(value: u8) [crypto.webrtc_stun.transaction_id_length]u8 {
    var transaction: [crypto.webrtc_stun.transaction_id_length]u8 = @splat(value);
    transaction[0] = value;
    transaction[11] = value +% 1;
    return transaction;
}

test "WebRTC registry session maps WHIP and WHEP roles and lifecycle" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(3001);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(3002);
    var registry = registry_mod.Registry.init(allocator, 4, 4, 4, registry_random.random(), &events);
    defer registry.deinit();
    const stream_key = @import("rivulet-media").StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "webrtc-1",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);

    var media_random = std.Random.DefaultPrng.init(3003);
    var producer = @import("rivulet-media").Pipeline.init(allocator, 4);
    defer producer.deinit();
    const tracks = [_]@import("rivulet-media").Track{
        @import("rivulet-media").Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]crypto.webrtc_rtp.Binding{
        .{ .track_id = 1, .payload_type = 96, .clock_rate = 90_000 },
    };
    var exported = try crypto.webrtc_dtls_srtp.createExportedKeyingMaterial(
        allocator,
        .aes_128_gcm,
    );
    defer exported.deinit(allocator);
    for (exported.bytes, 0..) |*byte, index| byte.* = @truncate(index +% 1);
    const media_config = crypto.webrtc_session.Config{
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
    };
    var publish_session = try WebRtcRegistrySession.init(
        allocator,
        media_random.random(),
        &registry,
        .{ .stream_id = registry.streamByKey(&stream_key).?.id, .media = media_config },
    );
    defer publish_session.deinit();
    var answer = try publish_session.handleOffer(allocator, offer_sdp, 2);
    defer answer.deinit(allocator);
    try std.testing.expectEqual(State.offered, publish_session.state);
    try std.testing.expect(!publish_session.dataChannelNegotiated());
    const source_session = registry.sessionById(publish_session.registry_session_id.?).?;
    try std.testing.expectEqual(registry_mod.SessionRole.source, source_session.role);
    try std.testing.expectEqual(registry_mod.SessionProtocol.webrtc, source_session.protocol);

    var builder = try crypto.webrtc_stun.Builder.init(
        allocator,
        .request,
        .binding,
        testTransaction(1),
    );
    defer builder.deinit();
    try builder.addText(crypto.webrtc_stun.attribute_username, "localufrag:remoteufrag");
    var priority: [4]u8 = undefined;
    std.mem.writeInt(u32, &priority, 1234567, .big);
    try builder.addAttribute(crypto.webrtc_stun.attribute_priority, &priority);
    var tie_breaker: [8]u8 = undefined;
    std.mem.writeInt(u64, &tie_breaker, 0x1234_5678_9abc_def0, .big);
    try builder.addAttribute(
        crypto.webrtc_stun.attribute_ice_controlling,
        &tie_breaker,
    );
    try builder.addAttribute(crypto.webrtc_stun.attribute_use_candidate, &.{});
    try builder.addMessageIntegrity("localicepassword");
    try builder.addFingerprint();
    const request = try builder.finish();
    defer allocator.free(request);
    var binding = try publish_session.handleBindingRequest(request, .{
        .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .port = 50_000,
    }, 3);
    defer binding.deinit(allocator);
    try std.testing.expectEqual(State.ready, publish_session.state);
    try std.testing.expectEqual(registry_mod.SessionState.live, registry.sessionById(source_session.id).?.state);
    var metrics = observability.MetricRegistry.init(allocator);
    defer metrics.deinit();
    try publish_session.recordMetrics(&metrics, "webrtc_publish");
    try std.testing.expectEqual(@as(f64, 0), metrics.value("webrtc_publish_rtp_published_total").?);
    try std.testing.expectEqual(@as(f64, 2_000_000), metrics.value("webrtc_publish_target_bitrate").?);
    try std.testing.expectEqual(@as(f64, 0), metrics.value("webrtc_publish_data_channel_negotiated").?);
    try std.testing.expectEqual(@as(f64, 0), metrics.value("webrtc_publish_data_channel_established").?);
    try std.testing.expectEqual(@as(f64, 0), metrics.value("webrtc_publish_data_channel_channels").?);
    var stable_prefix_buffer: [observability.metric_prefix_max_bytes + 1]u8 = undefined;
    const stable_prefix = try observability.stableIdMetricPrefix(
        &stable_prefix_buffer,
        "webrtc",
        publish_session.registry_session_id.?,
    );
    var stable_name_buffer: [160]u8 = undefined;
    const stable_name = try std.fmt.bufPrint(&stable_name_buffer, "{s}_target_bitrate", .{
        stable_prefix,
    });
    var protocol_metrics = metrics_source.ProtocolMetricsRegistry.init(allocator, 1);
    defer protocol_metrics.deinit();
    try publish_session.registerMetrics(&protocol_metrics);
    try std.testing.expectEqual(
        @as(usize, 1),
        try protocol_metrics.refreshAll(&metrics),
    );
    try std.testing.expectEqual(
        @as(f64, 2_000_000),
        metrics.value(stable_name).?,
    );
    try std.testing.expectError(error.InvalidMetricPrefix, publish_session.recordMetrics(&metrics, "0invalid"));
    try std.testing.expectEqual(@as(?u64, 30_000_000), publish_session.consentExpiresAtUs());
    try std.testing.expectEqual(@as(?u64, 30_000_000), publish_session.nextTimerDeadlineUs());
    try std.testing.expect(!(try publish_session.pollTimers(29_999_999)).any());
    try std.testing.expect(!(try publish_session.pollConsent(29_999_999_999)));
    const expired_timers = try publish_session.pollTimers(30_000_000);
    try std.testing.expect(expired_timers.consent_expired);
    try std.testing.expectEqual(State.failed, publish_session.state);
    try std.testing.expect(registry.sessionById(source_session.id) == null);
    try std.testing.expectEqual(@as(usize, 0), protocol_metrics.count());
    try std.testing.expectEqual(@as(?u64, null), publish_session.consentExpiresAtUs());
    try std.testing.expectEqual(@as(?u64, null), publish_session.nextTimerDeadlineUs());
    try publish_session.close(publish_session.resourceId(), 4);
    try std.testing.expect(registry.sessionById(source_session.id) == null);
    try std.testing.expectEqual(@as(usize, 0), protocol_metrics.count());

    var playback_random = std.Random.DefaultPrng.init(3004);
    var playback_config = media_config;
    playback_config.role = .play;
    var playback_session = try WebRtcRegistrySession.init(
        allocator,
        playback_random.random(),
        &registry,
        .{ .stream_id = registry.streamByKey(&stream_key).?.id, .media = playback_config },
    );
    defer playback_session.deinit();
    var playback_answer = try playback_session.handleOffer(allocator, offer_sdp, 5);
    defer playback_answer.deinit(allocator);
    try std.testing.expect(!playback_session.dataChannelNegotiated());
    const consumer_session = registry.sessionById(playback_session.registry_session_id.?).?;
    try std.testing.expectEqual(registry_mod.SessionRole.consumer, consumer_session.role);
    try std.testing.expectEqual(registry_mod.SessionProtocol.webrtc, consumer_session.protocol);
    try playback_session.close(playback_session.resourceId(), 6);
}

const dtls_test_certificate_hex =
    "3082018b30820130a00302010202101112131415161718191a1b1c1d1e1f20300a06082a8648ce3d040302301e311c30" ++
    "1a06035504030c13526976756c65742044544c53205365727665723020170d3236313232303033343434355a180f3230" ++
    "3534303530373033343434355a301e311c301a06035504030c13526976756c65742044544c5320536572766572305930" ++
    "1306072a8648ce3d020106082a8648ce3d030107034200040a728e4994bcb73a1e7707cc829701acb4412f23b54927da" ++
    "5e418b77b744358dc5b830dcbab7a3368542c32132c72f69dc1ad76d65add821938634c4193a38d8a34e304c301d0603" ++
    "551d0e04160414ff01f201a1e54e92ebee3db9a3881ba7dba2fc27300f0603551d130101ff040530030101ff301a0603" ++
    "551d1104133011820f726976756c65742e696e76616c6964300a06082a8648ce3d0403020349003046022100a54b41c1" ++
    "da5703edec49970bacf8ca07daeb8abc1ac0dd1bd1798d2dcae33d7002210094f4d5641f81f65f79a1150180f1981115" ++
    "c0135e9bc9f006ae041948a4fb3371";
const dtls_test_private_key_hex =
    "3cd8a5f268b9811f488c3b91fac2d1676c2af8d40392f45a0634d1feb8c9230a";
const dtls_test_fingerprint_hex =
    "7e4903830ba7abd192bf828d60382db60e8b64ce9f22bb336c868c07a28e89f9";
const dtls_test_now_unix_seconds: i64 = 1_800_000_000;

fn dtlsTestSequence(start: u8, comptime length: usize) [length]u8 {
    var output: [length]u8 = undefined;
    for (&output, 0..) |*byte, index| byte.* = start +% @as(u8, @intCast(index));
    return output;
}

fn dtlsTestDecodeHex(buffer: []u8, hex: []const u8) ![]u8 {
    return std.fmt.hexToBytes(buffer, hex) catch error.InvalidTestVector;
}

fn dtlsTestDecodeFixed(comptime length: usize, hex: []const u8) ![length]u8 {
    var buffer: [length]u8 = undefined;
    const decoded = try dtlsTestDecodeHex(&buffer, hex);
    if (decoded.len != length) return error.InvalidTestVector;
    return buffer;
}

fn dtlsTestTransaction(value: u8) [crypto.webrtc_stun.transaction_id_length]u8 {
    var transaction: [crypto.webrtc_stun.transaction_id_length]u8 = @splat(value);
    transaction[0] = value;
    transaction[transaction.len - 1] = value +% 1;
    return transaction;
}

fn dtlsBuildOfferSdp(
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

fn dtlsBuildBindingRequest(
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
        dtlsTestTransaction(transaction_value),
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

test "WebRTC registry session completes DTLS handshake and routes SRTP media" {
    var safe_allocator: std.heap.SafeAllocator = .init(std.testing.allocator, .{});
    defer std.debug.assert(safe_allocator.deinit() == 0);
    const allocator = safe_allocator.allocator();

    var certificate_buffer: [512]u8 = undefined;
    const certificate = try dtlsTestDecodeHex(
        &certificate_buffer,
        dtls_test_certificate_hex,
    );
    const private_key = try dtlsTestDecodeFixed(32, dtls_test_private_key_hex);
    const peer_fingerprint = crypto.webrtc_sdp.Fingerprint{
        .bytes = try dtlsTestDecodeFixed(32, dtls_test_fingerprint_hex),
    };
    const suites = [_]u16{
        crypto.webrtc_dtls_handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
    };
    const profiles = [_]u16{crypto.webrtc_dtls_handshake.srtp_profile_aes_128_gcm};

    var event_random = std.Random.DefaultPrng.init(4001);
    var events = @import("rivulet-observability").EventBus.init(
        allocator,
        32,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(4002);
    var registry = registry_mod.Registry.init(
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
        .stream_id = "webrtc-dtls",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);

    var server_producer = media.Pipeline.init(allocator, 8);
    defer server_producer.deinit();
    var client_producer = media.Pipeline.init(allocator, 8);
    defer client_producer.deinit();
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
        .producer = &server_producer,
        .tracks = &tracks,
        .bindings = &bindings,
    };
    const server_dtls_config = crypto.webrtc_dtls_handshake_state.Config{
        .role = .server,
        .local_random = dtlsTestSequence(0x10, crypto.webrtc_dtls_handshake.random_length),
        .ephemeral_seed = dtlsTestSequence(0x40, 32),
        .cookie_secret = dtlsTestSequence(0x70, crypto.webrtc_dtls_hello.cookie_length),
        .cipher_suites = &suites,
        .srtp_profiles = &profiles,
        .local_certificate_der = certificate,
        .local_private_key = private_key,
        .expected_peer_fingerprint = crypto.webrtc_dtls_srtp.fromSdpFingerprint(
            peer_fingerprint,
        ),
        .peer_context = "client",
        .now_unix_seconds = dtls_test_now_unix_seconds,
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
        .producer = &client_producer,
        .tracks = &tracks,
        .bindings = &bindings,
    };
    const client_dtls_config = crypto.webrtc_dtls_handshake_state.Config{
        .role = .client,
        .local_random = dtlsTestSequence(0x20, crypto.webrtc_dtls_handshake.random_length),
        .ephemeral_seed = dtlsTestSequence(0x60, 32),
        .cipher_suites = &suites,
        .srtp_profiles = &profiles,
        .local_certificate_der = certificate,
        .local_private_key = private_key,
        .expected_peer_fingerprint = crypto.webrtc_dtls_srtp.fromSdpFingerprint(
            peer_fingerprint,
        ),
        .now_unix_seconds = dtls_test_now_unix_seconds,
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

    var server_media_random = std.Random.DefaultPrng.init(4003);
    var server_session = try WebRtcRegistrySession.init(
        allocator,
        server_media_random.random(),
        &registry,
        .{
            .stream_id = registry.streamByKey(&stream_key).?.id,
            .media = server_media_config,
            .dtls = server_dtls_config,
            .data_channel = server_data_channel_config,
        },
    );
    defer server_session.deinit();
    var client_random = std.Random.DefaultPrng.init(4004);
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
    try std.testing.expect(server_session.dtlsTransport() != null);

    const server_offer = try dtlsBuildOfferSdp(
        allocator,
        peer_fingerprint,
        "clientufrag",
        "clientpassword",
    );
    defer allocator.free(server_offer);
    const client_offer = try dtlsBuildOfferSdp(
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
    try std.testing.expect(server_session.dataChannelNegotiated());
    try std.testing.expect(client.mediaSession().dataChannelNegotiated());

    const server_binding_request = try dtlsBuildBindingRequest(
        allocator,
        "serverufrag",
        "clientufrag",
        "serverpassword",
        1,
    );
    defer allocator.free(server_binding_request);
    var server_binding = try server_session.handleBindingRequest(
        server_binding_request,
        .{ .address = .{ .ipv4 = .{ 192, 0, 2, 10 } }, .port = 50_000 },
        3,
    );
    defer server_binding.deinit(allocator);
    try std.testing.expect(server_binding.nominated);
    const client_binding_request = try dtlsBuildBindingRequest(
        allocator,
        "clientufrag",
        "serverufrag",
        "clientpassword",
        2,
    );
    defer allocator.free(client_binding_request);
    var client_binding = try client.handleBindingRequest(
        client_binding_request,
        .{ .address = .{ .ipv4 = .{ 192, 0, 2, 20 } }, .port = 50_001 },
        4,
    );
    defer client_binding.deinit(allocator);
    try std.testing.expect(client_binding.nominated);
    try std.testing.expectEqual(State.ready, server_session.state);
    const registry_session_id = server_session.registry_session_id.?;
    try std.testing.expectEqual(
        registry_mod.SessionState.live,
        registry.sessionById(registry_session_id).?.state,
    );

    const server_dtls = server_session.dtlsTransport().?;
    var server_start = try server_dtls.startDtls();
    defer server_start.deinit(allocator);
    try std.testing.expect(server_start.datagram == null);
    var client_start = try client.startDtls();
    defer client_start.deinit(allocator);
    const client_hello = client_start.datagram orelse return error.TestExpectedDatagram;

    var hvr = try server_session.handleTransportDatagram(allocator, client_hello, 5);
    defer hvr.deinit(allocator);
    try std.testing.expect(hvr == .dtls);
    var second_hello = try client.handleDatagram(hvr.dtls.datagram.?, 6);
    defer second_hello.deinit(allocator);
    try std.testing.expect(second_hello == .dtls);
    var server_flight = try server_session.handleTransportDatagram(
        allocator,
        second_hello.dtls.datagram.?,
        7,
    );
    defer server_flight.deinit(allocator);
    try std.testing.expect(server_flight == .dtls);
    var client_flight = try client.handleDatagram(server_flight.dtls.datagram.?, 8);
    defer client_flight.deinit(allocator);
    try std.testing.expect(client_flight == .dtls);
    var server_finished = try server_session.handleTransportDatagram(
        allocator,
        client_flight.dtls.datagram.?,
        9,
    );
    defer server_finished.deinit(allocator);
    try std.testing.expect(server_finished == .dtls);
    try std.testing.expect(server_finished.dtls.completed);
    try std.testing.expect(server_dtls.dtlsEstablished());
    try std.testing.expect(server_session.media.sessionKeys() != null);
    var client_done = try client.handleDatagram(server_finished.dtls.datagram.?, 10);
    defer client_done.deinit(allocator);
    try std.testing.expect(client_done == .dtls);
    try std.testing.expect(client_done.dtls.completed);
    try std.testing.expect(client.dtlsEstablished());
    try std.testing.expect(client.mediaSession().sessionKeys() != null);

    const client_rtp = try client.mediaSession().protectOutboundRtp(allocator, 1, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = "registry DTLS media",
    });
    defer allocator.free(client_rtp);
    var server_incoming = try server_session.handleTransportDatagram(
        allocator,
        client_rtp,
        11,
    );
    defer server_incoming.deinit(allocator);
    try std.testing.expect(server_incoming == .media);
    try std.testing.expectEqual(
        crypto.webrtc_session.IncomingOutcome.rtp_published,
        server_incoming.media,
    );

    const server_rtp = try server_session.protectOutboundRtp(allocator, 1, .{
        .marker = true,
        .payload_type = 96,
        .sequence = 1,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = "registry DTLS reply",
    });
    defer allocator.free(server_rtp);
    var client_incoming = try client.handleDatagram(server_rtp, 12);
    defer client_incoming.deinit(allocator);
    try std.testing.expect(client_incoming == .media);
    try std.testing.expectEqual(
        crypto.webrtc_session.IncomingOutcome.rtp_published,
        client_incoming.media,
    );

    try std.testing.expect(client_done.dtls.data_channel != null);
    try std.testing.expectEqual(
        @as(usize, 1),
        client_done.dtls.data_channel.?.datagrams.len,
    );
    var server_init = try server_session.handleTransportDatagram(
        allocator,
        client_done.dtls.data_channel.?.datagrams[0],
        13,
    );
    defer server_init.deinit(allocator);
    try std.testing.expect(server_init == .dtls);
    try std.testing.expect(server_init.dtls.data_channel != null);
    try std.testing.expectEqual(
        @as(usize, 1),
        server_init.dtls.data_channel.?.datagrams.len,
    );
    var client_cookie_echo = try client.handleDatagram(
        server_init.dtls.data_channel.?.datagrams[0],
        14,
    );
    defer client_cookie_echo.deinit(allocator);
    try std.testing.expect(client_cookie_echo == .dtls);
    try std.testing.expect(client_cookie_echo.dtls.data_channel != null);
    try std.testing.expectEqual(
        @as(usize, 1),
        client_cookie_echo.dtls.data_channel.?.datagrams.len,
    );
    var server_cookie_ack = try server_session.handleTransportDatagram(
        allocator,
        client_cookie_echo.dtls.data_channel.?.datagrams[0],
        15,
    );
    defer server_cookie_ack.deinit(allocator);
    try std.testing.expect(server_cookie_ack == .dtls);
    try std.testing.expect(server_cookie_ack.dtls.data_channel != null);
    try std.testing.expect(server_cookie_ack.dtls.data_channel.?.association_completed);
    try std.testing.expect(server_cookie_ack.dtls.data_channel.?.data_channel_established);
    try std.testing.expectEqual(
        @as(usize, 1),
        server_cookie_ack.dtls.data_channel.?.datagrams.len,
    );
    var client_established = try client.handleDatagram(
        server_cookie_ack.dtls.data_channel.?.datagrams[0],
        16,
    );
    defer client_established.deinit(allocator);
    try std.testing.expect(client_established == .dtls);
    try std.testing.expect(client_established.dtls.data_channel != null);
    try std.testing.expect(client_established.dtls.data_channel.?.association_completed);
    try std.testing.expect(client_established.dtls.data_channel.?.data_channel_established);
    try std.testing.expect(server_session.dataChannelEstablished());
    try std.testing.expect(client.dataChannelEstablished());

    var opened = try server_session.openDataChannel(.{
        .channel_type = .reliable,
        .label = "control",
        .protocol = "text",
    }, 17);
    defer opened.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 1), opened.stream_id);
    var client_open = try client.handleDatagram(opened.packet.datagram, 18);
    defer client_open.deinit(allocator);
    try std.testing.expect(client_open == .dtls);
    try std.testing.expect(client_open.dtls.data_channel != null);
    try std.testing.expect(client_open.dtls.data_channel.?.datagrams.len >= 1);
    for (client_open.dtls.data_channel.?.datagrams) |wire| {
        var server_reply = try server_session.handleTransportDatagram(
            allocator,
            wire,
            19,
        );
        defer server_reply.deinit(allocator);
        if (server_reply == .dtls) {
            if (server_reply.dtls.data_channel) |*reply_channel| {
                for (reply_channel.datagrams) |server_wire| {
                    var client_reply = try client.handleDatagram(server_wire, 20);
                    defer client_reply.deinit(allocator);
                }
            }
        }
    }
    try std.testing.expectEqual(
        crypto.webrtc_dcep.ChannelState.open,
        server_session.dataChannelChannel(1).?.state,
    );
    try std.testing.expectEqual(
        crypto.webrtc_dcep.ChannelState.open,
        client.dataChannelChannel(1).?.state,
    );

    var sent = try server_session.sendDataChannelMessage(.{
        .stream_id = 1,
        .kind = .string,
        .user_data = "hello over unified DTLS DataChannel",
        .maximum_fragment_bytes = 8,
    }, 21);
    defer sent.deinit(allocator);
    try std.testing.expect(sent.packets.len > 1);
    var delivered = false;
    for (sent.packets) |packet| {
        var client_packet = try client.handleDatagram(packet.datagram, 22);
        defer client_packet.deinit(allocator);
        if (client_packet == .dtls) {
            if (client_packet.dtls.data_channel) |*channel_outcome| {
                for (channel_outcome.datagrams) |wire| {
                    var server_ack = try server_session.handleTransportDatagram(
                        allocator,
                        wire,
                        23,
                    );
                    defer server_ack.deinit(allocator);
                }
                if (channel_outcome.received.len != 0) {
                    try std.testing.expectEqual(@as(usize, 1), channel_outcome.received.len);
                    try std.testing.expectEqual(
                        @as(u16, 1),
                        channel_outcome.received[0].stream_id,
                    );
                    try std.testing.expectEqual(
                        @as(u32, crypto.webrtc_sctp.ppid_webrtc_string),
                        channel_outcome.received[0].ppid,
                    );
                    try std.testing.expectEqualStrings(
                        "hello over unified DTLS DataChannel",
                        channel_outcome.received[0].user_data,
                    );
                    delivered = true;
                }
            }
        }
    }
    try std.testing.expect(delivered);
    try std.testing.expect(server_session.nextDataChannelRetransmitDeadlineUs() == null);
    var data_channel_metrics = observability.MetricRegistry.init(allocator);
    defer data_channel_metrics.deinit();
    try server_session.recordMetrics(&data_channel_metrics, "webrtc_dc");
    try std.testing.expectEqual(
        @as(f64, 1),
        data_channel_metrics.value("webrtc_dc_data_channel_negotiated").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        data_channel_metrics.value("webrtc_dc_data_channel_established").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        data_channel_metrics.value("webrtc_dc_data_channel_channels").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        data_channel_metrics.value("webrtc_dc_data_channel_messages_sent_total").?,
    );
    try std.testing.expect(
        data_channel_metrics.value("webrtc_dc_data_channel_sent_chunks_total").? > 0,
    );
    try std.testing.expect(
        data_channel_metrics.value("webrtc_dc_data_channel_received_chunks_total").? > 0,
    );

    var close = try server_session.closeDataChannel(1, 23);
    defer close.deinit(allocator);
    try std.testing.expectEqual(
        @as(?u64, 100_023),
        server_session.nextDataChannelRetransmitDeadlineUs(),
    );
    var client_reset = try client.handleDatagram(close.datagram, 24);
    defer client_reset.deinit(allocator);
    try std.testing.expect(client_reset == .dtls);
    try std.testing.expect(client_reset.dtls.data_channel != null);
    try std.testing.expectEqual(
        @as(usize, 1),
        client_reset.dtls.data_channel.?.datagrams.len,
    );
    var server_reset_done = try server_session.handleTransportDatagram(
        allocator,
        client_reset.dtls.data_channel.?.datagrams[0],
        25,
    );
    defer server_reset_done.deinit(allocator);
    try std.testing.expect(server_reset_done == .dtls);
    try std.testing.expect(server_reset_done.dtls.data_channel != null);
    try std.testing.expect(
        server_session.nextDataChannelRetransmitDeadlineUs() == null,
    );
    try std.testing.expectEqual(
        @as(usize, 1),
        server_reset_done.dtls.data_channel.?.closed_streams.len,
    );
    try std.testing.expectEqual(
        @as(u16, 1),
        server_reset_done.dtls.data_channel.?.closed_streams[0],
    );
    try std.testing.expectEqual(
        @as(usize, 1),
        server_reset_done.dtls.data_channel.?.datagrams.len,
    );
    var client_reset_done = try client.handleDatagram(
        server_reset_done.dtls.data_channel.?.datagrams[0],
        26,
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
    try server_session.recordMetrics(&data_channel_metrics, "webrtc_dc_closed");
    try std.testing.expectEqual(
        @as(f64, 0),
        data_channel_metrics.value("webrtc_dc_closed_data_channel_channels").?,
    );
    try std.testing.expectEqual(
        @as(f64, 1),
        data_channel_metrics.value("webrtc_dc_closed_data_channel_established").?,
    );

    try server_session.close(server_session.resourceId(), 27);
}
