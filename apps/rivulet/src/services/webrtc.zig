const std = @import("std");
const rivulet_core = @import("rivulet-core");
const rivulet_net = @import("rivulet-net");
const rivulet_media = @import("rivulet-media");
const rivulet_config = @import("rivulet-config");
const rivulet_server = @import("rivulet-server");
const rivulet_crypto_transport = @import("rivulet-crypto-transport");
const rivulet_observability = @import("rivulet-observability");
const endpoints = @import("../endpoints.zig");

const stunEndpointFromAddress = endpoints.stunEndpointFromAddress;
const sdpEndpointFromStun = endpoints.sdpEndpointFromStun;
const addressFromStunEndpoint = endpoints.addressFromStunEndpoint;

pub const WebRtcSessionSlot = struct {
    in_use: bool = false,
    resource_id: rivulet_core.StableId = rivulet_core.StableId.zero,
    ufrag: [24]u8 = undefined,
    ufrag_len: usize = 0,
    password: [36]u8 = undefined,
    password_len: usize = 0,
    prng: std.Random.DefaultPrng = undefined,
};

pub const WebRtcRejectFactory = struct {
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

pub const WebRtcOfferHandler = struct {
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

pub const webrtc_subscriber_max_frames: usize = 128;
pub const webrtc_subscriber_max_bytes: usize = 16 * 1024 * 1024;
pub const webrtc_gop_cache_frames: usize = 128;
pub const webrtc_gop_cache_bytes: usize = 8 * 1024 * 1024;

pub const WebRtcSubscriber = struct {
    address: rivulet_net.Address,
    resource_id: rivulet_core.StableId,
    stream_id: rivulet_core.StableId,
    pipeline: *rivulet_media.Pipeline,
    bridge: rivulet_server.WebRtcSubscriberBridge,
};

pub const WebRtcRuntime = struct {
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

    pub fn init(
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

    pub fn deinit(self: *WebRtcRuntime) void {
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

    pub fn setTurnClient(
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

    pub fn syncTurnRelayCandidate(self: *WebRtcRuntime, now_us: u64) void {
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

    pub fn dispatchRelayedData(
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

pub fn publishWebRtcMetrics(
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
