const std = @import("std");
const core = @import("rivulet-core");
const media = @import("rivulet-media");
const registry_mod = @import("registry.zig");
const session_mod = @import("webrtc_session.zig");
const crypto = @import("rivulet-crypto-transport");

pub const Error = core.Error || error{
    NotConsumer,
    AlreadySubscribed,
};

/// Bridges Rivulet media frames into a ready WHEP consumer session. Each frame
/// currently maps to one bounded RTP payload and is protected before entering
/// the adapter-owned outbound queue.
pub const WebRtcSubscriberBridge = struct {
    allocator: std.mem.Allocator,
    session: *session_mod.WebRtcRegistrySession,
    pipeline: *media.Pipeline,
    maximum_queued_frames: usize,
    maximum_queued_bytes: usize,
    consumer: media.Consumer = undefined,
    outgoing: std.ArrayListUnmanaged(crypto.webrtc_session.ProtectedFrame) = .empty,
    queued_bytes: usize = 0,
    frames_enqueued: u64 = 0,
    frames_rejected: u64 = 0,
    frames_discarded: u64 = 0,
    frames_before_keyframe: u64 = 0,
    source_restarts: u64 = 0,
    restart_frames_discarded: u64 = 0,
    awaiting_keyframe: bool = false,
    last_frame_sequence: ?u64 = null,
    session_terminated: bool = false,
    subscribed: bool = false,
    last_now_us: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        session: *session_mod.WebRtcRegistrySession,
        pipeline: *media.Pipeline,
        maximum_queued_frames: usize,
        maximum_queued_bytes: usize,
    ) Error!WebRtcSubscriberBridge {
        if (maximum_queued_frames == 0 or maximum_queued_frames > 16_384) {
            return error.InvalidArgument;
        }
        if (maximum_queued_bytes == 0 or maximum_queued_bytes > 256 * 1024 * 1024) {
            return error.InvalidArgument;
        }
        return .{
            .allocator = allocator,
            .session = session,
            .pipeline = pipeline,
            .maximum_queued_frames = maximum_queued_frames,
            .maximum_queued_bytes = maximum_queued_bytes,
        };
    }

    pub fn deinit(self: *WebRtcSubscriberBridge) void {
        if (self.subscribed) {
            self.pipeline.unsubscribe(&self.consumer) catch |err| switch (err) {
                else => std.debug.assert(false),
            };
            self.subscribed = false;
        }
        for (self.outgoing.items) |*frame| frame.deinit(self.allocator);
        self.outgoing.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn subscribe(self: *WebRtcSubscriberBridge) Error!void {
        if (self.subscribed) return error.AlreadySubscribed;
        if (self.session.role != .consumer) return error.NotConsumer;
        if (self.session.state != .ready) return error.InvalidState;
        self.consumer = .{
            .id = 1,
            .pointer = self,
            .vtable = &.{
                .acceptsTrack = acceptsTrack,
                .onFrame = onFrame,
            },
        };
        self.awaiting_keyframe = self.hasVideoTrack();
        try self.pipeline.subscribe(&self.consumer);
        self.subscribed = true;
    }

    pub fn replayCached(self: *WebRtcSubscriberBridge) Error!void {
        if (!self.subscribed) return error.InvalidState;
        try self.pipeline.replayToConsumer(&self.consumer);
    }

    pub fn queuedFrames(self: *const WebRtcSubscriberBridge) usize {
        return self.outgoing.items.len;
    }

    pub fn queuedBytes(self: *const WebRtcSubscriberBridge) usize {
        return self.queued_bytes;
    }

    pub fn terminated(self: *const WebRtcSubscriberBridge) bool {
        return self.session_terminated;
    }

    pub fn framesDiscarded(self: *const WebRtcSubscriberBridge) u64 {
        return self.frames_discarded;
    }

    pub fn framesBeforeKeyframe(self: *const WebRtcSubscriberBridge) u64 {
        return self.frames_before_keyframe;
    }

    pub fn sourceRestarts(self: *const WebRtcSubscriberBridge) u64 {
        return self.source_restarts;
    }

    pub fn restartFramesDiscarded(self: *const WebRtcSubscriberBridge) u64 {
        return self.restart_frames_discarded;
    }

    pub fn awaitingKeyframe(self: *const WebRtcSubscriberBridge) bool {
        return self.awaiting_keyframe;
    }

    pub fn takeRemoteKeyframeRequest(
        self: *WebRtcSubscriberBridge,
    ) ?crypto.webrtc_keyframe.Kind {
        return self.session.takeRemoteKeyframeRequest();
    }

    pub fn pollTimers(
        self: *WebRtcSubscriberBridge,
        now_us: u64,
    ) (crypto.webrtc_session.SessionError || session_mod.RegistryError)!crypto.webrtc_session.TimerOutcome {
        self.last_now_us = now_us;
        const outcome = try self.session.pollTimers(now_us);
        if (outcome.consent_expired or self.session.state != .ready) {
            self.invalidateSession();
        }
        return outcome;
    }

    pub fn popOutbound(self: *WebRtcSubscriberBridge) ?crypto.webrtc_session.ProtectedFrame {
        if (self.session_terminated) return null;
        if (self.session.state != .ready) {
            self.invalidateSession();
            return null;
        }
        if (self.outgoing.items.len == 0) return null;
        const frame = self.outgoing.orderedRemove(0);
        self.queued_bytes -= protectedBytes(frame);
        return frame;
    }

    fn invalidateSession(self: *WebRtcSubscriberBridge) void {
        if (self.session_terminated) return;
        if (self.subscribed) {
            self.pipeline.unsubscribe(&self.consumer) catch |err| switch (err) {
                else => std.debug.assert(false),
            };
            self.subscribed = false;
        }
        self.discardQueued();
        self.session_terminated = true;
    }

    fn discardQueued(self: *WebRtcSubscriberBridge) void {
        const discarded = self.outgoing.items.len;
        for (self.outgoing.items) |*frame| frame.deinit(self.allocator);
        self.outgoing.clearRetainingCapacity();
        self.queued_bytes = 0;
        self.frames_discarded += discarded;
    }

    fn acceptsTrack(pointer: *anyopaque, track: *const media.Track) bool {
        const self: *WebRtcSubscriberBridge = @ptrCast(@alignCast(pointer));
        if (!track.enabled) return false;
        return self.session.media.rtp.hasTrackBinding(track.id);
    }

    fn hasVideoTrack(self: *const WebRtcSubscriberBridge) bool {
        for (self.session.media.rtp.tracks) |track| {
            if (track.enabled and track.kind == .video) return true;
        }
        return false;
    }

    fn onFrame(pointer: *anyopaque, frame: *const media.Frame) core.Error!void {
        const self: *WebRtcSubscriberBridge = @ptrCast(@alignCast(pointer));
        if (self.session_terminated or self.session.state != .ready) {
            self.frames_rejected += 1;
            return error.OutOfCapacity;
        }
        if (self.last_frame_sequence) |last_sequence| {
            if (frame.sequence <= last_sequence) {
                self.source_restarts += 1;
                const discarded = self.outgoing.items.len;
                for (self.outgoing.items) |*queued_frame| queued_frame.deinit(self.allocator);
                self.outgoing.clearRetainingCapacity();
                self.queued_bytes = 0;
                self.restart_frames_discarded += discarded;
                self.awaiting_keyframe = self.hasVideoTrack();
            }
        }
        self.last_frame_sequence = frame.sequence;
        if (self.awaiting_keyframe) {
            if (!frame.flags.keyframe) {
                self.frames_before_keyframe += 1;
                return;
            }
            self.awaiting_keyframe = false;
        }
        if (self.outgoing.items.len >= self.maximum_queued_frames) {
            self.frames_rejected += 1;
            return error.OutOfCapacity;
        }
        const now_us = if (frame.wallclock_ns == 0)
            self.last_now_us
        else
            frame.wallclock_ns / std.time.ns_per_us;
        if (!self.session.canSendPaced(frame.bytes().len, now_us)) {
            self.frames_rejected += 1;
            return error.OutOfCapacity;
        }
        self.outgoing.ensureUnusedCapacity(self.allocator, 1) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
        };
        var protected = self.session.protectOutboundFramePackets(self.allocator, frame) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.frames_rejected += 1;
                return error.OutOfCapacity;
            },
        };
        const bytes = protectedBytes(protected);
        if (bytes > self.maximum_queued_bytes -| self.queued_bytes) {
            protected.deinit(self.allocator);
            self.frames_rejected += 1;
            return error.OutOfCapacity;
        }
        self.session.consumePaced(frame.bytes().len) catch {
            protected.deinit(self.allocator);
            self.frames_rejected += 1;
            return error.OutOfCapacity;
        };
        self.outgoing.appendAssumeCapacity(protected);
        self.queued_bytes += bytes;
        self.frames_enqueued += 1;
    }
};

fn protectedBytes(frame: crypto.webrtc_session.ProtectedFrame) usize {
    var total: usize = 0;
    for (frame.packets) |wire| total += wire.len;
    return total;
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

test "WebRTC subscriber bridge protects and queues media frames" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(6001);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(6002);
    var registry = registry_mod.Registry.init(allocator, 4, 4, 4, registry_random.random(), &events);
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "webrtc-playback",
    };
    const stream = try registry.createStream(.{ .key = stream_key }, 1);
    var producer = media.Pipeline.init(allocator, 4);
    defer producer.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]crypto.webrtc_rtp.Binding{
        .{
            .track_id = 1,
            .payload_type = 96,
            .clock_rate = 90_000,
            .codec = .h264,
            .remote_ssrc = 0x1234_5678,
        },
    };
    var exported = try crypto.webrtc_dtls_srtp.createExportedKeyingMaterial(
        allocator,
        .aes_128_gcm,
    );
    defer exported.deinit(allocator);
    for (exported.bytes, 0..) |*byte, index| byte.* = @truncate(index +% 1);
    var random = std.Random.DefaultPrng.init(6003);
    var session = try session_mod.WebRtcRegistrySession.init(
        allocator,
        random.random(),
        &registry,
        .{
            .stream_id = stream.id,
            .media = .{
                .role = .play,
                .signaling = .{
                    .local_ice_ufrag = "localufrag",
                    .local_ice_password = "localicepassword",
                    .local_fingerprint = fingerprint(0x10),
                    .session_name = "Rivulet WHEP",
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
            },
        },
    );
    defer session.deinit();
    var answer = try session.handleOffer(allocator, offer_sdp, 2);
    defer answer.deinit(allocator);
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
    var binding = try session.handleBindingRequest(request, .{
        .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .port = 50_000,
    }, 3);
    defer binding.deinit(allocator);
    try std.testing.expectEqual(session_mod.State.ready, session.state);

    var bridge = try WebRtcSubscriberBridge.init(allocator, &session, &producer, 4, 8_192);
    defer bridge.deinit();
    try bridge.subscribe();
    try std.testing.expect(bridge.awaitingKeyframe());
    var payload = try @import("rivulet-net").Packet.allocate(allocator, 5);
    defer payload.release();
    @memcpy(payload.bytes(), "media");
    var frame: media.Frame = .{
        .track_id = 1,
        .sequence = 1,
        .presentation = .{ .ticks = 45_000, .clock_rate = 90_000 },
        .duration_ticks = 3_000,
        .wallclock_ns = 1,
        .flags = .{ .ends_access_unit = true },
        .payload = payload,
    };
    try producer.publish(&frame, &tracks);
    try std.testing.expectEqual(@as(usize, 0), bridge.queuedFrames());
    try std.testing.expectEqual(@as(u64, 1), bridge.framesBeforeKeyframe());
    try std.testing.expect(bridge.awaitingKeyframe());
    frame.sequence = 2;
    frame.flags.keyframe = true;
    try producer.publish(&frame, &tracks);
    try std.testing.expectEqual(@as(usize, 1), bridge.queuedFrames());
    try std.testing.expect(!bridge.awaitingKeyframe());

    var outbound = bridge.popOutbound().?;
    defer outbound.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), outbound.packets.len);
    const wire = outbound.packets[0];
    var peer_receive = try crypto.webrtc_srtp.SrtpRtpContext.init(
        allocator,
        session.media.sessionKeys().?.srtp_send,
    );
    defer peer_receive.deinit();
    const plain = try peer_receive.unprotectRtpDatagram(allocator, wire);
    defer allocator.free(plain);
    const packet = try @import("rivulet-protocols").rtsp.rtp.parse(plain);
    try std.testing.expectEqual(@as(u16, 0), packet.sequence);
    try std.testing.expectEqual(@as(u32, 45_000), packet.timestamp);
    try std.testing.expectEqualStrings("media", packet.payload);
    try std.testing.expectEqual(@as(usize, 0), bridge.queuedBytes());
    session.media.bandwidth_controller.tokens = 0;
    var blocked_frame = frame;
    blocked_frame.sequence = 3;
    blocked_frame.presentation.ticks = 90_000;
    try std.testing.expectError(error.OutOfCapacity, producer.publish(&blocked_frame, &tracks));
    try std.testing.expectEqual(@as(u64, 1), bridge.frames_rejected);
    session.media.bandwidth_controller.tokens = 1_000_000;
    blocked_frame.sequence = 4;
    blocked_frame.wallclock_ns = 2 * std.time.ns_per_s;
    try producer.publish(&blocked_frame, &tracks);
    try std.testing.expectEqual(@as(usize, 1), bridge.queuedFrames());

    const expired = try bridge.pollTimers(30_000_000);
    try std.testing.expect(expired.consent_expired);
    try std.testing.expect(bridge.terminated());
    try std.testing.expectEqual(@as(usize, 0), bridge.queuedFrames());
    try std.testing.expectEqual(@as(usize, 0), bridge.queuedBytes());
    try std.testing.expectEqual(@as(u64, 1), bridge.framesDiscarded());
    try std.testing.expect(bridge.popOutbound() == null);
    try std.testing.expectEqual(session_mod.State.failed, session.state);
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());
    try session.close(session.resourceId(), 4);
}

test "WebRTC subscriber bridge replays cached GOP and gates source restarts" {
    const allocator = std.testing.allocator;
    var event_random = std.Random.DefaultPrng.init(6101);
    var events = @import("rivulet-observability").EventBus.init(allocator, 32, event_random.random());
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(6102);
    var registry = registry_mod.Registry.init(allocator, 4, 4, 4, registry_random.random(), &events);
    defer registry.deinit();
    const stream_key = media.StreamKey{
        .tenant = "acme",
        .namespace = "live",
        .stream_id = "webrtc-gop-replay",
    };
    const stream = try registry.createStream(.{ .key = stream_key }, 1);
    var producer = media.Pipeline.initCachedBounded(allocator, 4, 8, 4_096);
    defer producer.deinit();
    const tracks = [_]media.Track{
        media.Track.init(1, .video, .h264, .rtp_h264, 90_000),
    };
    const bindings = [_]crypto.webrtc_rtp.Binding{
        .{
            .track_id = 1,
            .payload_type = 96,
            .clock_rate = 90_000,
            .codec = .h264,
            .remote_ssrc = 0x1234_5678,
        },
    };
    var exported = try crypto.webrtc_dtls_srtp.createExportedKeyingMaterial(
        allocator,
        .aes_128_gcm,
    );
    defer exported.deinit(allocator);
    for (exported.bytes, 0..) |*byte, index| byte.* = @truncate(index +% 0x21);
    var random = std.Random.DefaultPrng.init(6103);
    var session = try session_mod.WebRtcRegistrySession.init(
        allocator,
        random.random(),
        &registry,
        .{
            .stream_id = stream.id,
            .media = .{
                .role = .play,
                .signaling = .{
                    .local_ice_ufrag = "localufrag",
                    .local_ice_password = "localicepassword",
                    .local_fingerprint = fingerprint(0x30),
                    .session_name = "Rivulet WHEP GOP",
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
            },
        },
    );
    defer session.deinit();
    var answer = try session.handleOffer(allocator, offer_sdp, 2);
    defer answer.deinit(allocator);
    var builder = try crypto.webrtc_stun.Builder.init(
        allocator,
        .request,
        .binding,
        testTransaction(2),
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
    var binding = try session.handleBindingRequest(request, .{
        .address = .{ .ipv4 = .{ 192, 0, 2, 11 } },
        .port = 50_001,
    }, 3);
    defer binding.deinit(allocator);
    try std.testing.expectEqual(session_mod.State.ready, session.state);

    var key_payload = try @import("rivulet-net").Packet.allocate(allocator, 3);
    defer key_payload.release();
    const key_bytes = [_]u8{ 0x65, 0xaa, 0xbb };
    @memcpy(key_payload.bytes(), &key_bytes);
    const key_frame: media.Frame = .{
        .track_id = 1,
        .sequence = 1,
        .presentation = .{ .ticks = 90_000, .clock_rate = 90_000 },
        .duration_ticks = 3_000,
        .wallclock_ns = 1_000,
        .flags = .{ .keyframe = true, .ends_access_unit = true },
        .payload = key_payload,
    };
    try producer.publish(&key_frame, &tracks);
    var p_payload = try @import("rivulet-net").Packet.allocate(allocator, 3);
    defer p_payload.release();
    const p_bytes = [_]u8{ 0x41, 0xaa, 0xbb };
    @memcpy(p_payload.bytes(), &p_bytes);
    const p_frame: media.Frame = .{
        .track_id = 1,
        .sequence = 2,
        .presentation = .{ .ticks = 93_000, .clock_rate = 90_000 },
        .duration_ticks = 3_000,
        .wallclock_ns = 34_000,
        .flags = .{ .ends_access_unit = true },
        .payload = p_payload,
    };
    try producer.publish(&p_frame, &tracks);
    try std.testing.expectEqual(@as(usize, 2), producer.cachedFrameCount());

    var bridge = try WebRtcSubscriberBridge.init(allocator, &session, &producer, 8, 65_536);
    defer bridge.deinit();
    try bridge.subscribe();
    try std.testing.expect(bridge.awaitingKeyframe());
    try std.testing.expectEqual(@as(usize, 0), bridge.queuedFrames());
    try bridge.replayCached();
    try std.testing.expect(!bridge.awaitingKeyframe());
    try std.testing.expectEqual(@as(usize, 2), bridge.queuedFrames());

    var peer_receive = try crypto.webrtc_srtp.SrtpRtpContext.init(
        allocator,
        session.media.sessionKeys().?.srtp_send,
    );
    defer peer_receive.deinit();
    var first = bridge.popOutbound().?;
    defer first.deinit(allocator);
    var second = bridge.popOutbound().?;
    defer second.deinit(allocator);
    const plain_first = try peer_receive.unprotectRtpDatagram(
        allocator,
        first.packets[0],
    );
    defer allocator.free(plain_first);
    const parsed_first = try @import("rivulet-protocols").rtsp.rtp.parse(plain_first);
    try std.testing.expectEqual(@as(u16, 0), parsed_first.sequence);
    try std.testing.expectEqual(@as(u32, 90_000), parsed_first.timestamp);
    try std.testing.expectEqualSlices(u8, &.{ 0x65, 0xaa, 0xbb }, parsed_first.payload);
    const plain_second = try peer_receive.unprotectRtpDatagram(
        allocator,
        second.packets[0],
    );
    defer allocator.free(plain_second);
    const parsed_second = try @import("rivulet-protocols").rtsp.rtp.parse(plain_second);
    try std.testing.expectEqual(@as(u16, 1), parsed_second.sequence);
    try std.testing.expectEqual(@as(u32, 93_000), parsed_second.timestamp);
    try std.testing.expectEqualSlices(u8, &.{ 0x41, 0xaa, 0xbb }, parsed_second.payload);

    var live_p_frame = p_frame;
    live_p_frame.sequence = 3;
    live_p_frame.presentation.ticks = 96_000;
    live_p_frame.wallclock_ns = 67_000;
    try producer.publish(&live_p_frame, &tracks);
    try std.testing.expectEqual(@as(usize, 1), bridge.queuedFrames());

    var restart_p_frame = p_frame;
    restart_p_frame.sequence = 1;
    restart_p_frame.presentation.ticks = 90_000;
    restart_p_frame.wallclock_ns = 100_000;
    try producer.publish(&restart_p_frame, &tracks);
    try std.testing.expectEqual(@as(usize, 0), bridge.queuedFrames());
    try std.testing.expectEqual(@as(u64, 1), bridge.sourceRestarts());
    try std.testing.expectEqual(@as(u64, 1), bridge.restartFramesDiscarded());
    try std.testing.expectEqual(@as(u64, 1), bridge.framesBeforeKeyframe());
    try std.testing.expect(bridge.awaitingKeyframe());

    var restart_key_frame = key_frame;
    restart_key_frame.sequence = 2;
    restart_key_frame.presentation.ticks = 120_000;
    restart_key_frame.wallclock_ns = 133_000;
    try producer.publish(&restart_key_frame, &tracks);
    try std.testing.expectEqual(@as(usize, 1), bridge.queuedFrames());
    try std.testing.expect(!bridge.awaitingKeyframe());
    try session.close(session.resourceId(), 4);
}
