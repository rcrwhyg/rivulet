const std = @import("std");
const rivulet_config = @import("rivulet-config");
const rivulet_net = @import("rivulet-net");
const rivulet_media = @import("rivulet-media");
const rivulet_server = @import("rivulet-server");
const rivulet_crypto_transport = @import("rivulet-crypto-transport");
const rivulet_observability = @import("rivulet-observability");
const webrtc = @import("../services/webrtc.zig");
const test_support = @import("webrtc_support.zig");

const WebRtcRuntime = webrtc.WebRtcRuntime;
const webrtc_gop_cache_frames = webrtc.webrtc_gop_cache_frames;
const webrtc_gop_cache_bytes = webrtc.webrtc_gop_cache_bytes;
const webrtc_runtime_test_certificate_hex = test_support.webrtc_runtime_test_certificate_hex;
const webrtc_runtime_test_private_key_hex = test_support.webrtc_runtime_test_private_key_hex;
const webrtcRuntimeTestSequence = test_support.webrtcRuntimeTestSequence;
const webrtcRuntimeTestDecodeFixed = test_support.webrtcRuntimeTestDecodeFixed;
const webrtcRuntimeTestTransaction = test_support.webrtcRuntimeTestTransaction;
const buildWebRtcRuntimeTestOffer = test_support.buildWebRtcRuntimeTestOffer;
const buildWebRtcRuntimeTestBindingRequest = test_support.buildWebRtcRuntimeTestBindingRequest;
const completeWebRtcRuntimeTestDtlsHandshake = test_support.completeWebRtcRuntimeTestDtlsHandshake;
const WebRtcRuntimeTestConsumer = test_support.WebRtcRuntimeTestConsumer;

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
