const std = @import("std");
const rivulet_config = @import("rivulet-config");
const rivulet_net = @import("rivulet-net");
const rivulet_media = @import("rivulet-media");
const rivulet_server = @import("rivulet-server");
const rivulet_crypto_transport = @import("rivulet-crypto-transport");
const rivulet_observability = @import("rivulet-observability");
const endpoints = @import("../endpoints.zig");
const turn = @import("../services/turn.zig");
const webrtc = @import("../services/webrtc.zig");
const test_support = @import("webrtc_support.zig");

const webrtc_stun = rivulet_crypto_transport.webrtc_stun;
const TurnRuntime = turn.TurnRuntime;
const WebRtcRuntime = webrtc.WebRtcRuntime;
const TurnLoopbackServer = test_support.TurnLoopbackServer;
const pumpTurnLoopback = test_support.pumpTurnLoopback;
const webrtc_runtime_test_certificate_hex = test_support.webrtc_runtime_test_certificate_hex;
const webrtc_runtime_test_private_key_hex = test_support.webrtc_runtime_test_private_key_hex;
const webrtcRuntimeTestSequence = test_support.webrtcRuntimeTestSequence;
const webrtcRuntimeTestTransaction = test_support.webrtcRuntimeTestTransaction;
const webrtcRuntimeTestDecodeFixed = test_support.webrtcRuntimeTestDecodeFixed;
const buildWebRtcRuntimeTestOffer = test_support.buildWebRtcRuntimeTestOffer;
const buildWebRtcRuntimeTestBindingRequest = test_support.buildWebRtcRuntimeTestBindingRequest;
const WebRtcRuntimeTestConsumer = test_support.WebRtcRuntimeTestConsumer;
const sdpAddressFromStun = endpoints.sdpAddressFromStun;
const addressFromStunEndpoint = endpoints.addressFromStunEndpoint;
const stunEndpointFromAddress = endpoints.stunEndpointFromAddress;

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
