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
const publishWebRtcMetrics = webrtc.publishWebRtcMetrics;
const webrtc_runtime_test_certificate_hex = test_support.webrtc_runtime_test_certificate_hex;
const webrtc_runtime_test_private_key_hex = test_support.webrtc_runtime_test_private_key_hex;
const webrtcRuntimeTestTransaction = test_support.webrtcRuntimeTestTransaction;
const buildWebRtcRuntimeTestBindingRequest = test_support.buildWebRtcRuntimeTestBindingRequest;

test "configured WebRTC runtime accepts WHIP offer and registers pending session" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var event_random = std.Random.DefaultPrng.init(7401);
    var events = rivulet_observability.EventBus.init(
        allocator,
        16,
        event_random.random(),
    );
    defer events.deinit();
    var registry_random = std.Random.DefaultPrng.init(7402);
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
        .stream_id = "webrtc-cli",
    };
    _ = try registry.createStream(.{ .key = stream_key }, 1);
    const stream_id = registry.streamByKey(&stream_key).?.id;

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
            .data_channel_enabled = true,
            .data_channel_sctp_port = 5001,
            .data_channel_max_message_size = 65_536,
            .data_channel_maximum_channels = 8,
            .data_channel_retransmission_timeout_ms = 250,
            .data_channel_maximum_retransmits = 3,
            .receive_batch_max = 4,
            .peer_timeout_ms = 1_000,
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
    const dummy_turn_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5455_524e, .low = 2 },
        .{},
    );
    var dummy_turn_random = std.Random.DefaultPrng.init(0x5455524e);
    var dummy_turn = try rivulet_server.TurnUdpClient.init(
        allocator,
        io,
        dummy_turn_socket,
        dummy_turn_random.random(),
        .{
            .server = .{
                .address = .{ .ipv4 = .{ 127, 0, 0, 1 } },
                .port = 3478,
            },
            .username = "user",
            .password = "pass",
        },
    );
    defer dummy_turn.deinit();
    dummy_turn.turn.state = .allocated;
    dummy_turn.turn.allocation = .{
        .relayed_address = .{
            .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
            .port = 49_152,
        },
        .additional_relayed_address = .{
            .address = .{ .ipv6 = .{
                0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
            } },
            .port = 49_153,
        },
        .lifetime_seconds = 600,
        .expires_at_us = 1_000_000_000,
    };
    try runtime.setTurnClient(&dummy_turn);
    try std.testing.expectEqual(@as(usize, 3), runtime.candidate_count);
    try std.testing.expectEqual(
        rivulet_crypto_transport.webrtc_sdp.CandidateType.relayed,
        runtime.candidates[1].type,
    );
    try std.testing.expectEqual(
        rivulet_crypto_transport.webrtc_sdp.CandidateType.relayed,
        runtime.candidates[2].type,
    );
    try std.testing.expect(runtime.handler.data_channel_enabled);
    try std.testing.expectEqual(@as(u16, 5001), runtime.handler.data_channel_sctp_port);
    try std.testing.expectEqual(
        @as(u32, 65_536),
        runtime.handler.data_channel_max_message_size,
    );
    try std.testing.expectEqual(@as(usize, 8), runtime.handler.data_channel_maximum_channels);
    try std.testing.expectEqual(
        @as(u64, 250),
        runtime.handler.data_channel_retransmission_timeout_ms,
    );
    try std.testing.expectEqual(@as(u8, 3), runtime.handler.data_channel_maximum_retransmits);

    const offer =
        "v=0\r\n" ++
        "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
        "s=WebRTC\r\n" ++
        "t=0 0\r\n" ++
        "a=ice-ufrag:remoteufrag\r\n" ++
        "a=ice-pwd:remoteicepassword\r\n" ++
        "a=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\n" ++
        "a=setup:actpass\r\n" ++
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=mid:0\r\n" ++
        "a=sendrecv\r\n" ++
        "a=rtcp-mux\r\n" ++
        "a=rtpmap:96 H264/90000\r\n";
    var result = try runtime.signaling.handleOffer(
        allocator,
        stream_id,
        .publish,
        offer,
        100,
    );
    defer result.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(
        u8,
        result.answer,
        "a=candidate:rivulet 1 udp 1000000 127.0.0.1 ",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        result.answer,
        " typ host generation 0\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        result.answer,
        "a=end-of-candidates\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        result.answer,
        "a=candidate:rivulet-relay 1 udp 500000 192.0.2.10 49152 typ relay generation 0\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        result.answer,
        "a=candidate:rivulet-relay-6 1 udp 400000 " ++
            "2001:0db8:0000:0000:0000:0000:0000:0010 49153 typ relay " ++
            "generation 0\r\n",
    ) != null);
    try std.testing.expectEqual(@as(usize, 1), runtime.listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 1), registry.sessionCount());
    try std.testing.expect(runtime.listener.hasResource(result.resource_id));
    try std.testing.expect(try runtime.listener.closeSession(result.resource_id, 200));
    try std.testing.expectEqual(@as(usize, 0), runtime.listener.pendingSessionCount());
    try std.testing.expectEqual(@as(usize, 0), registry.sessionCount());

    const browser_offer =
        "v=0\r\n" ++
        "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
        "s=WebRTC\r\n" ++
        "t=0 0\r\n" ++
        "m=video 9 UDP/TLS/RTP/SAVPF 96 97 102\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=ice-ufrag:remoteufrag\r\n" ++
        "a=ice-pwd:remoteicepassword\r\n" ++
        "a=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\n" ++
        "a=setup:actpass\r\n" ++
        "a=mid:0\r\n" ++
        "a=sendrecv\r\n" ++
        "a=rtcp-mux\r\n" ++
        "a=rtpmap:96 VP8/90000\r\n" ++
        "a=rtpmap:97 VP9/90000\r\n" ++
        "a=rtpmap:102 H264/90000\r\n" ++
        "a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1\r\n";
    var browser_result = try runtime.signaling.handleOffer(
        allocator,
        stream_id,
        .publish,
        browser_offer,
        250,
    );
    defer browser_result.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(
        u8,
        browser_result.answer,
        "m=video 9 UDP/TLS/RTP/SAVPF 102\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        browser_result.answer,
        "a=rtpmap:102 H264/90000\r\n",
    ) != null);
    try std.testing.expect(try runtime.listener.closeSession(
        browser_result.resource_id,
        275,
    ));

    const data_channel_offer =
        "v=0\r\n" ++
        "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
        "s=WebRTC DataChannel\r\n" ++
        "t=0 0\r\n" ++
        "a=ice-ufrag:remoteufrag\r\n" ++
        "a=ice-pwd:remoteicepassword\r\n" ++
        "a=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\n" ++
        "a=setup:actpass\r\n" ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=mid:data-0\r\n" ++
        "a=sctp-port:5000\r\n" ++
        "a=max-message-size:262144\r\n";
    var data_channel_result = try runtime.signaling.handleOffer(
        allocator,
        stream_id,
        .publish,
        data_channel_offer,
        300,
    );
    defer data_channel_result.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(
        u8,
        data_channel_result.answer,
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        data_channel_result.answer,
        "a=sctp-port:5001\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        data_channel_result.answer,
        "a=max-message-size:65536\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, data_channel_result.answer, "m=video") == null);
    var data_channel_answer = try rivulet_crypto_transport.webrtc_sdp.parseOffer(
        data_channel_result.answer,
        allocator,
    );
    defer data_channel_answer.deinit(allocator);
    var data_channel_socket = try rivulet_net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5752_5503, .low = 3 },
        .{},
    );
    defer data_channel_socket.close(io);
    const data_channel_username = try allocator.print(
        "{s}:remoteufrag",
        .{data_channel_answer.ice_ufrag},
    );
    defer allocator.free(data_channel_username);
    const data_channel_binding_wire = try buildWebRtcRuntimeTestBindingRequest(
        allocator,
        webrtcRuntimeTestTransaction(5),
        data_channel_username,
        data_channel_answer.ice_password,
        true,
    );
    defer allocator.free(data_channel_binding_wire);
    try data_channel_socket.send(
        io,
        runtime.listener.localAddress(),
        data_channel_binding_wire,
    );
    _ = try runtime.listener.receiveAndDispatch(
        3_000_000,
        3_000_000 * std.time.ns_per_us,
    );
    var data_channel_stun_response = try data_channel_socket.receive(
        io,
        allocator,
        65_535,
    );
    defer data_channel_stun_response.packet.release();
    const data_channel_session = runtime.listener.sessionForAddress(
        data_channel_socket.localAddress(),
    ) orelse return error.TestExpectedDataChannelSession;
    try std.testing.expect(data_channel_session.dataChannelNegotiated());
    try std.testing.expect(
        data_channel_session.dtlsTransport().?.dataChannelStats() != null,
    );
    var runtime_metrics = rivulet_observability.MetricRegistry.init(allocator);
    defer runtime_metrics.deinit();
    publishWebRtcMetrics(runtime, &runtime_metrics);
    try std.testing.expectEqual(
        @as(f64, 1),
        runtime_metrics.value("rivulet_webrtc_sessions").?,
    );
    try std.testing.expectEqual(
        @as(f64, 0),
        runtime_metrics.value(
            "rivulet_webrtc_data_channel_datagrams_received_total",
        ).?,
    );
    try std.testing.expect(
        runtime_metrics.value(
            "rivulet_webrtc_data_channel_datagrams_sent_total",
        ) != null,
    );
    try std.testing.expect(
        runtime_metrics.value(
            "rivulet_webrtc_data_channel_messages_received_total",
        ) != null,
    );
    try std.testing.expect(
        runtime_metrics.value(
            "rivulet_webrtc_data_channel_messages_dropped_total",
        ) != null,
    );
    try std.testing.expect(
        runtime_metrics.value(
            "rivulet_webrtc_data_channel_retransmissions_total",
        ) != null,
    );
    try std.testing.expect(try runtime.listener.closeSession(
        data_channel_result.resource_id,
        3_000_100,
    ));

    {
        const wildcard_runtime = try allocator.create(WebRtcRuntime);
        errdefer allocator.destroy(wildcard_runtime);
        try wildcard_runtime.init(
            allocator,
            io,
            &registry,
            .{},
            .{
                .enabled = true,
                .listen = "0.0.0.0:0",
                .candidate_address = "127.0.0.1",
                .candidate_port = 50_000,
                .maximum_sessions = 2,
                .certificate_der_hex = webrtc_runtime_test_certificate_hex,
                .private_key_hex = webrtc_runtime_test_private_key_hex,
            },
        );
        defer {
            wildcard_runtime.deinit();
            allocator.destroy(wildcard_runtime);
        }
        var wildcard_result = try wildcard_runtime.signaling.handleOffer(
            allocator,
            stream_id,
            .publish,
            offer,
            300,
        );
        defer wildcard_result.deinit(allocator);
        try std.testing.expect(std.mem.indexOf(
            u8,
            wildcard_result.answer,
            "a=candidate:rivulet 1 udp 1000000 127.0.0.1 50000 typ host generation 0\r\n",
        ) != null);
        try std.testing.expect(try wildcard_runtime.listener.closeSession(
            wildcard_result.resource_id,
            400,
        ));
    }
}
