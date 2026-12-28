const std = @import("std");
const sdp = @import("rivulet_sdp");

fn sampleFingerprint() sdp.Fingerprint {
    var bytes: [sdp.sha256_fingerprint_length]u8 = undefined;
    for (&bytes, 0..) |*byte, index| byte.* = @intCast(index);
    return .{ .bytes = bytes };
}

const fingerprint_line =
    "a=fingerprint:sha-256 " ++
    "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:" ++
    "10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\n";

const expected_fingerprint_text =
    "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:" ++
    "10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F";

const offer_sdp = "v=0\r\n" ++
    "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
    "s=Rivulet Offer\r\n" ++
    "t=0 0\r\n" ++
    "a=ice-ufrag:remote-ufrag\r\n" ++
    "a=ice-pwd:remote-ice-password\r\n" ++
    fingerprint_line ++
    "a=setup:actpass\r\n" ++
    "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
    "c=IN IP4 0.0.0.0\r\n" ++
    "a=mid:video-0\r\n" ++
    "a=sendonly\r\n" ++
    "a=rtpmap:96 H264/90000\r\n" ++
    "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n" ++
    "a=extmap:2/sendonly urn:ietf:params:rtp-hdrext:abs-send-time\r\n" ++
    "a=rtcp-mux\r\n" ++
    "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n" ++
    "c=IN IP4 0.0.0.0\r\n" ++
    "a=mid:audio-0\r\n" ++
    "a=sendonly\r\n" ++
    "a=rtcp-mux\r\n" ++
    "a=rtpmap:111 opus/48000/2";

const browser_offer = "v=0\r\n" ++
    "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
    "s=Rivulet Browser Offer\r\n" ++
    "t=0 0\r\n" ++
    "a=ice-ufrag:remote-ufrag\r\n" ++
    "a=ice-pwd:remote-ice-password\r\n" ++
    fingerprint_line ++
    "a=setup:actpass\r\n" ++
    "m=video 9 UDP/TLS/RTP/SAVPF 96 97 98\r\n" ++
    "c=IN IP4 0.0.0.0\r\n" ++
    "a=mid:video-0\r\n" ++
    "a=sendonly\r\n" ++
    "a=rtcp-mux\r\n" ++
    "a=rtpmap:96 VP8/90000\r\n" ++
    "a=rtpmap:97 VP9/90000\r\n" ++
    "a=rtpmap:98 H264/90000\r\n" ++
    "a=fmtp:98 level-asymmetry-allowed=1;packetization-mode=1\r\n" ++
    "a=rtcp-fb:98 nack\r\n";

const data_channel_offer = "v=0\r\n" ++
    "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
    "s=Rivulet DataChannel Offer\r\n" ++
    "t=0 0\r\n" ++
    "a=group:BUNDLE data-0\r\n" ++
    "a=ice-ufrag:remote-ufrag\r\n" ++
    "a=ice-pwd:remote-ice-password\r\n" ++
    fingerprint_line ++
    "a=setup:actpass\r\n" ++
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
    "c=IN IP4 0.0.0.0\r\n" ++
    "a=mid:data-0\r\n" ++
    "a=sctp-port:5000\r\n" ++
    "a=max-message-size:262144\r\n";

const rtsp_media = [_]sdp.rtsp.MediaDescription{
    .{
        .kind = .video,
        .port = 0,
        .payload_type = 96,
        .control = "streamid=0",
        .rtp_map = .{
            .payload_type = 96,
            .codec = "H264",
            .clock_rate = 90_000,
        },
    },
    .{
        .kind = .audio,
        .port = 0,
        .payload_type = 97,
        .control = "streamid=1",
        .rtp_map = .{
            .payload_type = 97,
            .codec = "MPEG4-GENERIC",
            .clock_rate = 48_000,
            .encoding_parameters = "2",
        },
    },
};

const rtsp_wire =
    "v=0\r\n" ++
    "o=- rivulet-1 1 IN IP4 127.0.0.1\r\n" ++
    "s=Rivulet\r\n" ++
    "t=0 0\r\n" ++
    "m=video 0 RTP/AVP 96\r\n" ++
    "c=IN IP4 0.0.0.0\r\n" ++
    "a=control:streamid=0\r\n" ++
    "a=rtpmap:96 H264/90000\r\n" ++
    "a=recvonly\r\n" ++
    "m=audio 0 RTP/AVP 97\r\n" ++
    "c=IN IP4 0.0.0.0\r\n" ++
    "a=control:streamid=1\r\n" ++
    "a=rtpmap:97 MPEG4-GENERIC/48000/2\r\n" ++
    "a=recvonly\r\n";

test "rivulet_sdp shared address and endpoint helpers compare values" {
    const ipv4: sdp.Address = .{ .ipv4 = .{ 127, 0, 0, 1 } };
    const ipv4_same: sdp.Address = .{ .ipv4 = .{ 127, 0, 0, 1 } };
    const ipv6: sdp.Address = .{ .ipv6 = @splat(0) };
    try std.testing.expectEqual(sdp.AddressFamily.ipv4, ipv4.family());
    try std.testing.expectEqual(@as(usize, 4), ipv4.byteLength());
    try std.testing.expect(ipv4.eql(ipv4_same));
    try std.testing.expect(!ipv4.eql(ipv6));
    try std.testing.expectEqual(sdp.AddressFamily.ipv6, ipv6.family());
    try std.testing.expectEqual(@as(usize, 16), ipv6.byteLength());
    const left: sdp.Endpoint = .{ .address = ipv4, .port = 5000 };
    const right: sdp.Endpoint = .{ .address = ipv4_same, .port = 5000 };
    try std.testing.expect(left.eql(right));
}

test "rivulet_sdp formats and compares SHA-256 fingerprints" {
    const fingerprint = sampleFingerprint();
    const text = try fingerprint.format(std.testing.allocator);
    defer std.testing.allocator.free(text);
    try std.testing.expectEqual(sdp.fingerprint_text_length, text.len);
    try std.testing.expectEqualStrings(expected_fingerprint_text, text);
    try std.testing.expect(fingerprint.eql(sampleFingerprint()));
}

test "rivulet_sdp parses constrained WHIP offer" {
    var remote = try sdp.webrtc.parseOffer(offer_sdp, std.testing.allocator);
    defer remote.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("remote-ufrag", remote.ice_ufrag);
    try std.testing.expectEqualStrings(
        "remote-ice-password",
        remote.ice_password,
    );
    try std.testing.expectEqual(sdp.SetupRole.actpass, remote.setup);
    try std.testing.expectEqual(@as(usize, 2), remote.tracks.len);
    try std.testing.expectEqualStrings("video-0", remote.tracks[0].mid);
    try std.testing.expectEqualStrings("H264", remote.tracks[0].codec);
    try std.testing.expectEqual(@as(u32, 90_000), remote.tracks[0].clock_rate);
    try std.testing.expectEqual(@as(usize, 2), remote.tracks[0].extensions.len);
    try std.testing.expectEqual(@as(u8, 1), remote.tracks[0].extensions[0].id);
    try std.testing.expectEqualStrings(
        "urn:ietf:params:rtp-hdrext:sdes:mid",
        remote.tracks[0].extensions[0].uri,
    );
    try std.testing.expectEqual(
        sdp.Direction.sendonly,
        remote.tracks[0].extensions[1].direction.?,
    );
    try std.testing.expectEqualStrings("audio-0", remote.tracks[1].mid);
    try std.testing.expectEqual(@as(?u16, 2), remote.tracks[1].channels);
    try std.testing.expectEqual(sampleFingerprint().bytes, remote.fingerprint.bytes);
}

test "rivulet_sdp selects configured codec from browser payload list" {
    const allocator = std.testing.allocator;
    var default_selected = try sdp.webrtc.parseOffer(browser_offer, allocator);
    defer default_selected.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 96), default_selected.tracks[0].payload_type);
    try std.testing.expectEqualStrings("VP8", default_selected.tracks[0].codec);

    var selected = try sdp.webrtc.parseOfferWithPreference(
        browser_offer,
        allocator,
        .{ .payload_type = 98, .codec = "h264" },
    );
    defer selected.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), selected.tracks.len);
    try std.testing.expectEqual(@as(u8, 98), selected.tracks[0].payload_type);
    try std.testing.expectEqualStrings("H264", selected.tracks[0].codec);

    const answer = try sdp.webrtc.buildAnswer(allocator, &selected, .{
        .local_ice_ufrag = "local-ufrag",
        .local_ice_password = "local-ice-password",
        .local_fingerprint = sampleFingerprint(),
        .session_id = "1234567890",
        .role = .publish,
    });
    defer allocator.free(answer);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "m=video 9 UDP/TLS/RTP/SAVPF 98\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "a=rtpmap:98 H264/90000\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "a=fmtp:98 level-asymmetry-allowed=1;packetization-mode=1\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, answer, "VP8") == null);
    try std.testing.expectError(
        error.UnsupportedCodec,
        sdp.webrtc.parseOfferWithPreference(
            browser_offer,
            allocator,
            .{ .payload_type = 99, .codec = "h264" },
        ),
    );
}

test "rivulet_sdp accepts browser-style media-level ICE and DTLS attributes" {
    const allocator = std.testing.allocator;
    const media_offer = "v=0\r\n" ++
        "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
        "s=Rivulet Media Attributes\r\n" ++
        "t=0 0\r\n" ++
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=ice-ufrag:media-ufrag\r\n" ++
        "a=ice-pwd:media-ice-password\r\n" ++
        fingerprint_line ++
        "a=setup:actpass\r\n" ++
        "a=mid:video-0\r\n" ++
        "a=sendonly\r\n" ++
        "a=rtcp-mux\r\n" ++
        "a=rtpmap:96 H264/90000\r\n" ++
        "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=ice-ufrag:media-ufrag\r\n" ++
        "a=ice-pwd:media-ice-password\r\n" ++
        fingerprint_line ++
        "a=setup:actpass\r\n" ++
        "a=mid:audio-0\r\n" ++
        "a=sendonly\r\n" ++
        "a=rtcp-mux\r\n" ++
        "a=rtpmap:111 opus/48000/2\r\n";

    var remote = try sdp.webrtc.parseOffer(media_offer, allocator);
    defer remote.deinit(allocator);
    try std.testing.expectEqualStrings("media-ufrag", remote.ice_ufrag);
    try std.testing.expectEqualStrings("media-ice-password", remote.ice_password);
    try std.testing.expectEqual(sdp.SetupRole.actpass, remote.setup);
    try std.testing.expectEqual(sampleFingerprint().bytes, remote.fingerprint.bytes);
    try std.testing.expectEqual(@as(usize, 2), remote.tracks.len);

    const same_session_value = try std.mem.replaceOwned(
        u8,
        allocator,
        offer_sdp,
        "a=mid:video-0\r\n",
        "a=ice-ufrag:remote-ufrag\r\na=mid:video-0\r\n",
    );
    defer allocator.free(same_session_value);
    var merged = try sdp.webrtc.parseOffer(same_session_value, allocator);
    defer merged.deinit(allocator);
    try std.testing.expectEqualStrings("remote-ufrag", merged.ice_ufrag);

    const conflict_offer = "v=0\r\n" ++
        "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
        "s=Rivulet Conflicting Attributes\r\n" ++
        "t=0 0\r\n" ++
        "a=ice-ufrag:session-ufrag\r\n" ++
        "a=ice-pwd:session-ice-password\r\n" ++
        fingerprint_line ++
        "a=setup:actpass\r\n" ++
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=ice-ufrag:media-ufrag\r\n" ++
        "a=mid:video-0\r\n" ++
        "a=sendonly\r\n" ++
        "a=rtcp-mux\r\n" ++
        "a=rtpmap:96 H264/90000\r\n";
    try std.testing.expectError(
        error.ProtocolViolation,
        sdp.webrtc.parseOffer(conflict_offer, allocator),
    );
}

test "rivulet_sdp builds WHIP and WHEP answers with candidates" {
    const allocator = std.testing.allocator;
    var remote = try sdp.webrtc.parseOffer(offer_sdp, allocator);
    defer remote.deinit(allocator);
    const candidates = [_]sdp.Candidate{.{
        .foundation = "rivulet",
        .priority = 1_000,
        .endpoint = .{
            .address = .{ .ipv4 = .{ 127, 0, 0, 1 } },
            .port = 50_000,
        },
        .type = .host,
    }};
    const answer = try sdp.webrtc.buildAnswer(allocator, &remote, .{
        .local_ice_ufrag = "local-ufrag",
        .local_ice_password = "local-ice-password",
        .local_fingerprint = sampleFingerprint(),
        .session_id = "1234567890",
        .candidates = &candidates,
        .role = .publish,
    });
    defer allocator.free(answer);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "a=ice-ufrag:local-ufrag\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, answer, "a=recvonly\r\n") != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "a=extmap:2/sendonly urn:ietf:params:rtp-hdrext:abs-send-time\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "a=candidate:rivulet 1 udp 1000 127.0.0.1 50000 typ host " ++
            "generation 0\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, answer, "a=end-of-candidates\r\n") != null);

    const play_answer = try sdp.webrtc.buildAnswer(allocator, &remote, .{
        .local_ice_ufrag = "local-ufrag",
        .local_ice_password = "local-ice-password",
        .local_fingerprint = sampleFingerprint(),
        .session_id = "1234567890",
        .role = .play,
    });
    defer allocator.free(play_answer);
    try std.testing.expect(std.mem.indexOf(u8, play_answer, "a=sendonly\r\n") != null);
}

test "rivulet_sdp rejects unsupported m-lines with port zero in offer order" {
    const allocator = std.testing.allocator;
    const partial_offer = "v=0\r\n" ++
        "o=- 123 2 IN IP4 127.0.0.1\r\n" ++
        "s=Rivulet Partial Offer\r\n" ++
        "t=0 0\r\n" ++
        "a=ice-ufrag:remote-ufrag\r\n" ++
        "a=ice-pwd:remote-ice-password\r\n" ++
        "a=ice-options:trickle ice2\r\n" ++
        fingerprint_line ++
        "a=setup:actpass\r\n" ++
        "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=mid:audio-0\r\n" ++
        "a=sendonly\r\n" ++
        "a=rtcp-mux\r\n" ++
        "a=rtpmap:111 opus/48000/2\r\n" ++
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=mid:video-0\r\n" ++
        "a=sendonly\r\n" ++
        "a=rtcp-mux\r\n" ++
        "a=rtpmap:96 H264/90000\r\n" ++
        "m=video 9 UDP/TLS/RTP/SAVPF 97\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=mid:video-1\r\n" ++
        "a=sendonly\r\n" ++
        "a=rtcp-mux\r\n" ++
        "a=rtpmap:97 VP8/90000\r\n";

    try std.testing.expectError(
        error.UnsupportedCodec,
        sdp.webrtc.parseOfferWithPreference(
            partial_offer,
            allocator,
            .{ .codec = "h264", .kind = .video },
        ),
    );

    var remote = try sdp.webrtc.parseOfferWithOptions(partial_offer, allocator, .{
        .codec_preference = .{ .codec = "h264", .kind = .video },
        .allow_partial_media = true,
        .maximum_media_tracks = 1,
    });
    defer remote.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), remote.tracks.len);
    try std.testing.expectEqualStrings("video-0", remote.tracks[0].mid);
    try std.testing.expectEqual(@as(usize, 2), remote.rejected_media.len);
    try std.testing.expectEqual(@as(usize, 3), remote.sections.len);
    try std.testing.expect(remote.trickle_ice);

    const answer = try sdp.webrtc.buildAnswer(allocator, &remote, .{
        .local_ice_ufrag = "local-ufrag",
        .local_ice_password = "local-ice-password",
        .local_fingerprint = sampleFingerprint(),
        .session_id = "1234567890",
        .role = .play,
    });
    defer allocator.free(answer);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "a=group:BUNDLE video-0\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, answer, "a=ice-lite\r\n") != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "a=ice-options:trickle\r\n",
    ) != null);
    const audio_index = std.mem.indexOf(
        u8,
        answer,
        "m=audio 0 UDP/TLS/RTP/SAVPF 111\r\n",
    ).?;
    const accepted_video_index = std.mem.indexOf(
        u8,
        answer,
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n",
    ).?;
    const rejected_video_index = std.mem.indexOf(
        u8,
        answer,
        "m=video 0 UDP/TLS/RTP/SAVPF 97\r\n",
    ).?;
    try std.testing.expect(audio_index < accepted_video_index);
    try std.testing.expect(accepted_video_index < rejected_video_index);
    const audio_end = std.mem.indexOfPos(
        u8,
        answer,
        audio_index + 1,
        "m=video ",
    ).?;
    const rejected_block = answer[audio_index..audio_end];
    try std.testing.expect(std.mem.indexOf(u8, rejected_block, "a=rtpmap") == null);
    try std.testing.expect(std.mem.indexOf(u8, rejected_block, "a=ice-ufrag") == null);
    try std.testing.expect(std.mem.indexOf(u8, answer, "a=rtpmap:96 H264/90000\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, answer, "a=rtpmap:111") == null);
    try std.testing.expect(std.mem.indexOf(u8, answer, "a=rtpmap:97") == null);
}

test "rivulet_sdp validates trickle ICE fragments and rejects restart" {
    const allocator = std.testing.allocator;
    const fragment = "a=group:BUNDLE video-0\r\n" ++
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
        "a=mid:video-0\r\n" ++
        "a=ice-ufrag:remote-ufrag\r\n" ++
        "a=ice-pwd:remote-ice-password\r\n" ++
        "a=candidate:842163049 1 udp 1677729535 192.0.2.1 50000 typ srflx " ++
        "generation 0 ufrag remote-ufrag network-id 1\r\n" ++
        "a=candidate:123 1 tcp 2122260223 host.local 9 typ host " ++
        "tcptype active generation 0\r\n" ++
        "a=end-of-candidates\r\n";
    try sdp.webrtc.validateTrickleIceFragment(
        fragment,
        "remote-ufrag",
        "remote-ice-password",
    );

    const restart = try std.mem.replaceOwned(
        u8,
        allocator,
        fragment,
        "a=ice-ufrag:remote-ufrag",
        "a=ice-ufrag:replacement-ufrag",
    );
    defer allocator.free(restart);
    try std.testing.expectError(
        error.IceRestartUnsupported,
        sdp.webrtc.validateTrickleIceFragment(
            restart,
            "remote-ufrag",
            "remote-ice-password",
        ),
    );

    try std.testing.expectError(
        error.InvalidTrickleFragment,
        sdp.webrtc.validateTrickleIceFragment(
            "a=group:BUNDLE video-0\r\n" ++
                "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
                "a=mid:video-0\r\n" ++
                "a=candidate:broken\r\n",
            "remote-ufrag",
            "remote-ice-password",
        ),
    );
    try std.testing.expectError(
        error.InvalidTrickleFragment,
        sdp.webrtc.validateTrickleIceFragment(
            "a=group:BUNDLE other\r\n" ++
                "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n" ++
                "a=mid:video-0\r\n" ++
                "a=end-of-candidates\r\n",
            "remote-ufrag",
            "remote-ice-password",
        ),
    );
    try std.testing.expectError(
        error.InvalidTrickleFragment,
        sdp.webrtc.validateTrickleIceFragment("", "remote-ufrag", "remote-ice-password"),
    );

    const oversized = try allocator.alloc(u8, sdp.max_trickle_fragment_bytes + 1);
    defer allocator.free(oversized);
    @memset(oversized, 'a');
    try std.testing.expectError(
        error.InvalidTrickleFragment,
        sdp.webrtc.validateTrickleIceFragment(
            oversized,
            "remote-ufrag",
            "remote-ice-password",
        ),
    );
}

test "rivulet_sdp renders IPv6 candidates as eight hextets" {
    const allocator = std.testing.allocator;
    var remote = try sdp.webrtc.parseOffer(offer_sdp, allocator);
    defer remote.deinit(allocator);
    const candidates = [_]sdp.Candidate{.{
        .foundation = "rivulet-relay-6",
        .priority = 400_000,
        .endpoint = .{
            .address = .{ .ipv6 = .{
                0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
            } },
            .port = 49_153,
        },
        .type = .relayed,
    }};
    const answer = try sdp.webrtc.buildAnswer(allocator, &remote, .{
        .local_ice_ufrag = "local-ufrag",
        .local_ice_password = "local-ice-password",
        .local_fingerprint = sampleFingerprint(),
        .session_id = "1234567890",
        .candidates = &candidates,
        .role = .publish,
    });
    defer allocator.free(answer);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "a=candidate:rivulet-relay-6 1 udp 400000 " ++
            "2001:0db8:0000:0000:0000:0000:0000:0010 49153 " ++
            "typ relay generation 0\r\n",
    ) != null);
}

test "rivulet_sdp parses and answers DataChannel-only offers" {
    const allocator = std.testing.allocator;
    var remote = try sdp.webrtc.parseOffer(data_channel_offer, allocator);
    defer remote.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), remote.tracks.len);
    try std.testing.expect(remote.data_channel != null);
    try std.testing.expectEqualStrings("data-0", remote.data_channel.?.mid);
    try std.testing.expectEqual(@as(u16, 5000), remote.data_channel.?.sctp_port);
    try std.testing.expectEqual(
        @as(?u32, 262144),
        remote.data_channel.?.max_message_size,
    );

    const answer = try sdp.webrtc.buildAnswer(allocator, &remote, .{
        .local_ice_ufrag = "local-ufrag",
        .local_ice_password = "local-ice-password",
        .local_fingerprint = sampleFingerprint(),
        .session_id = "1234567890",
        .role = .publish,
    });
    defer allocator.free(answer);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "a=group:BUNDLE data-0\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
            "c=IN IP4 0.0.0.0\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, answer, "a=mid:data-0\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, answer, "a=sctp-port:5000\r\n") != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "a=max-message-size:262144\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, answer, "m=video") == null);

    const override = try sdp.webrtc.buildAnswer(allocator, &remote, .{
        .local_ice_ufrag = "local-ufrag",
        .local_ice_password = "local-ice-password",
        .local_fingerprint = sampleFingerprint(),
        .session_id = "1234567890",
        .role = .play,
        .sctp_port = 5001,
        .max_message_size = 65_536,
    });
    defer allocator.free(override);
    try std.testing.expect(std.mem.indexOf(u8, override, "a=sctp-port:5001\r\n") != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        override,
        "a=max-message-size:65536\r\n",
    ) != null);
    try std.testing.expectError(
        error.ProtocolViolation,
        sdp.webrtc.buildAnswer(allocator, &remote, .{
            .local_ice_ufrag = "local-ufrag",
            .local_ice_password = "local-ice-password",
            .local_fingerprint = sampleFingerprint(),
            .session_id = "1234567890",
            .role = .publish,
            .sctp_port = 0,
        }),
    );
}

test "rivulet_sdp combines media and DataChannel sections" {
    const allocator = std.testing.allocator;
    const mixed_offer = offer_sdp ++
        "\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=mid:data-0\r\n" ++
        "a=sctp-port:5000\r\n" ++
        "a=max-message-size:262144";
    var remote = try sdp.webrtc.parseOffer(mixed_offer, allocator);
    defer remote.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), remote.tracks.len);
    try std.testing.expect(remote.data_channel != null);

    const answer = try sdp.webrtc.buildAnswer(allocator, &remote, .{
        .local_ice_ufrag = "local-ufrag",
        .local_ice_password = "local-ice-password",
        .local_fingerprint = sampleFingerprint(),
        .session_id = "1234567890",
        .role = .publish,
    });
    defer allocator.free(answer);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "a=group:BUNDLE video-0 audio-0 data-0\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        answer,
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    ) != null);
}

test "rivulet_sdp rejects malformed DataChannel sections" {
    const allocator = std.testing.allocator;
    const missing_port = try std.mem.replaceOwned(
        u8,
        allocator,
        data_channel_offer,
        "a=sctp-port:5000\r\n",
        "",
    );
    defer allocator.free(missing_port);
    try std.testing.expectError(
        error.ProtocolViolation,
        sdp.webrtc.parseOffer(missing_port, allocator),
    );

    const duplicate_port = try std.mem.replaceOwned(
        u8,
        allocator,
        data_channel_offer,
        "a=sctp-port:5000\r\n",
        "a=sctp-port:5000\r\na=sctp-port:5000\r\n",
    );
    defer allocator.free(duplicate_port);
    try std.testing.expectError(
        error.ProtocolViolation,
        sdp.webrtc.parseOffer(duplicate_port, allocator),
    );

    const zero_port = try std.mem.replaceOwned(
        u8,
        allocator,
        data_channel_offer,
        "a=sctp-port:5000",
        "a=sctp-port:0",
    );
    defer allocator.free(zero_port);
    try std.testing.expectError(
        error.ProtocolViolation,
        sdp.webrtc.parseOffer(zero_port, allocator),
    );

    const wrong_protocol = try std.mem.replaceOwned(
        u8,
        allocator,
        data_channel_offer,
        "UDP/DTLS/SCTP",
        "UDP/TLS/RTP/SAVPF",
    );
    defer allocator.free(wrong_protocol);
    try std.testing.expectError(
        error.UnsupportedProtocol,
        sdp.webrtc.parseOffer(wrong_protocol, allocator),
    );

    const wrong_format = try std.mem.replaceOwned(
        u8,
        allocator,
        data_channel_offer,
        "webrtc-datachannel",
        "other-format",
    );
    defer allocator.free(wrong_format);
    try std.testing.expectError(
        error.UnsupportedProtocol,
        sdp.webrtc.parseOffer(wrong_format, allocator),
    );

    const duplicate_channel = data_channel_offer ++
        "\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=mid:data-1\r\n" ++
        "a=sctp-port:5000";
    try std.testing.expectError(
        error.ProtocolViolation,
        sdp.webrtc.parseOffer(duplicate_channel, allocator),
    );

    const duplicate_mid = offer_sdp ++
        "\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=mid:video-0\r\n" ++
        "a=sctp-port:5000";
    try std.testing.expectError(
        error.DuplicateMid,
        sdp.webrtc.parseOffer(duplicate_mid, allocator),
    );
}

test "rivulet_sdp rejects bad fingerprint, duplicate mid and non-mux tracks" {
    const allocator = std.testing.allocator;
    const bad_fingerprint = try std.mem.replaceOwned(
        u8,
        allocator,
        offer_sdp,
        "00:01",
        "ZZ:01",
    );
    defer allocator.free(bad_fingerprint);
    try std.testing.expectError(
        error.InvalidFingerprint,
        sdp.webrtc.parseOffer(bad_fingerprint, allocator),
    );

    const duplicate = offer_sdp ++
        "\r\nm=video 9 UDP/TLS/RTP/SAVPF 97\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=mid:video-0\r\n" ++
        "a=sendonly\r\n" ++
        "a=rtcp-mux\r\n" ++
        "a=rtpmap:97 H264/90000";
    try std.testing.expectError(
        error.DuplicateMid,
        sdp.webrtc.parseOffer(duplicate, allocator),
    );

    const no_mux = try std.mem.replaceOwned(
        u8,
        allocator,
        offer_sdp,
        "a=rtcp-mux\r\nm=audio",
        "m=audio",
    );
    defer allocator.free(no_mux);
    try std.testing.expectError(
        error.ProtocolViolation,
        sdp.webrtc.parseOffer(no_mux, allocator),
    );
}

test "rivulet_sdp rejects malformed WebRTC attributes and fields" {
    const allocator = std.testing.allocator;
    const cases = [_]struct {
        needle: []const u8,
        replacement: []const u8,
        expected: anyerror,
    }{
        .{
            .needle = "v=0\r\n",
            .replacement = "v=1\r\n",
            .expected = error.ProtocolViolation,
        },
        .{
            .needle = "t=0 0\r\n",
            .replacement = "",
            .expected = error.ProtocolViolation,
        },
        .{
            .needle = "a=ice-ufrag:remote-ufrag",
            .replacement = "a=ice-ufrag:bad ufrag",
            .expected = error.InvalidIceCredential,
        },
        .{
            .needle = "a=ice-pwd:remote-ice-password",
            .replacement = "a=ice-pwd:",
            .expected = error.InvalidIceCredential,
        },
        .{
            .needle = "a=mid:video-0",
            .replacement = "a=mid:video 0",
            .expected = error.InvalidMid,
        },
        .{
            .needle = "m=video 9 UDP/TLS/RTP/SAVPF 96",
            .replacement = "m=video 9 UDP/TLS/RTP/SAVPF 128",
            .expected = error.ProtocolViolation,
        },
        .{
            .needle = "m=video 9 UDP/TLS/RTP/SAVPF 96",
            .replacement = "m=video 9 UDP/TLS/RTP/SAVPF 96 96",
            .expected = error.ProtocolViolation,
        },
        .{
            .needle = "a=rtpmap:96 H264/90000",
            .replacement = "a=rtpmap:97 H264/90000",
            .expected = error.ProtocolViolation,
        },
        .{
            .needle = "H264/90000",
            .replacement = "H264/0",
            .expected = error.InvalidRtpMap,
        },
        .{
            .needle = "opus/48000/2",
            .replacement = "opus/48000/0",
            .expected = error.InvalidRtpMap,
        },
        .{
            .needle = "a=extmap:1 ",
            .replacement = "a=extmap:0 ",
            .expected = error.InvalidExtension,
        },
        .{
            .needle = "a=setup:actpass\r\n",
            .replacement = "a=setup:actpass\r\na=setup:active\r\n",
            .expected = error.ProtocolViolation,
        },
        .{
            .needle = "a=rtcp-mux\r\n",
            .replacement = "a=rtcp-mux\r\n" ++
                "a=candidate:bad 1 udp 100 127.0.0.1 5000 typ bogus\r\n",
            .expected = error.InvalidCandidate,
        },
    };

    for (cases) |case| {
        const mutated = try std.mem.replaceOwned(
            u8,
            allocator,
            offer_sdp,
            case.needle,
            case.replacement,
        );
        defer allocator.free(mutated);
        if (sdp.webrtc.parseOffer(mutated, allocator)) |value| {
            var parsed = value;
            parsed.deinit(allocator);
            return error.TestUnexpectedResult;
        } else |err| {
            try std.testing.expectEqual(case.expected, err);
        }
    }
}

test "rivulet_sdp builds and parses the exact RTSP SDP subset" {
    const allocator = std.testing.allocator;
    const wire = try sdp.rtsp.build(allocator, .{
        .origin_session_id = "rivulet-1",
        .origin_address = "127.0.0.1",
        .session_name = "Rivulet",
        .media = &rtsp_media,
    });
    defer allocator.free(wire);
    try std.testing.expectEqualStrings(rtsp_wire, wire);

    var parsed = try sdp.rtsp.parse(allocator, wire);
    defer parsed.deinit(allocator);
    try std.testing.expectEqualStrings("rivulet-1", parsed.origin_session_id);
    try std.testing.expectEqualStrings("127.0.0.1", parsed.origin_address);
    try std.testing.expectEqualStrings("Rivulet", parsed.session_name);
    try std.testing.expectEqual(@as(usize, 2), parsed.media.len);
    const video = parsed.findMedia(.video).?;
    try std.testing.expectEqual(@as(u8, 96), video.payload_type);
    try std.testing.expectEqualStrings("H264", video.rtp_map.codec);
    try std.testing.expectEqual(@as(u32, 90_000), video.rtp_map.clock_rate);
    const audio = parsed.findMedia(.audio).?;
    try std.testing.expectEqualStrings("2", audio.rtp_map.encoding_parameters.?);
    try std.testing.expectEqual(@as(?u16, 2), audio.rtp_map.channels);
}

test "rivulet_sdp RTSP builder enforces media capacity and parser validates" {
    const allocator = std.testing.allocator;
    var too_many: [sdp.max_media + 1]sdp.rtsp.MediaDescription = undefined;
    for (&too_many) |*entry| entry.* = rtsp_media[0];
    try std.testing.expectError(
        error.TooManyMedia,
        sdp.rtsp.build(allocator, .{
            .origin_session_id = "rivulet-1",
            .origin_address = "127.0.0.1",
            .session_name = "Rivulet",
            .media = &too_many,
        }),
    );

    try std.testing.expectError(
        error.ProtocolViolation,
        sdp.rtsp.parse(
            allocator,
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=Rivulet\r\n",
        ),
    );
    try std.testing.expectError(
        error.UnsupportedAddressFamily,
        sdp.rtsp.parse(
            allocator,
            "v=0\r\no=- 1 1 IN IP6 ::1\r\ns=Rivulet\r\nt=0 0\r\n" ++
                "m=video 0 RTP/AVP 96\r\n" ++
                "c=IN IP6 ::1\r\n" ++
                "a=control:streamid=0\r\na=rtpmap:96 H264/90000\r\n",
        ),
    );

    const missing_control = try std.mem.replaceOwned(
        u8,
        allocator,
        rtsp_wire,
        "a=control:streamid=0\r\n",
        "",
    );
    defer allocator.free(missing_control);
    try std.testing.expectError(
        error.ProtocolViolation,
        sdp.rtsp.parse(allocator, missing_control),
    );

    const missing_rtpmap = try std.mem.replaceOwned(
        u8,
        allocator,
        rtsp_wire,
        "a=rtpmap:96 H264/90000\r\n",
        "",
    );
    defer allocator.free(missing_rtpmap);
    try std.testing.expectError(
        error.ProtocolViolation,
        sdp.rtsp.parse(allocator, missing_rtpmap),
    );
}

test "rivulet_sdp rejects truncated and mutated offers without leaks" {
    const allocator = std.testing.allocator;
    var web_index: usize = 0;
    while (web_index <= offer_sdp.len) : (web_index += 1) {
        if (sdp.webrtc.parseOffer(offer_sdp[0..web_index], allocator)) |value| {
            var parsed = value;
            parsed.deinit(allocator);
        } else |_| {}
    }
    var rtsp_index: usize = 0;
    while (rtsp_index <= rtsp_wire.len) : (rtsp_index += 1) {
        if (sdp.rtsp.parse(allocator, rtsp_wire[0..rtsp_index])) |value| {
            var parsed = value;
            parsed.deinit(allocator);
        } else |_| {}
    }

    var full_offer = try sdp.webrtc.parseOffer(offer_sdp, allocator);
    full_offer.deinit(allocator);
    var full_rtsp = try sdp.rtsp.parse(allocator, rtsp_wire);
    full_rtsp.deinit(allocator);

    const lf_offer = try std.mem.replaceOwned(
        u8,
        allocator,
        offer_sdp,
        "\r\n",
        "\n",
    );
    defer allocator.free(lf_offer);
    try std.testing.expectError(
        error.ProtocolViolation,
        sdp.webrtc.parseOffer(lf_offer, allocator),
    );
}
