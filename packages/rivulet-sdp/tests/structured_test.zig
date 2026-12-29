const std = @import("std");
const sdp = @import("rivulet_sdp");

const fingerprint_hex =
    "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:" ++
    "10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F";

const fingerprint_hex_lower =
    "00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:" ++
    "10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f";

const full_sdp =
    "v=0\r\n" ++
    "o=- 4611731400430051336 2 IN IP4 198.51.100.1\r\n" ++
    "s=Rivulet Structured Session\r\n" ++
    "i=Session information\r\n" ++
    "u=https://example.test/session\r\n" ++
    "e=ops@example.test\r\n" ++
    "p=+1-555-0100\r\n" ++
    "c=IN IP4 233.252.0.1/127\r\n" ++
    "b=AS:1024\r\n" ++
    "b=X-VENDOR:99\r\n" ++
    "t=0 0\r\n" ++
    "r=600 0 300\r\n" ++
    "z=2882844526 -1h 2898848070 0\r\n" ++
    "t=3000000000 3000000600\r\n" ++
    "k=clear:secret\r\n" ++
    "a=ice-lite\r\n" ++
    "a=ice-ufrag:sessionufrag\r\n" ++
    "a=ice-pwd:sessionpassword1234567890\r\n" ++
    "a=ice-options:trickle renomination\r\n" ++
    "a=fingerprint:sha-256 " ++ fingerprint_hex ++ "\r\n" ++
    "a=setup:actpass\r\n" ++
    "a=group:BUNDLE video-0 audio-0\r\n" ++
    "a=x-vendor:opaque value\r\n" ++
    "x=opaque-line\r\n" ++
    "m=video 9/2 UDP/TLS/RTP/SAVPF 96 97\r\n" ++
    "i=Video section\r\n" ++
    "c=IN IP4 233.252.0.1/127/3\r\n" ++
    "b=AS:512\r\n" ++
    "b=X-MEDIA:17\r\n" ++
    "a=mid:video-0\r\n" ++
    "a=sendonly\r\n" ++
    "a=rtpmap:96 H264/90000\r\n" ++
    "a=rtpmap:97 VP8/90000\r\n" ++
    "a=fmtp:96 profile-level-id=42e01f;packetization-mode=1\r\n" ++
    "a=rtcp-mux\r\n" ++
    "a=rtcp-mux-only\r\n" ++
    "a=rtcp-fb:96 nack pli\r\n" ++
    "a=rtcp-fb:* ccm fir\r\n" ++
    "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n" ++
    "a=extmap:2/sendonly urn:ietf:params:rtp-hdrext:abs-send-time\r\n" ++
    "a=extmap-allow-mixed\r\n" ++
    "a=ice-ufrag:mediaufrag\r\n" ++
    "a=ice-pwd:mediapassword1234567890\r\n" ++
    "a=fingerprint:SHA-256 " ++ fingerprint_hex ++ "\r\n" ++
    "a=setup:active\r\n" ++
    "a=candidate:c1 1 UDP 2122260223 192.0.2.1 5000 " ++
    "typ host generation 0 network-cost 10\r\n" ++
    "a=candidate:c2 1 TCP 2122260222 192.0.2.10 5000 " ++
    "typ srflx raddr 192.0.2.1 rport 5000 tcptype active\r\n" ++
    "a=rid:fhd send pt=96;max-width=1920;max-height=1080\r\n" ++
    "a=rid:qhd send pt=97;max-width=1280;max-height=720\r\n" ++
    "a=simulcast:send fhd;qhd\r\n" ++
    "a=control:trackID=0\r\n" ++
    "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n" ++
    "c=IN IP6 2001:db8::1\r\n" ++
    "a=mid:audio-0\r\n" ++
    "a=recvonly\r\n" ++
    "a=rtpmap:111 opus/48000/2\r\n" ++
    "a=fmtp:111 minptime=10;useinbandfec=1\r\n" ++
    "a=rtcp-mux\r\n" ++
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
    "c=IN IP4 198.51.100.1\r\n" ++
    "a=mid:data-0\r\n" ++
    "a=sctp-port:5000\r\n" ++
    "a=max-message-size:262144\r\n";

const minimal_sdp =
    "v=0\r\n" ++
    "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
    "s=Minimal\r\n" ++
    "c=IN IP4 192.0.2.1\r\n" ++
    "t=0 0\r\n";

const minimal_lf =
    "v=0\n" ++
    "o=- 1234567890 1 IN IP4 192.0.2.1\n" ++
    "s=Minimal\n" ++
    "c=IN IP4 192.0.2.1\n" ++
    "t=0 0\n";

const media_prefix = minimal_sdp ++ "m=video 9 RTP/AVP 96\r\n";

const compact_sdp =
    "v=0\r\n" ++
    "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
    "s=Compact\r\n" ++
    "c=IN IP4 192.0.2.1\r\n" ++
    "t=0 0\r\n" ++
    "a=ice-ufrag:abcd\r\n" ++
    "a=group:LS\r\n" ++
    "m=video 9 RTP/AVP 96\r\n" ++
    "a=mid:video0\r\n" ++
    "a=rtpmap:96 H264/90000\r\n" ++
    "a=sendonly\r\n" ++
    "a=rtcp-fb:96 nack pli\r\n";

fn hasDiagnostic(
    document: *const sdp.structured.Document,
    code: sdp.structured.DiagnosticCode,
) bool {
    return findDiagnostic(document, code) != null;
}

fn findDiagnostic(
    document: *const sdp.structured.Document,
    code: sdp.structured.DiagnosticCode,
) ?sdp.structured.Diagnostic {
    for (document.diagnostics) |diagnostic| {
        if (diagnostic.code == code) return diagnostic;
    }
    return null;
}

fn expectParseError(
    allocator: std.mem.Allocator,
    input: []const u8,
    options: sdp.structured.ParseOptions,
    expected: sdp.structured.Error,
) !void {
    if (sdp.structured.parseWithOptions(allocator, input, options)) |document| {
        var owned = document;
        owned.deinit();
        return error.ExpectedParseError;
    } else |err| {
        try std.testing.expect(err == expected);
    }
}

fn parseAndRelease(
    allocator: std.mem.Allocator,
    input: []const u8,
    options: sdp.structured.ParseOptions,
) void {
    var document = sdp.structured.parseWithOptions(
        allocator,
        input,
        options,
    ) catch return;
    document.deinit();
}

fn expectLenientSingleDiagnostic(
    allocator: std.mem.Allocator,
    input: []const u8,
    expected: sdp.structured.DiagnosticCode,
) !void {
    var document = try sdp.structured.parseWithOptions(
        allocator,
        input,
        .{ .mode = .lenient },
    );
    defer document.deinit();
    try std.testing.expectEqual(@as(usize, 1), document.diagnostics.len);
    try std.testing.expectEqual(expected, document.diagnostics[0].code);
}

fn sdpWithConnection(
    allocator: std.mem.Allocator,
    connection_line: []const u8,
) ![]u8 {
    return allocator.print(
        "v=0\r\n" ++
            "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
            "s=Connection\r\n" ++
            "{s}\r\n" ++
            "t=0 0\r\n",
        .{connection_line},
    );
}

fn sdpWithMediaConnection(
    allocator: std.mem.Allocator,
    connection_line: []const u8,
) ![]u8 {
    return allocator.print(
        "v=0\r\n" ++
            "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
            "s=Media Connection\r\n" ++
            "t=0 0\r\n" ++
            "m=video 9 RTP/AVP 96\r\n" ++
            "{s}\r\n",
        .{connection_line},
    );
}

fn sdpWithOrigin(
    allocator: std.mem.Allocator,
    origin_line: []const u8,
) ![]u8 {
    return allocator.print(
        "v=0\r\n" ++
            "{s}\r\n" ++
            "s=Origin\r\n" ++
            "c=IN IP4 192.0.2.1\r\n" ++
            "t=0 0\r\n",
        .{origin_line},
    );
}

test "structured SDP parses the RFC 8866 session and media model" {
    const allocator = std.testing.allocator;
    var document = try sdp.structured.parse(allocator, full_sdp);
    defer document.deinit();

    const session = document.session;
    try std.testing.expectEqual(@as(u8, 0), session.version);
    try std.testing.expectEqualStrings(
        "4611731400430051336",
        session.origin.session_id,
    );
    try std.testing.expectEqualStrings("Rivulet Structured Session", session.name);
    try std.testing.expectEqualStrings(
        "Session information",
        session.information.?,
    );
    try std.testing.expectEqualStrings(
        "https://example.test/session",
        session.uri.?,
    );
    try std.testing.expectEqual(@as(usize, 1), session.emails.len);
    try std.testing.expectEqualStrings("ops@example.test", session.emails[0]);
    try std.testing.expectEqualStrings("+1-555-0100", session.phones[0]);

    const connection = session.connection.?;
    try std.testing.expectEqualStrings("233.252.0.1/127", connection.address);
    try std.testing.expectEqualStrings("233.252.0.1", connection.base_address);
    try std.testing.expectEqual(@as(?u8, 127), connection.ttl);
    try std.testing.expectEqual(@as(?u32, null), connection.address_count);
    try std.testing.expectEqual(@as(usize, 2), session.bandwidths.len);
    try std.testing.expectEqualStrings(
        "X-VENDOR",
        session.bandwidths[1].bandwidth_type,
    );
    try std.testing.expectEqualStrings("99", session.bandwidths[1].value);

    try std.testing.expectEqual(@as(usize, 2), session.times.len);
    try std.testing.expectEqualStrings("0", session.times[0].start);
    try std.testing.expectEqualStrings("0", session.times[0].stop);
    try std.testing.expectEqual(@as(usize, 1), session.times[0].repeats.len);
    try std.testing.expectEqualStrings(
        "600",
        session.times[0].repeats[0].interval,
    );
    try std.testing.expectEqualStrings(
        "300",
        session.times[0].repeats[0].typed_times[1],
    );
    try std.testing.expectEqual(@as(usize, 2), session.times[0].zones.len);
    try std.testing.expectEqualStrings("-1h", session.times[0].zones[0].offset);
    try std.testing.expectEqualStrings("3000000000", session.times[1].start);
    try std.testing.expectEqualStrings("3000000600", session.times[1].stop);
    try std.testing.expectEqualStrings("clear", session.key.?.method);
    try std.testing.expectEqualStrings("secret", session.key.?.value.?);

    const ufrag_attr = session.findAttribute("ice-ufrag").?;
    try std.testing.expectEqualStrings(
        "sessionufrag",
        ufrag_attr.parsed.ice_ufrag,
    );
    try std.testing.expectEqualStrings(
        "ice-ufrag",
        ufrag_attr.name_span.slice(full_sdp).?,
    );
    try std.testing.expectEqualStrings(
        "sessionufrag",
        ufrag_attr.value_span.slice(full_sdp).?,
    );
    try std.testing.expectEqualStrings(
        "a=ice-ufrag:sessionufrag",
        ufrag_attr.span.slice(full_sdp).?,
    );
    try std.testing.expectEqual(
        @as(usize, 17),
        ufrag_attr.line_number,
    );
    const group = session.findAttribute("group").?.parsed.group;
    try std.testing.expectEqualStrings("BUNDLE", group.semantics);
    try std.testing.expectEqual(@as(usize, 2), group.tags.len);
    try std.testing.expectEqualStrings("video-0", group.tags[0]);
    const options = session.findAttribute("ice-options").?.parsed.ice_options;
    try std.testing.expectEqual(@as(usize, 2), options.tokens.len);
    const unknown_attr = session.findAttribute("x-vendor").?;
    try std.testing.expect(unknown_attr.value != null);
    try std.testing.expectEqualStrings("opaque value", unknown_attr.value.?);
    try std.testing.expect(unknown_attr.parsed == .none);
    try std.testing.expect(session.attributes.len >= 8);

    try std.testing.expectEqual(@as(usize, 3), document.media.len);
    const video = document.media[0];
    try std.testing.expectEqualStrings("video", video.media);
    try std.testing.expectEqual(@as(u16, 9), video.port);
    try std.testing.expectEqual(@as(?u16, 2), video.port_count);
    try std.testing.expectEqualStrings(
        "UDP/TLS/RTP/SAVPF",
        video.protocol,
    );
    try std.testing.expectEqual(@as(usize, 2), video.formats.len);
    try std.testing.expectEqualStrings("Video section", video.information.?);
    try std.testing.expectEqualStrings(
        "233.252.0.1",
        video.connections[0].base_address,
    );
    try std.testing.expectEqual(@as(?u8, 127), video.connections[0].ttl);
    try std.testing.expectEqual(@as(?u32, 3), video.connections[0].address_count);
    try std.testing.expectEqual(@as(usize, 2), video.bandwidths.len);
    try std.testing.expectEqualStrings("mid", video.attributes[0].name);
    try std.testing.expectEqualStrings("sendonly", video.attributes[1].name);
    try std.testing.expectEqualStrings("rtpmap", video.attributes[2].name);
    try std.testing.expectEqualStrings("rtpmap", video.attributes[3].name);

    const video_mid = video.findAttribute("mid").?.parsed.mid;
    try std.testing.expectEqualStrings("video-0", video_mid);
    try std.testing.expectEqual(
        sdp.Direction.sendonly,
        video.findAttribute("sendonly").?.parsed.direction,
    );
    const first_map = video.findAttribute("rtpmap").?.parsed.rtpmap;
    try std.testing.expectEqual(@as(u8, 96), first_map.payload_type);
    try std.testing.expectEqualStrings("H264", first_map.codec);
    try std.testing.expectEqual(@as(u32, 90_000), first_map.clock_rate);
    var second_rtpmap_payload: ?u8 = null;
    for (video.attributes) |attribute| {
        switch (attribute.parsed) {
            .rtpmap => |map| {
                if (map.payload_type == 97) second_rtpmap_payload = 97;
            },
            else => {},
        }
    }
    try std.testing.expectEqual(@as(?u8, 97), second_rtpmap_payload);

    const fmtp = video.findAttribute("fmtp").?.parsed.fmtp;
    try std.testing.expectEqualStrings("96", fmtp.format);
    try std.testing.expectEqualStrings(
        "profile-level-id=42e01f;packetization-mode=1",
        fmtp.parameters,
    );
    try std.testing.expect(video.findAttribute("rtcp-mux").?.parsed == .rtcp_mux);
    try std.testing.expect(
        video.findAttribute("rtcp-mux-only").?.parsed == .rtcp_mux_only,
    );
    const fb = video.findAttribute("rtcp-fb").?.parsed.rtcp_fb;
    try std.testing.expectEqual(@as(?u8, 96), fb.payload_type);
    try std.testing.expectEqualStrings("nack pli", fb.feedback);
    var wildcard_fb = false;
    for (video.attributes) |attribute| {
        switch (attribute.parsed) {
            .rtcp_fb => |parsed| {
                if (parsed.payload_type == null) wildcard_fb = true;
            },
            else => {},
        }
    }
    try std.testing.expect(wildcard_fb);
    const first_extmap = video.findAttribute("extmap").?.parsed.extmap;
    try std.testing.expectEqual(@as(u16, 1), first_extmap.id);
    try std.testing.expect(first_extmap.direction == null);
    var found_directional_extmap = false;
    for (video.attributes) |attribute| {
        switch (attribute.parsed) {
            .extmap => |parsed| {
                if (parsed.id == 2) {
                    found_directional_extmap = true;
                    try std.testing.expectEqual(
                        @as(?sdp.Direction, sdp.Direction.sendonly),
                        parsed.direction,
                    );
                    try std.testing.expectEqualStrings(
                        "urn:ietf:params:rtp-hdrext:abs-send-time",
                        parsed.uri,
                    );
                }
            },
            else => {},
        }
    }
    try std.testing.expect(found_directional_extmap);
    try std.testing.expect(
        video.findAttribute("extmap-allow-mixed").?.parsed ==
            .extmap_allow_mixed,
    );
    const video_fp = video.findAttribute("fingerprint").?.parsed.fingerprint;
    try std.testing.expectEqualStrings("SHA-256", video_fp.hash_function);
    try std.testing.expectEqualStrings(fingerprint_hex, video_fp.fingerprint);
    try std.testing.expectEqual(
        sdp.structured.SetupRole.active,
        video.findAttribute("setup").?.parsed.setup,
    );

    const candidate = video.findAttribute("candidate").?.parsed.candidate;
    try std.testing.expectEqualStrings("c1", candidate.foundation);
    try std.testing.expectEqual(@as(u16, 1), candidate.component);
    try std.testing.expectEqualStrings("UDP", candidate.transport);
    try std.testing.expectEqual(@as(u32, 2_122_260_223), candidate.priority);
    try std.testing.expectEqualStrings("192.0.2.1", candidate.address);
    try std.testing.expectEqual(@as(u16, 5000), candidate.port);
    try std.testing.expectEqualStrings("host", candidate.candidate_type);
    try std.testing.expectEqual(@as(?sdp.CandidateType, .host), candidate.known_type);
    try std.testing.expectEqual(@as(?u32, 0), candidate.generation);
    try std.testing.expectEqual(@as(?u32, 10), candidate.network_cost);
    var related_candidate_found = false;
    for (video.attributes) |attribute| {
        switch (attribute.parsed) {
            .candidate => |parsed| {
                if (std.mem.eql(u8, parsed.foundation, "c2")) {
                    related_candidate_found = true;
                    try std.testing.expectEqualStrings(
                        "192.0.2.1",
                        parsed.related_address.?,
                    );
                    try std.testing.expectEqual(@as(?u16, 5000), parsed.related_port);
                    try std.testing.expectEqualStrings("active", parsed.tcp_type.?);
                    try std.testing.expectEqual(
                        @as(?sdp.CandidateType, .server_reflexive),
                        parsed.known_type,
                    );
                }
            },
            else => {},
        }
    }
    try std.testing.expect(related_candidate_found);

    const rid = video.findAttribute("rid").?.parsed.rid;
    try std.testing.expectEqualStrings("fhd", rid.id);
    try std.testing.expectEqual(sdp.structured.RidDirection.send, rid.direction);
    try std.testing.expectEqualStrings(
        "pt=96;max-width=1920;max-height=1080",
        rid.restrictions,
    );
    const simulcast = video.findAttribute("simulcast").?.parsed.simulcast;
    try std.testing.expectEqual(@as(usize, 2), simulcast.send.len);
    try std.testing.expectEqualStrings(
        "fhd",
        simulcast.send[0].alternatives[0].id,
    );
    try std.testing.expectEqual(@as(usize, 0), simulcast.recv.len);
    try std.testing.expectEqualStrings(
        "trackID=0",
        video.findAttribute("control").?.parsed.control,
    );

    try std.testing.expectEqualStrings("audio", document.media[1].media);
    try std.testing.expectEqualStrings(
        "2001:db8::1",
        document.media[1].connections[0].base_address,
    );
    try std.testing.expectEqual(
        sdp.Direction.recvonly,
        document.media[1].findAttribute("recvonly").?.parsed.direction,
    );
    const audio_map = document.media[1].findAttribute("rtpmap").?.parsed.rtpmap;
    try std.testing.expectEqual(@as(?u16, 2), audio_map.channels);
    try std.testing.expectEqual(
        @as(u16, 5000),
        document.media[2].findAttribute("sctp-port").?.parsed.sctp_port,
    );
    try std.testing.expectEqual(
        @as(u32, 262_144),
        document.media[2].findAttribute("max-message-size").?.parsed.max_message_size,
    );

    var unknown_line_index: ?usize = null;
    for (document.lines, 0..) |line, index| {
        try std.testing.expect(line.diagnostic == null);
        try std.testing.expectEqualStrings(
            line.raw,
            line.span.slice(full_sdp).?,
        );
        if (std.mem.eql(u8, line.raw, "x=opaque-line")) {
            unknown_line_index = index;
            try std.testing.expectEqual(@as(?u8, 'x'), line.key);
            try std.testing.expectEqualStrings(
                "opaque-line",
                line.value,
            );
            try std.testing.expectEqual(
                sdp.structured.LineKind.unknown,
                line.kind,
            );
        }
    }
    try std.testing.expect(unknown_line_index != null);
    try std.testing.expectEqualStrings(
        "- 4611731400430051336 2 IN IP4 198.51.100.1",
        session.origin.value_span.slice(full_sdp).?,
    );
    try std.testing.expectEqualStrings(
        "video 9/2 UDP/TLS/RTP/SAVPF 96 97",
        video.value_span.slice(full_sdp).?,
    );

    const rendered = try document.render(allocator);
    defer allocator.free(rendered);
    try std.testing.expectEqualStrings(full_sdp, rendered);
}

test "structured SDP reports strict validation errors" {
    const allocator = std.testing.allocator;
    const before_timing = minimal_sdp[0 .. minimal_sdp.len - 7];
    const no_connection =
        "v=0\r\n" ++
        "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
        "s=No Connection\r\n" ++
        "t=0 0\r\n" ++
        "m=audio 9 RTP/AVP 0\r\n";
    const invalid_connection =
        "v=0\r\n" ++
        "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
        "s=Bad Connection\r\n" ++
        "c=IN IP4 999.1.1.1\r\n" ++
        "t=0 0\r\n";
    const invalid_family =
        "v=0\r\n" ++
        "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
        "s=Bad Family\r\n" ++
        "c=IN IP6 192.0.2.1\r\n" ++
        "t=0 0\r\n";
    const invalid_ttl =
        "v=0\r\n" ++
        "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
        "s=Bad TTL\r\n" ++
        "c=IN IP4 233.252.0.1/+127\r\n" ++
        "t=0 0\r\n";
    const invalid_count =
        "v=0\r\n" ++
        "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
        "s=Bad Count\r\n" ++
        "c=IN IP4 233.252.0.1/127/01\r\n" ++
        "t=0 0\r\n";

    try expectParseError(allocator, "v=0\n", .{}, error.InvalidNewline);
    try expectParseError(allocator, "", .{}, error.MissingRequiredField);
    try expectParseError(
        allocator,
        "v=1\r\n",
        .{},
        error.InvalidVersion,
    );
    try expectParseError(
        allocator,
        "v=0\r\no=- abc 1 IN IP4 192.0.2.1\r\n",
        .{},
        error.InvalidOrigin,
    );
    try expectParseError(
        allocator,
        "v=0\r\n" ++
            "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
            "s=\r\n",
        .{},
        error.InvalidSessionName,
    );
    try expectParseError(
        allocator,
        "v=0\r\n" ++
            "s=Out Of Order\r\n" ++
            "o=- 1234567890 1 IN IP4 192.0.2.1\r\n",
        .{},
        error.OutOfOrderField,
    );
    try expectParseError(
        allocator,
        "v=0\r\n" ++
            "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
            "s=One\r\n" ++
            "s=Two\r\n",
        .{},
        error.DuplicateField,
    );
    try expectParseError(
        allocator,
        "v=0\r\nBAD\r\n",
        .{},
        error.InvalidLine,
    );
    try expectParseError(
        allocator,
        before_timing ++ "t=123 0\r\n",
        .{},
        error.InvalidTime,
    );
    try expectParseError(
        allocator,
        minimal_sdp ++ "r=600 0\r\n",
        .{},
        error.InvalidRepeat,
    );
    try expectParseError(
        allocator,
        minimal_sdp ++ "z=2882844526 -1h\r\n",
        .{},
        error.InvalidZone,
    );
    try expectParseError(
        allocator,
        minimal_sdp ++ "k=base64:!!!!\r\n",
        .{},
        error.InvalidKey,
    );
    try expectParseError(
        allocator,
        minimal_sdp ++ "m=video 9 RTP/AVP\r\n",
        .{},
        error.InvalidMedia,
    );
    try expectParseError(
        allocator,
        minimal_sdp ++ "a=rtpmap:96 H264/90000\r\n",
        .{},
        error.InvalidAttribute,
    );
    try expectParseError(
        allocator,
        minimal_sdp ++ "a=group:LS bad/tag\r\n",
        .{},
        error.InvalidGroup,
    );
    try expectParseError(allocator, no_connection, .{}, error.MissingConnection);
    try expectParseError(
        allocator,
        invalid_connection,
        .{},
        error.InvalidConnection,
    );
    try expectParseError(
        allocator,
        invalid_family,
        .{},
        error.InvalidConnection,
    );
    try expectParseError(allocator, invalid_ttl, .{}, error.InvalidConnection);
    try expectParseError(allocator, invalid_count, .{}, error.InvalidConnection);
    try expectParseError(
        allocator,
        minimal_sdp ++ "m=video +9 RTP/AVP 96\r\n",
        .{},
        error.InvalidMedia,
    );
    try expectParseError(
        allocator,
        minimal_sdp ++ "m=video 9/01 RTP/AVP 96\r\n",
        .{},
        error.InvalidMedia,
    );

    const bad_rtpmap = media_prefix ++ "a=rtpmap:96 broken\r\n";
    const bad_rtpmap_pt = media_prefix ++ "a=rtpmap:+96 H264/90000\r\n";
    const bad_rtpmap_clock = media_prefix ++ "a=rtpmap:96 H264/+90000\r\n";
    const bad_rtpmap_params =
        media_prefix ++ "a=rtpmap:96 H264/90000/foo\r\n";
    const bad_rtpmap_leading = media_prefix ++ "a=rtpmap:096 H264/90000\r\n";
    const bad_rtpmap_clock_leading =
        media_prefix ++ "a=rtpmap:96 H264/090000\r\n";
    const bad_rtpmap_channels_leading =
        media_prefix ++ "a=rtpmap:96 H264/90000/02\r\n";
    const bad_rtpmap_channels_overflow =
        media_prefix ++ "a=rtpmap:96 H264/90000/65536\r\n";
    const bad_rtpmap_codec_token =
        media_prefix ++ "a=rtpmap:96 H264@x/90000\r\n";
    const bad_fmtp = media_prefix ++ "a=fmtp:96\r\n";
    const bad_extmap_id =
        media_prefix ++ "a=extmap:0 urn:ietf:params:rtp-hdrext:sdes:mid\r\n";
    const bad_extmap_large =
        media_prefix ++ "a=extmap:257 urn:ietf:params:rtp-hdrext:sdes:mid\r\n";
    const bad_extmap_uri = media_prefix ++ "a=extmap:1 relative-uri\r\n";
    const bad_ice_ufrag = media_prefix ++ "a=ice-ufrag:abc\r\n";
    const bad_ice_pwd =
        media_prefix ++ "a=ice-pwd:abcdefghijklmnopqrstu-12\r\n";
    const bad_candidate_zero =
        media_prefix ++
        "a=candidate:c1 1 UDP 0 192.0.2.1 5000 typ host\r\n";
    const bad_candidate_high =
        media_prefix ++
        "a=candidate:c1 1 UDP 2147483648 192.0.2.1 5000 typ host\r\n";
    const bad_candidate_component =
        media_prefix ++
        "a=candidate:c1 0001 UDP 100 192.0.2.1 5000 typ host\r\n";
    const bad_candidate_order =
        media_prefix ++
        "a=candidate:c1 1 UDP 100 192.0.2.1 5000 typ host " ++
        "rport 5000 raddr 192.0.2.1\r\n";
    const bad_candidate_duplicate =
        media_prefix ++
        "a=candidate:c1 1 UDP 100 192.0.2.1 5000 typ host " ++
        "raddr 192.0.2.1 raddr 192.0.2.2\r\n";
    const bad_candidate_address =
        media_prefix ++
        "a=candidate:c1 1 UDP 100 999.1.1.1 5000 typ host\r\n";
    const bad_candidate_related =
        media_prefix ++
        "a=candidate:c1 1 UDP 100 192.0.2.1 5000 typ srflx " ++
        "raddr 999.1.1.1 rport 5000\r\n";
    const bad_candidate_extension_char =
        media_prefix ++
        "a=candidate:c1 1 UDP 100 192.0.2.1 5000 typ host foo\tbar\r\n";
    const bad_candidate_empty_extension =
        media_prefix ++
        "a=candidate:c1 1 UDP 100 192.0.2.1 5000 typ host foo \r\n";
    const bad_candidate_tcp_missing =
        media_prefix ++
        "a=candidate:c1 1 TCP 100 192.0.2.1 5000 typ host\r\n";
    const bad_candidate_udp_tcptype =
        media_prefix ++
        "a=candidate:c1 1 UDP 100 192.0.2.1 5000 typ host " ++
        "tcptype active\r\n";
    const bad_candidate_tcptype_value =
        media_prefix ++
        "a=candidate:c1 1 TCP 100 192.0.2.1 5000 typ host " ++
        "tcptype invalid\r\n";
    const bad_candidate_duplicate_tcptype =
        media_prefix ++
        "a=candidate:c1 1 TCP 100 192.0.2.1 5000 typ host " ++
        "tcptype active tcptype passive\r\n";
    const bad_candidate_tcptype_order =
        media_prefix ++
        "a=candidate:c1 1 TCP 100 192.0.2.1 5000 typ host " ++
        "foo bar tcptype active\r\n";
    const bad_candidate_multicast =
        media_prefix ++
        "a=candidate:c1 1 UDP 100 224.0.0.1 5000 typ host\r\n";
    const bad_candidate_class_e =
        media_prefix ++
        "a=candidate:c1 1 UDP 100 240.0.0.1 5000 typ host\r\n";
    const bad_fingerprint =
        media_prefix ++ "a=fingerprint:SHA-256 ZZ\r\n";
    const bad_fingerprint_lower =
        media_prefix ++ "a=fingerprint:x-test aa:bb\r\n";
    const bad_fingerprint_length =
        media_prefix ++ "a=fingerprint:SHA-256 AA:BB\r\n";
    const bad_setup = media_prefix ++ "a=setup:invalid\r\n";
    const bad_mid = media_prefix ++ "a=mid:bad/mid\r\n";
    const bad_rtcp_fb = media_prefix ++ "a=rtcp-fb:96 bad.id\r\n";
    const bad_rtcp_fb_param = media_prefix ++ "a=rtcp-fb:96 nack @\r\n";
    const bad_rtcp_fb_trr = media_prefix ++ "a=rtcp-fb:96 trr-int x\r\n";
    const bad_rtcp_fb_trailing_one =
        media_prefix ++ "a=rtcp-fb:96 nack \r\n";
    const bad_rid =
        media_prefix ++ "a=rid:fhd send pt=96;max-width=abc\r\n";
    const bad_simulcast = media_prefix ++ "a=simulcast:send\r\n";
    const bad_simulcast_streams =
        media_prefix ++ "a=simulcast:send r1;r1\r\n";
    const bad_simulcast_alternatives =
        media_prefix ++ "a=simulcast:send r1,r1\r\n";
    const bad_simulcast_directions =
        media_prefix ++ "a=simulcast:send r1 recv r1\r\n";
    const bad_simulcast_paused =
        media_prefix ++ "a=simulcast:send r1,~r1\r\n";
    const bad_sctp_prefix = media_prefix ++ "a=sctp-port:05000\r\n";
    const bad_sctp_overflow = media_prefix ++ "a=sctp-port:70000\r\n";
    const bad_message_size =
        media_prefix ++ "a=max-message-size:0100\r\n";
    const bad_sctp_missing_port =
        minimal_sdp ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";
    const bad_sctp_two_formats =
        minimal_sdp ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel other\r\n" ++
        "a=sctp-port:5000\r\n";
    const bad_sctp_wrong_media =
        minimal_sdp ++
        "m=video 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "a=sctp-port:5000\r\n";
    const bad_sctp_on_rtp = media_prefix ++ "a=sctp-port:5000\r\n";
    const bad_max_message_size_on_rtp =
        media_prefix ++ "a=max-message-size:65536\r\n";
    const bad_direction = media_prefix ++ "a=sendonly:yes\r\n";
    const bad_group_scope = media_prefix ++ "a=group:LS\r\n";

    try expectParseError(allocator, bad_rtpmap, .{}, error.InvalidRtpMap);
    try expectParseError(
        allocator,
        bad_rtpmap_pt,
        .{},
        error.InvalidRtpMap,
    );
    try expectParseError(
        allocator,
        bad_rtpmap_clock,
        .{},
        error.InvalidRtpMap,
    );
    try expectParseError(
        allocator,
        bad_rtpmap_params,
        .{},
        error.InvalidRtpMap,
    );
    try expectParseError(
        allocator,
        bad_rtpmap_leading,
        .{},
        error.InvalidRtpMap,
    );
    try expectParseError(
        allocator,
        bad_rtpmap_clock_leading,
        .{},
        error.InvalidRtpMap,
    );
    try expectParseError(
        allocator,
        bad_rtpmap_channels_leading,
        .{},
        error.InvalidRtpMap,
    );
    try expectParseError(
        allocator,
        bad_rtpmap_channels_overflow,
        .{},
        error.InvalidRtpMap,
    );
    try expectParseError(
        allocator,
        bad_rtpmap_codec_token,
        .{},
        error.InvalidRtpMap,
    );
    try expectParseError(allocator, bad_fmtp, .{}, error.InvalidFmtp);
    try expectParseError(allocator, bad_extmap_id, .{}, error.InvalidExtmap);
    try expectParseError(
        allocator,
        bad_extmap_large,
        .{},
        error.InvalidExtmap,
    );
    try expectParseError(allocator, bad_extmap_uri, .{}, error.InvalidExtmap);
    try expectParseError(
        allocator,
        bad_ice_ufrag,
        .{},
        error.InvalidIceCredential,
    );
    try expectParseError(
        allocator,
        bad_ice_pwd,
        .{},
        error.InvalidIceCredential,
    );
    try expectParseError(
        allocator,
        bad_candidate_zero,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_high,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_component,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_order,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_duplicate,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_address,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_related,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_extension_char,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_tcp_missing,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_udp_tcptype,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_tcptype_value,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_duplicate_tcptype,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_tcptype_order,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_multicast,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_class_e,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_candidate_empty_extension,
        .{},
        error.InvalidCandidate,
    );
    try expectParseError(
        allocator,
        bad_fingerprint,
        .{},
        error.InvalidFingerprint,
    );
    try expectParseError(
        allocator,
        bad_fingerprint_lower,
        .{},
        error.InvalidFingerprint,
    );
    try expectParseError(
        allocator,
        bad_fingerprint_length,
        .{},
        error.InvalidFingerprint,
    );
    try expectParseError(allocator, bad_setup, .{}, error.InvalidSetup);
    try expectParseError(allocator, bad_mid, .{}, error.InvalidMid);
    try expectParseError(
        allocator,
        bad_rtcp_fb,
        .{},
        error.InvalidRtcpFeedback,
    );
    try expectParseError(
        allocator,
        bad_rtcp_fb_param,
        .{},
        error.InvalidRtcpFeedback,
    );
    try expectParseError(
        allocator,
        bad_rtcp_fb_trr,
        .{},
        error.InvalidRtcpFeedback,
    );
    try expectParseError(
        allocator,
        bad_rtcp_fb_trailing_one,
        .{},
        error.InvalidRtcpFeedback,
    );
    try expectParseError(allocator, bad_rid, .{}, error.InvalidRid);
    try expectParseError(
        allocator,
        bad_simulcast,
        .{},
        error.InvalidSimulcast,
    );
    try expectParseError(
        allocator,
        bad_simulcast_streams,
        .{},
        error.InvalidSimulcast,
    );
    try expectParseError(
        allocator,
        bad_simulcast_alternatives,
        .{},
        error.InvalidSimulcast,
    );
    try expectParseError(
        allocator,
        bad_simulcast_directions,
        .{},
        error.InvalidSimulcast,
    );
    try expectParseError(
        allocator,
        bad_simulcast_paused,
        .{},
        error.InvalidSimulcast,
    );
    try expectParseError(
        allocator,
        bad_sctp_prefix,
        .{},
        error.InvalidNumericAttribute,
    );
    try expectParseError(
        allocator,
        bad_sctp_overflow,
        .{},
        error.InvalidNumericAttribute,
    );
    try expectParseError(
        allocator,
        bad_message_size,
        .{},
        error.InvalidNumericAttribute,
    );
    try expectParseError(
        allocator,
        bad_sctp_missing_port,
        .{},
        error.InvalidMedia,
    );
    try expectParseError(
        allocator,
        bad_sctp_two_formats,
        .{},
        error.InvalidMedia,
    );
    try expectParseError(
        allocator,
        bad_sctp_wrong_media,
        .{},
        error.InvalidMedia,
    );
    try expectParseError(
        allocator,
        bad_sctp_on_rtp,
        .{},
        error.InvalidAttribute,
    );
    try expectParseError(
        allocator,
        bad_max_message_size_on_rtp,
        .{},
        error.InvalidAttribute,
    );
    try expectParseError(
        allocator,
        bad_direction,
        .{},
        error.InvalidAttribute,
    );
    try expectParseError(
        allocator,
        bad_group_scope,
        .{},
        error.InvalidAttribute,
    );
}

test "structured SDP validates connection scope and multicast forms" {
    const allocator = std.testing.allocator;
    const session_valid = [_][]const u8{
        "c=IN IP4 192.0.2.1",
        "c=IN IP4 224.0.0.1/0",
        "c=IN IP4 233.252.0.1/127",
        "c=IN IP6 2001:db8::1",
        "c=IN IP6 ff02::1",
        "c=IN IP4 example.com",
        "c=IN IP6 example.com",
    };
    for (session_valid) |line| {
        const input = try sdpWithConnection(allocator, line);
        defer allocator.free(input);
        var document = try sdp.structured.parse(allocator, input);
        defer document.deinit();
        try std.testing.expect(document.session.connection != null);
    }

    const media_valid = [_][]const u8{
        "c=IN IP4 233.252.0.1/127/3",
        "c=IN IP4 233.252.0.1/127/1",
        "c=IN IP6 ff02::1/3",
        "c=IN IP6 ff02::1/1",
    };
    for (media_valid) |line| {
        const input = try sdpWithMediaConnection(allocator, line);
        defer allocator.free(input);
        var document = try sdp.structured.parse(allocator, input);
        defer document.deinit();
        try std.testing.expectEqual(
            @as(usize, 1),
            document.media[0].connections.len,
        );
    }

    const invalid_lines = [_][]const u8{
        "c=IN IP4 192.0.2.1/127",
        "c=IN IP4 224.0.0.1",
        "c=IN IP4 233.252.0.1/01",
        "c=IN IP4 233.252.0.1/256",
        "c=IN IP4 233.252.0.1/127/01",
        "c=IN IP4 233.252.0.1/127/0",
        "c=IN IP4 233.252.0.1/127/3/4",
        "c=IN IP4 example.com/5",
        "c=IN IP4 240.0.0.1",
        "c=IN IP6 2001:db8::1/3",
        "c=IN IP6 ff02::1/03",
        "c=IN IP6 ff02::1/0",
        "c=IN IP6 zz:zz",
        "c=IN IP6 192.0.2.1",
    };
    for (invalid_lines) |line| {
        const session_input = try sdpWithConnection(allocator, line);
        defer allocator.free(session_input);
        try expectParseError(
            allocator,
            session_input,
            .{},
            error.InvalidConnection,
        );
        try expectParseError(
            allocator,
            session_input,
            .{ .spec = .rfc4566_compat },
            error.InvalidConnection,
        );
        const media_input = try sdpWithMediaConnection(allocator, line);
        defer allocator.free(media_input);
        try expectParseError(
            allocator,
            media_input,
            .{},
            error.InvalidConnection,
        );
        try expectParseError(
            allocator,
            media_input,
            .{ .spec = .rfc4566_compat },
            error.InvalidConnection,
        );
    }

    const session_counts = [_][]const u8{
        "c=IN IP4 233.252.0.1/127/3",
        "c=IN IP4 233.252.0.1/127/1",
        "c=IN IP6 ff02::1/3",
        "c=IN IP6 ff02::1/1",
    };
    for (session_counts) |line| {
        const input = try sdpWithConnection(allocator, line);
        defer allocator.free(input);
        try expectParseError(allocator, input, .{}, error.InvalidConnection);
        try expectParseError(
            allocator,
            input,
            .{ .spec = .rfc4566_compat },
            error.InvalidConnection,
        );
    }

    const session_multicast = try sdpWithConnection(
        allocator,
        "c=IN IP4 233.252.0.1/127",
    );
    defer allocator.free(session_multicast);
    var session_mc_doc = try sdp.structured.parse(allocator, session_multicast);
    defer session_mc_doc.deinit();
    const session_mc = session_mc_doc.session.connection.?;
    try std.testing.expectEqualStrings("233.252.0.1", session_mc.base_address);
    try std.testing.expectEqual(@as(?u8, 127), session_mc.ttl);
    try std.testing.expectEqual(@as(?u32, null), session_mc.address_count);

    const session_ipv6 = try sdpWithConnection(allocator, "c=IN IP6 ff02::1");
    defer allocator.free(session_ipv6);
    var session_ipv6_doc = try sdp.structured.parse(allocator, session_ipv6);
    defer session_ipv6_doc.deinit();
    const session_v6 = session_ipv6_doc.session.connection.?;
    try std.testing.expectEqual(@as(?u8, null), session_v6.ttl);
    try std.testing.expectEqual(@as(?u32, null), session_v6.address_count);

    const media_multicast = try sdpWithMediaConnection(
        allocator,
        "c=IN IP4 233.252.0.1/127/3",
    );
    defer allocator.free(media_multicast);
    var media_mc_doc = try sdp.structured.parse(allocator, media_multicast);
    defer media_mc_doc.deinit();
    const media_mc = media_mc_doc.media[0].connections[0];
    try std.testing.expectEqualStrings("233.252.0.1", media_mc.base_address);
    try std.testing.expectEqual(@as(?u8, 127), media_mc.ttl);
    try std.testing.expectEqual(@as(?u32, 3), media_mc.address_count);

    const media_ipv6 = try sdpWithMediaConnection(
        allocator,
        "c=IN IP6 ff02::1/3",
    );
    defer allocator.free(media_ipv6);
    var media_v6_doc = try sdp.structured.parse(allocator, media_ipv6);
    defer media_v6_doc.deinit();
    const media_v6 = media_v6_doc.media[0].connections[0];
    try std.testing.expectEqualStrings("ff02::1", media_v6.base_address);
    try std.testing.expectEqual(@as(?u8, null), media_v6.ttl);
    try std.testing.expectEqual(@as(?u32, 3), media_v6.address_count);
}

test "structured SDP requires all multiple media connections to be multicast" {
    const allocator = std.testing.allocator;
    const prefix =
        "v=0\r\n" ++
        "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
        "s=Multiple Connections\r\n" ++
        "t=0 0\r\n" ++
        "m=video 9 RTP/AVP 96\r\n";
    const two_unicast = prefix ++
        "c=IN IP4 192.0.2.1\r\n" ++
        "c=IN IP4 198.51.100.1\r\n";
    try expectParseError(
        allocator,
        two_unicast,
        .{},
        error.InvalidConnection,
    );
    var lenient_doc = try sdp.structured.parseWithOptions(
        allocator,
        two_unicast,
        .{ .mode = .lenient },
    );
    defer lenient_doc.deinit();
    try std.testing.expect(hasDiagnostic(&lenient_doc, .invalid_connection));
    try std.testing.expectEqual(
        @as(usize, 2),
        lenient_doc.media[0].connections.len,
    );

    const mixed = prefix ++
        "c=IN IP4 192.0.2.1\r\n" ++
        "c=IN IP4 233.252.0.1/127/3\r\n";
    try expectParseError(allocator, mixed, .{}, error.InvalidConnection);

    const two_multicast = prefix ++
        "c=IN IP4 233.252.0.1/127/3\r\n" ++
        "c=IN IP4 233.252.0.2/127/3\r\n";
    var multicast_doc = try sdp.structured.parse(allocator, two_multicast);
    defer multicast_doc.deinit();
    try std.testing.expectEqual(
        @as(usize, 2),
        multicast_doc.media[0].connections.len,
    );
    try std.testing.expectEqualStrings(
        "233.252.0.1",
        multicast_doc.media[0].connections[0].base_address,
    );
    try std.testing.expectEqualStrings(
        "233.252.0.2",
        multicast_doc.media[0].connections[1].base_address,
    );

    const duplicate_session =
        "v=0\r\n" ++
        "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
        "s=Duplicate Connection\r\n" ++
        "c=IN IP4 192.0.2.1\r\n" ++
        "c=IN IP4 198.51.100.1\r\n" ++
        "t=0 0\r\n";
    try expectParseError(
        allocator,
        duplicate_session,
        .{},
        error.DuplicateField,
    );
}

test "structured SDP lenient mode recovers core fields consistently" {
    const allocator = std.testing.allocator;
    const malformed =
        "v=abc\r\n" ++
        "o=- broken\r\n" ++
        "s=Recovered Core\r\n" ++
        "c=IN IP4 192.0.2.1\r\n" ++
        "t=broken\r\n";
    var malformed_doc = try sdp.structured.parseWithOptions(allocator, malformed, .{
        .mode = .lenient,
    });
    defer malformed_doc.deinit();
    try std.testing.expectEqual(@as(usize, 3), malformed_doc.diagnostics.len);
    try std.testing.expect(hasDiagnostic(&malformed_doc, .invalid_version));
    try std.testing.expect(hasDiagnostic(&malformed_doc, .invalid_origin));
    try std.testing.expect(hasDiagnostic(&malformed_doc, .invalid_time));
    try std.testing.expectEqual(@as(u8, 0), malformed_doc.session.version);
    try std.testing.expectEqual(
        @as(usize, 0),
        malformed_doc.session.origin.session_id.len,
    );
    try std.testing.expectEqual(@as(usize, 0), malformed_doc.session.times.len);
    try std.testing.expectEqualStrings(
        "Recovered Core",
        malformed_doc.session.name,
    );
    try std.testing.expectEqual(
        sdp.structured.LineKind.invalid,
        malformed_doc.lines[0].kind,
    );
    try std.testing.expectEqual(
        sdp.structured.LineKind.invalid,
        malformed_doc.lines[1].kind,
    );
    try std.testing.expectEqual(
        sdp.structured.LineKind.invalid,
        malformed_doc.lines[4].kind,
    );

    const invalid_values =
        "v=2\r\n" ++
        "o=- not-digits 1 IN IP4 192.0.2.1\r\n" ++
        "s=Recovered Values\r\n" ++
        "c=IN IP4 192.0.2.1\r\n" ++
        "t=123 0\r\n";
    var values_doc = try sdp.structured.parseWithOptions(
        allocator,
        invalid_values,
        .{ .mode = .lenient },
    );
    defer values_doc.deinit();
    try std.testing.expectEqual(@as(usize, 3), values_doc.diagnostics.len);
    try std.testing.expect(hasDiagnostic(&values_doc, .invalid_version));
    try std.testing.expect(hasDiagnostic(&values_doc, .invalid_origin));
    try std.testing.expect(hasDiagnostic(&values_doc, .invalid_time));
    try std.testing.expectEqual(@as(u8, 2), values_doc.session.version);
    try std.testing.expectEqualStrings(
        "not-digits",
        values_doc.session.origin.session_id,
    );
    try std.testing.expectEqual(@as(usize, 1), values_doc.session.times.len);
    try std.testing.expectEqualStrings(
        "123",
        values_doc.session.times[0].start,
    );
    try std.testing.expectEqual(
        sdp.structured.LineKind.version,
        values_doc.lines[0].kind,
    );
    try std.testing.expectEqual(
        sdp.structured.LineKind.origin,
        values_doc.lines[1].kind,
    );
    try std.testing.expectEqual(
        sdp.structured.LineKind.timing,
        values_doc.lines[4].kind,
    );

    const late_timing =
        "v=0\r\n" ++
        "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
        "s=Late Timing\r\n" ++
        "c=IN IP4 192.0.2.1\r\n" ++
        "m=video 9 RTP/AVP 96\r\n" ++
        "t=0 0\r\n";
    try expectParseError(
        allocator,
        late_timing,
        .{ .mode = .lenient },
        error.MissingRequiredField,
    );

    const extra_late_timing = minimal_sdp ++
        "m=video 9 RTP/AVP 96\r\n" ++
        "t=0 0\r\n";
    var late_doc = try sdp.structured.parseWithOptions(
        allocator,
        extra_late_timing,
        .{ .mode = .lenient },
    );
    defer late_doc.deinit();
    try std.testing.expect(hasDiagnostic(&late_doc, .unexpected_field));
    try std.testing.expectEqual(@as(usize, 1), late_doc.session.times.len);
    try std.testing.expectEqual(
        sdp.structured.LineKind.invalid,
        late_doc.lines[late_doc.lines.len - 1].kind,
    );
}

test "structured SDP enforces cross-section mid and extmap scope" {
    const allocator = std.testing.allocator;
    const duplicate_mid = minimal_sdp ++
        "m=video 9 RTP/AVP 96\r\n" ++
        "a=mid:same\r\n" ++
        "m=audio 9 RTP/AVP 0\r\n" ++
        "a=mid:same\r\n";
    try expectParseError(allocator, duplicate_mid, .{}, error.DuplicateField);
    var lenient_mid = try sdp.structured.parseWithOptions(
        allocator,
        duplicate_mid,
        .{ .mode = .lenient },
    );
    defer lenient_mid.deinit();
    try std.testing.expect(hasDiagnostic(&lenient_mid, .duplicate_field));
    try std.testing.expectEqual(@as(usize, 2), lenient_mid.media.len);
    try std.testing.expectEqualStrings(
        "same",
        lenient_mid.media[0].findAttribute("mid").?.parsed.mid,
    );
    try std.testing.expect(
        lenient_mid.media[1].findAttribute("mid").?.parsed == .invalid,
    );

    const distinct_mid = minimal_sdp ++
        "m=video 9 RTP/AVP 96\r\n" ++
        "a=mid:video0\r\n" ++
        "m=audio 9 RTP/AVP 0\r\n" ++
        "a=mid:audio0\r\n";
    var distinct_doc = try sdp.structured.parse(allocator, distinct_mid);
    defer distinct_doc.deinit();
    try std.testing.expectEqualStrings(
        "video0",
        distinct_doc.media[0].findAttribute("mid").?.parsed.mid,
    );
    try std.testing.expectEqualStrings(
        "audio0",
        distinct_doc.media[1].findAttribute("mid").?.parsed.mid,
    );

    const mixed_extmap = minimal_sdp ++
        "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n" ++
        "m=video 9 RTP/AVP 96\r\n" ++
        "a=extmap:2 urn:ietf:params:rtp-hdrext:abs-send-time\r\n";
    try expectParseError(
        allocator,
        mixed_extmap,
        .{},
        error.MixedExtmapScope,
    );
    var lenient_extmap = try sdp.structured.parseWithOptions(
        allocator,
        mixed_extmap,
        .{ .mode = .lenient },
    );
    defer lenient_extmap.deinit();
    try std.testing.expect(hasDiagnostic(&lenient_extmap, .mixed_extmap_scope));
    try std.testing.expect(
        lenient_extmap.session.findAttribute("extmap").?.parsed == .extmap,
    );
    try std.testing.expect(
        lenient_extmap.media[0].findAttribute("extmap").?.parsed == .extmap,
    );
}

test "structured SDP accepts boundary forms for known attributes" {
    const allocator = std.testing.allocator;
    const input =
        minimal_sdp ++
        "k=base64:\r\n" ++
        "a=group:LS\r\n" ++
        "m=video 9 RTP/AVP 96\r\n" ++
        "a=rtpmap:96 H264/90000\r\n" ++
        "a=rtpmap:0 H264~alt/90000/2\r\n" ++
        "a=rtcp-fb:96 trr-int 100\r\n" ++
        "a=rtcp-fb:96 nack\r\n" ++
        "a=rtcp-fb:96 nack pli  \r\n" ++
        "a=rid:r1 send max-width\r\n" ++
        "a=rid:r2 send max-width=320\r\n" ++
        "a=rid:r3 send max-width=640\r\n" ++
        "a=rid:r4 recv max-width=1280\r\n" ++
        "a=simulcast:send r1;~r2,~r3 recv r4\r\n" ++
        "a=extmap:3 urn:ietf:params:rtp-hdrext:toffset fast\r\n" ++
        "a=extmap:256 urn:ietf:params:rtp-hdrext:sdes:mid\r\n" ++
        "a=extmap:5 urn:ietf:params:rtp-hdrext:custom  opaque  data \r\n" ++
        "a=candidate:c1 1 UDP 2147483647 192.0.2.1 5000 typ host\r\n" ++
        "a=candidate:c2 1 UDP 100 2001:db8::1 5000 typ host ufrag ab/cd\r\n" ++
        "m=application 9 TCP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "a=sctp-port:0\r\n" ++
        "a=max-message-size:0\r\n";
    var document = try sdp.structured.parse(allocator, input);
    defer document.deinit();
    const session_extmap_sdp =
        minimal_sdp ++
        "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n";
    var session_extmap_doc = try sdp.structured.parse(
        allocator,
        session_extmap_sdp,
    );
    defer session_extmap_doc.deinit();
    const session_extmap = session_extmap_doc.session.findAttribute(
        "extmap",
    ).?.parsed.extmap;
    try std.testing.expectEqual(@as(u16, 1), session_extmap.id);
    try std.testing.expect(session_extmap.direction == null);
    const lower_fingerprint_sdp = media_prefix ++
        "a=fingerprint:SHA-256 " ++ fingerprint_hex_lower ++ "\r\n";
    var lower_fingerprint_doc = try sdp.structured.parseWithOptions(
        allocator,
        lower_fingerprint_sdp,
        .{ .mode = .lenient },
    );
    defer lower_fingerprint_doc.deinit();
    const lower_fingerprint = lower_fingerprint_doc.media[0].findAttribute(
        "fingerprint",
    ).?.parsed.fingerprint;
    try std.testing.expectEqualStrings(
        fingerprint_hex_lower,
        lower_fingerprint.fingerprint,
    );

    try std.testing.expectEqualStrings("", document.session.key.?.value.?);
    const group = document.session.findAttribute("group").?.parsed.group;
    try std.testing.expectEqualStrings("LS", group.semantics);
    try std.testing.expectEqual(@as(usize, 0), group.tags.len);
    const video = document.media[0];
    try std.testing.expectEqualStrings(
        "send",
        @tagName(video.findAttribute("rid").?.parsed.rid.direction),
    );
    try std.testing.expectEqualStrings(
        "max-width",
        video.findAttribute("rid").?.parsed.rid.restrictions,
    );
    const simulcast = video.findAttribute("simulcast").?.parsed.simulcast;
    try std.testing.expectEqual(@as(usize, 2), simulcast.send.len);
    try std.testing.expect(!simulcast.send[0].alternatives[0].paused);
    try std.testing.expect(simulcast.send[1].alternatives[0].paused);
    try std.testing.expectEqualStrings(
        "r2",
        simulcast.send[1].alternatives[0].id,
    );
    try std.testing.expectEqualStrings(
        "r3",
        simulcast.send[1].alternatives[1].id,
    );
    try std.testing.expectEqual(@as(usize, 1), simulcast.recv.len);
    var found_token_rtpmap = false;
    for (video.attributes) |attribute| {
        switch (attribute.parsed) {
            .rtpmap => |map| {
                if (map.payload_type == 0) {
                    found_token_rtpmap = true;
                    try std.testing.expectEqualStrings("H264~alt", map.codec);
                    try std.testing.expectEqual(@as(?u16, 2), map.channels);
                    try std.testing.expectEqualStrings(
                        "2",
                        map.encoding_parameters.?,
                    );
                }
            },
            else => {},
        }
    }
    try std.testing.expect(found_token_rtpmap);
    var found_trailing_fb = false;
    for (video.attributes) |attribute| {
        switch (attribute.parsed) {
            .rtcp_fb => |parsed| {
                if (std.mem.eql(u8, parsed.feedback, "nack pli  ")) {
                    found_trailing_fb = true;
                }
            },
            else => {},
        }
    }
    try std.testing.expect(found_trailing_fb);
    const extmap = video.findAttribute("extmap").?.parsed.extmap;
    try std.testing.expectEqual(@as(u16, 3), extmap.id);
    try std.testing.expectEqualStrings(
        "fast",
        extmap.attributes.?,
    );
    var found_extmap_256 = false;
    var found_spaced_extmap = false;
    for (video.attributes) |attribute| {
        switch (attribute.parsed) {
            .extmap => |item| {
                if (item.id == 256) found_extmap_256 = true;
                if (item.id == 5) {
                    found_spaced_extmap = true;
                    try std.testing.expectEqualStrings(
                        " opaque  data ",
                        item.attributes.?,
                    );
                }
            },
            else => {},
        }
    }
    try std.testing.expect(found_extmap_256);
    try std.testing.expect(found_spaced_extmap);
    const candidate = video.findAttribute("candidate").?.parsed.candidate;
    try std.testing.expectEqual(@as(u32, 2_147_483_647), candidate.priority);
    var found_slash_ufrag = false;
    for (video.attributes) |attribute| {
        switch (attribute.parsed) {
            .candidate => |item| {
                if (std.mem.eql(u8, item.foundation, "c2")) {
                    found_slash_ufrag = true;
                    try std.testing.expectEqualStrings(
                        "2001:db8::1",
                        item.address,
                    );
                    try std.testing.expectEqualStrings(
                        "ab/cd",
                        item.ufrag.?,
                    );
                }
            },
            else => {},
        }
    }
    try std.testing.expect(found_slash_ufrag);
    try std.testing.expectEqual(
        @as(u16, 0),
        document.media[1].findAttribute("sctp-port").?.parsed.sctp_port,
    );
    try std.testing.expectEqualStrings(
        "TCP/DTLS/SCTP",
        document.media[1].protocol,
    );
    try std.testing.expectEqual(
        @as(u32, 0),
        document.media[1].findAttribute("max-message-size").?.parsed
            .max_message_size,
    );
}

test "structured SDP lenient mode preserves recoverable input" {
    const allocator = std.testing.allocator;
    const messy =
        "v=0\n" ++
        "s=Lenient Session\n" ++
        "o=- 1234567890 1 IN IP4 192.0.2.1\n" ++
        "c=IN IP4 192.0.2.1\n" ++
        "t=0 0\n" ++
        "\n" ++
        "not-a-field\n" ++
        "x=opaque\n" ++
        "m=video 9 RTP/AVP 96\n" ++
        "a=rtpmap:96 broken\n" ++
        "a=sendonly\n" ++
        "a=sendonly\n" ++
        "a=x-vendor:opaque value\n" ++
        "a=mid:video0";
    var document = try sdp.structured.parseWithOptions(allocator, messy, .{
        .mode = .lenient,
    });
    defer document.deinit();

    try std.testing.expectEqualStrings("Lenient Session", document.session.name);
    try std.testing.expectEqual(@as(usize, 14), document.lines.len);
    try std.testing.expectEqual(@as(usize, 1), document.media.len);
    try std.testing.expectEqual(@as(usize, 5), document.media[0].attributes.len);
    try std.testing.expect(document.media[0].attributes[0].parsed == .invalid);
    try std.testing.expect(document.media[0].attributes[2].parsed == .invalid);
    try std.testing.expect(document.media[0].attributes[3].parsed == .none);
    try std.testing.expectEqualStrings(
        "opaque value",
        document.media[0].attributes[3].value.?,
    );
    try std.testing.expectEqual(
        sdp.structured.LineKind.blank,
        document.lines[5].kind,
    );
    try std.testing.expectEqual(
        sdp.structured.LineKind.invalid,
        document.lines[6].kind,
    );
    try std.testing.expectEqual(
        sdp.structured.LineKind.unknown,
        document.lines[7].kind,
    );
    try std.testing.expectEqualStrings("x=opaque", document.lines[7].raw);
    try std.testing.expectEqualStrings(
        "a=mid:video0",
        document.lines[13].raw,
    );
    try std.testing.expectEqual(
        sdp.structured.DiagnosticCode.bare_lf,
        document.lines[9].diagnostic.?,
    );
    try std.testing.expectEqual(
        sdp.structured.DiagnosticCode.missing_final_crlf,
        document.lines[13].diagnostic.?,
    );

    try std.testing.expect(hasDiagnostic(&document, .bare_lf));
    try std.testing.expect(hasDiagnostic(&document, .missing_final_crlf));
    try std.testing.expect(hasDiagnostic(&document, .out_of_order_field));
    try std.testing.expect(hasDiagnostic(&document, .blank_line));
    try std.testing.expect(hasDiagnostic(&document, .invalid_line));
    try std.testing.expect(hasDiagnostic(&document, .invalid_rtpmap));
    try std.testing.expect(hasDiagnostic(&document, .duplicate_field));
    try std.testing.expect(!document.diagnostics_truncated);
    const rtpmap_diagnostic = findDiagnostic(&document, .invalid_rtpmap).?;
    try std.testing.expectEqual(@as(usize, 9), rtpmap_diagnostic.line_index);
    try std.testing.expectEqual(@as(usize, 10), rtpmap_diagnostic.line_number);
    try std.testing.expectEqualStrings(
        "a=rtpmap:96 broken",
        rtpmap_diagnostic.span.slice(messy).?,
    );
}

test "structured SDP lenient spacing normalization is documented and silent" {
    const allocator = std.testing.allocator;
    const spaced_core =
        "v=0\r\n" ++
        "o=-  1234567890  1  IN  IP4  192.0.2.1\r\n" ++
        "s=Spacing\r\n" ++
        "c=IN IP4 192.0.2.1\r\n" ++
        "t=0 0\r\n" ++
        "m=video  9  RTP/AVP  96\r\n";
    try expectParseError(allocator, spaced_core, .{}, error.InvalidOrigin);
    var core_doc = try sdp.structured.parseWithOptions(
        allocator,
        spaced_core,
        .{ .mode = .lenient },
    );
    defer core_doc.deinit();
    try std.testing.expectEqual(@as(usize, 0), core_doc.diagnostics.len);
    try std.testing.expectEqualStrings(
        "1234567890",
        core_doc.session.origin.session_id,
    );
    try std.testing.expectEqualStrings("video", core_doc.media[0].media);
    try std.testing.expectEqual(@as(u16, 9), core_doc.media[0].port);

    const spaced_attributes =
        minimal_sdp ++
        "a=group:LS  video0\r\n" ++
        "m=video 9 RTP/AVP 96\r\n" ++
        "a=extmap:1  urn:ietf:params:rtp-hdrext:sdes:mid  opaque  data \r\n" ++
        "a=rtcp-fb:96  nack\r\n" ++
        "a=rid:r1  send\r\n" ++
        "a=candidate:c1  1  UDP  100  192.0.2.1  5000  typ  host\r\n";
    var document = try sdp.structured.parseWithOptions(
        allocator,
        spaced_attributes,
        .{ .mode = .lenient },
    );
    defer document.deinit();
    try std.testing.expectEqual(@as(usize, 0), document.diagnostics.len);

    const group_attribute = document.session.findAttribute("group").?;
    try std.testing.expectEqualStrings(
        "LS  video0",
        group_attribute.value.?,
    );
    try std.testing.expectEqualStrings(
        "video0",
        group_attribute.parsed.group.tags[0],
    );
    const extmap_attribute = document.media[0].findAttribute("extmap").?;
    try std.testing.expectEqualStrings(
        "1  urn:ietf:params:rtp-hdrext:sdes:mid  opaque  data ",
        extmap_attribute.value.?,
    );
    try std.testing.expectEqualStrings(
        " opaque  data ",
        extmap_attribute.parsed.extmap.attributes.?,
    );
    const feedback_attribute = document.media[0].findAttribute("rtcp-fb").?;
    try std.testing.expectEqualStrings("96  nack", feedback_attribute.value.?);
    try std.testing.expectEqualStrings(
        "nack",
        feedback_attribute.parsed.rtcp_fb.feedback,
    );
    const rid_attribute = document.media[0].findAttribute("rid").?;
    try std.testing.expectEqualStrings("r1  send", rid_attribute.value.?);
    try std.testing.expectEqual(
        sdp.structured.RidDirection.send,
        rid_attribute.parsed.rid.direction,
    );
    const candidate_attribute = document.media[0].findAttribute(
        "candidate",
    ).?;
    try std.testing.expectEqualStrings(
        "c1  1  UDP  100  192.0.2.1  5000  typ  host",
        candidate_attribute.value.?,
    );
    try std.testing.expectEqualStrings(
        "c1",
        candidate_attribute.parsed.candidate.foundation,
    );

    try expectParseError(
        allocator,
        minimal_sdp ++ "a=group:LS  video0\r\n",
        .{},
        error.InvalidGroup,
    );
    try expectParseError(
        allocator,
        media_prefix ++
            "a=extmap:1  urn:ietf:params:rtp-hdrext:sdes:mid\r\n",
        .{},
        error.InvalidExtmap,
    );
    try expectParseError(
        allocator,
        media_prefix ++ "a=rtcp-fb:96  nack\r\n",
        .{},
        error.InvalidRtcpFeedback,
    );
    try expectParseError(
        allocator,
        media_prefix ++ "a=rid:r1  send\r\n",
        .{},
        error.InvalidRid,
    );
    try expectParseError(
        allocator,
        media_prefix ++
            "a=candidate:c1  1 UDP 100 192.0.2.1 5000 typ host\r\n",
        .{},
        error.InvalidCandidate,
    );
}

test "structured SDP document rendering normalizes line endings" {
    const allocator = std.testing.allocator;
    var lf_document = try sdp.structured.parseWithOptions(
        allocator,
        minimal_lf,
        .{ .mode = .lenient },
    );
    defer lf_document.deinit();
    const lf_rendered = try lf_document.render(allocator);
    defer allocator.free(lf_rendered);
    try std.testing.expectEqualStrings(minimal_sdp, lf_rendered);
    try std.testing.expectEqual(@as(usize, 5), lf_document.diagnostics.len);
    for (lf_document.lines) |line| {
        try std.testing.expectEqual(
            sdp.structured.DiagnosticCode.bare_lf,
            line.diagnostic.?,
        );
    }

    const missing_final = minimal_sdp[0 .. minimal_sdp.len - 2];
    try expectParseError(allocator, missing_final, .{}, error.InvalidNewline);
    var no_final_document = try sdp.structured.parseWithOptions(
        allocator,
        missing_final,
        .{ .mode = .lenient },
    );
    defer no_final_document.deinit();
    const no_final_rendered = try no_final_document.render(allocator);
    defer allocator.free(no_final_rendered);
    try std.testing.expectEqualStrings(minimal_sdp, no_final_rendered);
    try std.testing.expectEqual(
        @as(usize, 1),
        no_final_document.diagnostics.len,
    );
    for (no_final_document.lines[0..4]) |line| {
        try std.testing.expect(line.diagnostic == null);
    }
    try std.testing.expectEqual(
        sdp.structured.DiagnosticCode.missing_final_crlf,
        no_final_document.lines[4].diagnostic.?,
    );
}

test "structured SDP selects RFC 8866 and RFC 4566 compatibility" {
    const allocator = std.testing.allocator;
    const legacy_zone = minimal_sdp ++ "z=2882844526 -1h 2898848070 0\r\n";
    try expectParseError(allocator, legacy_zone, .{}, error.InvalidZone);

    var lenient_zone = try sdp.structured.parseWithOptions(
        allocator,
        legacy_zone,
        .{ .mode = .lenient },
    );
    defer lenient_zone.deinit();
    try std.testing.expect(hasDiagnostic(&lenient_zone, .invalid_zone));
    try std.testing.expectEqual(
        @as(usize, 2),
        lenient_zone.session.times[0].zones.len,
    );

    var compat_zone = try sdp.structured.parseWithOptions(
        allocator,
        legacy_zone,
        .{ .spec = .rfc4566_compat },
    );
    defer compat_zone.deinit();
    try std.testing.expectEqual(
        sdp.structured.Spec.rfc4566_compat,
        compat_zone.spec,
    );
    try std.testing.expectEqual(@as(usize, 0), compat_zone.diagnostics.len);
    try std.testing.expectEqualStrings(
        "-1h",
        compat_zone.session.times[0].zones[0].offset,
    );

    const legacy_ipv6 =
        "v=0\r\n" ++
        "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
        "s=Legacy IPv6\r\n" ++
        "c=IN IP6 1:2:3:4:5:6:7:8:9\r\n" ++
        "t=0 0\r\n";
    try expectParseError(
        allocator,
        legacy_ipv6,
        .{},
        error.InvalidConnection,
    );
    var compat_ipv6 = try sdp.structured.parseWithOptions(
        allocator,
        legacy_ipv6,
        .{ .spec = .rfc4566_compat },
    );
    defer compat_ipv6.deinit();
    try std.testing.expectEqualStrings(
        "1:2:3:4:5:6:7:8:9",
        compat_ipv6.session.connection.?.base_address,
    );

    const legacy_origin_ipv6 =
        "v=0\r\n" ++
        "o=- 1234567890 1 IN IP6 1:2:3:4:5:6:7:8:9\r\n" ++
        "s=Legacy Origin IPv6\r\n" ++
        "c=IN IP4 192.0.2.1\r\n" ++
        "t=0 0\r\n";
    try expectParseError(
        allocator,
        legacy_origin_ipv6,
        .{},
        error.InvalidOrigin,
    );
    var compat_origin_ipv6 = try sdp.structured.parseWithOptions(
        allocator,
        legacy_origin_ipv6,
        .{ .spec = .rfc4566_compat },
    );
    defer compat_origin_ipv6.deinit();
    try std.testing.expectEqualStrings(
        "1:2:3:4:5:6:7:8:9",
        compat_origin_ipv6.session.origin.unicast_address,
    );

    const invalid_v4 =
        "v=0\r\n" ++
        "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
        "s=Bad IPv4\r\n" ++
        "c=IN IP4 999.1.1.1\r\n" ++
        "t=0 0\r\n";
    try expectParseError(
        allocator,
        invalid_v4,
        .{ .spec = .rfc4566_compat },
        error.InvalidConnection,
    );

    const invalid_origin_lines = [_][]const u8{
        "o=- 1234567890 1 IN IP4 224.0.0.1",
        "o=- 1234567890 1 IN IP4 240.0.0.1",
        "o=- 1234567890 1 IN IP4 192.0.2.1/127",
        "o=- 1234567890 1 IN IP6 ff02::1",
        "o=- 1234567890 1 IN IP6 192.0.2.1",
        "o=- 1234567890 1 IN IP6 zz:zz",
    };
    for (invalid_origin_lines) |line| {
        const input = try sdpWithOrigin(allocator, line);
        defer allocator.free(input);
        try expectParseError(allocator, input, .{}, error.InvalidOrigin);
        try expectParseError(
            allocator,
            input,
            .{ .spec = .rfc4566_compat },
            error.InvalidOrigin,
        );
    }

    const legacy_candidate = media_prefix ++
        "a=candidate:c1 1 UDP 100 1:2:3:4:5:6:7:8:9 5000 typ host\r\n";
    try expectParseError(
        allocator,
        legacy_candidate,
        .{},
        error.InvalidCandidate,
    );
    var compat_candidate = try sdp.structured.parseWithOptions(
        allocator,
        legacy_candidate,
        .{ .spec = .rfc4566_compat },
    );
    defer compat_candidate.deinit();
    const candidate = compat_candidate.media[0].findAttribute(
        "candidate",
    ).?.parsed.candidate;
    try std.testing.expectEqualStrings(
        "1:2:3:4:5:6:7:8:9",
        candidate.address,
    );

    const legacy_related = media_prefix ++
        "a=candidate:c1 1 UDP 100 192.0.2.1 5000 typ srflx " ++
        "raddr 1:2:3:4:5:6:7:8:9 rport 5000\r\n";
    try expectParseError(
        allocator,
        legacy_related,
        .{},
        error.InvalidCandidate,
    );
    var compat_related = try sdp.structured.parseWithOptions(
        allocator,
        legacy_related,
        .{ .spec = .rfc4566_compat },
    );
    defer compat_related.deinit();
    const related_candidate = compat_related.media[0].findAttribute(
        "candidate",
    ).?.parsed.candidate;
    try std.testing.expectEqualStrings(
        "1:2:3:4:5:6:7:8:9",
        related_candidate.related_address.?,
    );

    const invalid_legacy_candidate = media_prefix ++
        "a=candidate:c1 1 UDP 100 zz:zz 5000 typ host\r\n";
    try expectParseError(
        allocator,
        invalid_legacy_candidate,
        .{ .spec = .rfc4566_compat },
        error.InvalidCandidate,
    );
}

test "structured SDP mirrors RFC 4566 global zones to every time description" {
    const allocator = std.testing.allocator;
    const input =
        "v=0\r\n" ++
        "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
        "s=Global Zones\r\n" ++
        "c=IN IP4 192.0.2.1\r\n" ++
        "t=0 0\r\n" ++
        "r=600 0 300\r\n" ++
        "t=3000000000 3000000600\r\n" ++
        "r=300 0 60\r\n" ++
        "z=2882844526 -1h 2898848070 0\r\n";
    var compat_document = try sdp.structured.parseWithOptions(
        allocator,
        input,
        .{ .spec = .rfc4566_compat },
    );
    defer compat_document.deinit();
    try std.testing.expectEqual(@as(usize, 2), compat_document.session.times.len);
    for (compat_document.session.times) |time| {
        try std.testing.expectEqual(@as(usize, 2), time.zones.len);
        try std.testing.expectEqualStrings("2882844526", time.zones[0].time);
        try std.testing.expectEqualStrings("-1h", time.zones[0].offset);
        try std.testing.expectEqualStrings("2898848070", time.zones[1].time);
        try std.testing.expectEqualStrings("0", time.zones[1].offset);
    }

    const rendered = try sdp.structured.renderModel(
        allocator,
        &compat_document.session,
        compat_document.media,
    );
    defer allocator.free(rendered);
    var reparsed = try sdp.structured.parse(allocator, rendered);
    defer reparsed.deinit();
    try std.testing.expectEqual(@as(usize, 2), reparsed.session.times.len);
    for (reparsed.session.times) |time| {
        try std.testing.expectEqual(@as(usize, 2), time.zones.len);
    }

    var rfc8866_document = try sdp.structured.parse(allocator, input);
    defer rfc8866_document.deinit();
    try std.testing.expectEqual(
        @as(usize, 0),
        rfc8866_document.session.times[0].zones.len,
    );
    try std.testing.expectEqual(
        @as(usize, 2),
        rfc8866_document.session.times[1].zones.len,
    );
}

test "structured SDP compat zones without repeats require repair for rendering" {
    const allocator = std.testing.allocator;
    const input = minimal_sdp ++
        "z=2882844526 -1h 2898848070 0\r\n";
    var compat_document = try sdp.structured.parseWithOptions(
        allocator,
        input,
        .{ .spec = .rfc4566_compat },
    );
    defer compat_document.deinit();
    try std.testing.expectEqual(@as(usize, 0), compat_document.diagnostics.len);
    try std.testing.expectEqual(
        @as(usize, 2),
        compat_document.session.times[0].zones.len,
    );

    const preserved = try compat_document.render(allocator);
    defer allocator.free(preserved);
    try std.testing.expectEqualStrings(input, preserved);

    try std.testing.expectError(
        error.InvalidZone,
        sdp.structured.renderModel(
            allocator,
            &compat_document.session,
            compat_document.media,
        ),
    );
}

test "structured SDP supports RFC 8285 extmap negotiation identifiers" {
    const allocator = std.testing.allocator;
    const negotiation = media_prefix ++
        "a=extmap:4096 urn:ietf:params:rtp-hdrext:sdes:mid\r\n" ++
        "a=extmap:4096 urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id\r\n" ++
        "a=extmap:4351 urn:ietf:params:rtp-hdrext:toffset\r\n";
    var document = try sdp.structured.parse(allocator, negotiation);
    defer document.deinit();
    var count_4096: usize = 0;
    var count_4351: usize = 0;
    for (document.media[0].attributes) |attribute| {
        switch (attribute.parsed) {
            .extmap => |extmap| {
                if (extmap.id == 4096) count_4096 += 1;
                if (extmap.id == 4351) count_4351 += 1;
            },
            else => {},
        }
    }
    try std.testing.expectEqual(@as(usize, 2), count_4096);
    try std.testing.expectEqual(@as(usize, 1), count_4351);

    const bad_low =
        media_prefix ++ "a=extmap:4095 urn:ietf:params:rtp-hdrext:sdes:mid\r\n";
    const bad_high =
        media_prefix ++ "a=extmap:4352 urn:ietf:params:rtp-hdrext:sdes:mid\r\n";
    try expectParseError(allocator, bad_low, .{}, error.InvalidExtmap);
    try expectParseError(allocator, bad_high, .{}, error.InvalidExtmap);

    const duplicate_low = media_prefix ++
        "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n" ++
        "a=extmap:1 urn:ietf:params:rtp-hdrext:toffset\r\n";
    try expectParseError(
        allocator,
        duplicate_low,
        .{},
        error.DuplicateField,
    );

    const duplicate_uri = media_prefix ++
        "a=extmap:1 urn:ietf:params:rtp-hdrext:toffset\r\n" ++
        "a=extmap:2 urn:ietf:params:rtp-hdrext:toffset\r\n";
    try expectParseError(
        allocator,
        duplicate_uri,
        .{},
        error.DuplicateField,
    );

    const duplicate_uri_attributes = media_prefix ++
        "a=extmap:1 urn:ietf:params:rtp-hdrext:custom opts\r\n" ++
        "a=extmap:2 urn:ietf:params:rtp-hdrext:custom opts\r\n";
    try expectParseError(
        allocator,
        duplicate_uri_attributes,
        .{},
        error.DuplicateField,
    );

    const duplicate_uri_opposite_direction = media_prefix ++
        "a=extmap:1/sendonly urn:ietf:params:rtp-hdrext:custom opts\r\n" ++
        "a=extmap:2/recvonly urn:ietf:params:rtp-hdrext:custom opts\r\n";
    try expectParseError(
        allocator,
        duplicate_uri_opposite_direction,
        .{},
        error.DuplicateField,
    );

    const duplicate_negotiation_uri = media_prefix ++
        "a=extmap:4096 urn:ietf:params:rtp-hdrext:custom\r\n" ++
        "a=extmap:4097 urn:ietf:params:rtp-hdrext:custom\r\n";
    try expectParseError(
        allocator,
        duplicate_negotiation_uri,
        .{},
        error.DuplicateField,
    );

    const same_uri_different_attributes = media_prefix ++
        "a=extmap:1 urn:ietf:params:rtp-hdrext:custom first\r\n" ++
        "a=extmap:2 urn:ietf:params:rtp-hdrext:custom second\r\n";
    var different_document = try sdp.structured.parse(
        allocator,
        same_uri_different_attributes,
    );
    defer different_document.deinit();
    try std.testing.expectEqual(
        @as(usize, 2),
        different_document.media[0].attributes.len,
    );
}

test "structured SDP enforces RFC 8285 extmap direction compatibility" {
    const allocator = std.testing.allocator;
    const DirectionCase = struct {
        stream: []const u8,
        extension: []const u8,
        allowed: bool,
    };
    const cases = [_]DirectionCase{
        .{ .stream = "sendrecv", .extension = "sendonly", .allowed = true },
        .{ .stream = "sendrecv", .extension = "recvonly", .allowed = true },
        .{ .stream = "sendrecv", .extension = "sendrecv", .allowed = true },
        .{ .stream = "sendrecv", .extension = "inactive", .allowed = true },
        .{ .stream = "sendonly", .extension = "sendonly", .allowed = true },
        .{ .stream = "sendonly", .extension = "recvonly", .allowed = false },
        .{ .stream = "sendonly", .extension = "sendrecv", .allowed = true },
        .{ .stream = "sendonly", .extension = "inactive", .allowed = true },
        .{ .stream = "recvonly", .extension = "sendonly", .allowed = false },
        .{ .stream = "recvonly", .extension = "recvonly", .allowed = true },
        .{ .stream = "recvonly", .extension = "sendrecv", .allowed = true },
        .{ .stream = "recvonly", .extension = "inactive", .allowed = true },
        .{ .stream = "inactive", .extension = "sendonly", .allowed = true },
        .{ .stream = "inactive", .extension = "recvonly", .allowed = true },
        .{ .stream = "inactive", .extension = "sendrecv", .allowed = true },
        .{ .stream = "inactive", .extension = "inactive", .allowed = true },
    };
    for (cases) |case| {
        const input = try allocator.print(
            "{s}a={s}\r\n" ++
                "a=extmap:1/{s} urn:ietf:params:rtp-hdrext:toffset\r\n",
            .{ media_prefix, case.stream, case.extension },
        );
        defer allocator.free(input);
        if (case.allowed) {
            var document = try sdp.structured.parse(allocator, input);
            document.deinit();
        } else {
            try expectParseError(allocator, input, .{}, error.InvalidExtmap);
        }
    }

    const omitted_streams = [_][]const u8{ "sendonly", "recvonly", "inactive" };
    for (omitted_streams) |stream| {
        const input = try allocator.print(
            "{s}a={s}\r\n" ++
                "a=extmap:1 urn:ietf:params:rtp-hdrext:toffset\r\n",
            .{ media_prefix, stream },
        );
        defer allocator.free(input);
        var document = try sdp.structured.parse(allocator, input);
        document.deinit();
    }

    const default_direction = media_prefix ++
        "a=extmap:1/sendonly urn:ietf:params:rtp-hdrext:toffset\r\n";
    var default_document = try sdp.structured.parse(
        allocator,
        default_direction,
    );
    defer default_document.deinit();
    try std.testing.expectEqual(
        @as(?sdp.Direction, sdp.Direction.sendonly),
        default_document.media[0].findAttribute("extmap").?.parsed.extmap
            .direction,
    );

    const inherited_conflict = minimal_sdp ++
        "a=recvonly\r\n" ++
        "m=video 9 RTP/AVP 96\r\n" ++
        "a=extmap:1/sendonly urn:ietf:params:rtp-hdrext:toffset\r\n";
    try expectParseError(
        allocator,
        inherited_conflict,
        .{},
        error.InvalidExtmap,
    );

    const session_extmap_conflict = minimal_sdp ++
        "a=recvonly\r\n" ++
        "a=extmap:1/sendonly urn:ietf:params:rtp-hdrext:toffset\r\n" ++
        "m=video 9 RTP/AVP 96\r\n";
    try expectParseError(
        allocator,
        session_extmap_conflict,
        .{},
        error.InvalidExtmap,
    );

    const multi_media_conflict = minimal_sdp ++
        "a=extmap:1/sendonly urn:ietf:params:rtp-hdrext:toffset\r\n" ++
        "m=video 9 RTP/AVP 96\r\n" ++
        "a=sendrecv\r\n" ++
        "m=video 11 RTP/AVP 96\r\n" ++
        "a=recvonly\r\n";
    try expectParseError(
        allocator,
        multi_media_conflict,
        .{},
        error.InvalidExtmap,
    );

    const media_override = minimal_sdp ++
        "a=recvonly\r\n" ++
        "m=video 9 RTP/AVP 96\r\n" ++
        "a=sendonly\r\n" ++
        "a=extmap:1/sendonly urn:ietf:params:rtp-hdrext:toffset\r\n";
    var override_document = try sdp.structured.parse(
        allocator,
        media_override,
    );
    defer override_document.deinit();
    try std.testing.expectEqual(
        @as(?sdp.Direction, sdp.Direction.sendonly),
        override_document.media[0].findAttribute("extmap").?.parsed.extmap
            .direction,
    );

    const lenient_conflict = media_prefix ++
        "a=recvonly\r\n" ++
        "a=extmap:1/sendonly urn:ietf:params:rtp-hdrext:toffset\r\n";
    var lenient_document = try sdp.structured.parseWithOptions(
        allocator,
        lenient_conflict,
        .{ .mode = .lenient },
    );
    defer lenient_document.deinit();
    const lenient_extmap_diagnostic =
        findDiagnostic(&lenient_document, .invalid_extmap).?;
    try std.testing.expect(
        lenient_document.media[0].findAttribute("extmap").?.parsed == .extmap,
    );
    try std.testing.expectEqual(
        lenient_document.media[0].findAttribute("extmap").?.line_index,
        lenient_extmap_diagnostic.line_index,
    );
}

test "structured SDP validates RFC 6544 tcptype and generic candidate extensions" {
    const allocator = std.testing.allocator;
    const udp_input = media_prefix ++
        "a=candidate:c1 1 UDP 100 192.0.2.1 5000 typ host " ++
        "ufrag a generation custom network-cost 1_0\r\n";
    var udp_document = try sdp.structured.parse(allocator, udp_input);
    defer udp_document.deinit();
    const udp = udp_document.media[0].findAttribute(
        "candidate",
    ).?.parsed.candidate;
    try std.testing.expectEqualStrings("a", udp.ufrag.?);
    try std.testing.expectEqual(@as(?u32, null), udp.generation);
    try std.testing.expectEqual(@as(?u32, null), udp.network_cost);

    const tcp_input = media_prefix ++
        "a=candidate:c1 1 TCP 100 192.0.2.1 5000 typ host " ++
        "tcptype so generation 0\r\n";
    var tcp_document = try sdp.structured.parse(allocator, tcp_input);
    defer tcp_document.deinit();
    const tcp = tcp_document.media[0].findAttribute(
        "candidate",
    ).?.parsed.candidate;
    try std.testing.expectEqualStrings("so", tcp.tcp_type.?);
    try std.testing.expectEqual(@as(?u32, 0), tcp.generation);

    const tcp_related_input = media_prefix ++
        "a=candidate:c1 1 TCP 100 192.0.2.1 5000 typ srflx " ++
        "raddr 192.0.2.2 rport 5000 tcptype passive foo bar\r\n";
    var tcp_related_document = try sdp.structured.parse(
        allocator,
        tcp_related_input,
    );
    defer tcp_related_document.deinit();
    const tcp_related = tcp_related_document.media[0].findAttribute(
        "candidate",
    ).?.parsed.candidate;
    const tcp_related_attribute =
        tcp_related_document.media[0].findAttribute("candidate").?;
    try std.testing.expectEqualStrings("passive", tcp_related.tcp_type.?);
    try std.testing.expectEqualStrings(
        "192.0.2.2",
        tcp_related.related_address.?,
    );
    try std.testing.expectEqual(@as(?u16, 5000), tcp_related.related_port);
    try std.testing.expect(std.mem.indexOf(
        u8,
        tcp_related_attribute.value.?,
        "foo bar",
    ) != null);

    const overflow_input = media_prefix ++
        "a=candidate:c1 1 UDP 100 192.0.2.1 5000 typ host " ++
        "generation 4294967296 network-cost 4294967296 unknown-ext raw\r\n";
    var overflow_document = try sdp.structured.parse(
        allocator,
        overflow_input,
    );
    defer overflow_document.deinit();
    const overflow_attribute =
        overflow_document.media[0].findAttribute("candidate").?;
    const overflow = overflow_attribute.parsed.candidate;
    try std.testing.expectEqual(@as(?u32, null), overflow.generation);
    try std.testing.expectEqual(@as(?u32, null), overflow.network_cost);
    try std.testing.expect(std.mem.indexOf(
        u8,
        overflow_attribute.value.?,
        "generation 4294967296 network-cost 4294967296",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        overflow_attribute.value.?,
        "unknown-ext raw",
    ) != null);
}

test "structured SDP validates RFC 8851 max-bpp range and precision" {
    const allocator = std.testing.allocator;
    const valid_values = [_][]const u8{
        "0.0001",
        "0.001",
        "0.5",
        "2.5",
        "47.9999",
        "48.0",
    };
    for (valid_values) |value| {
        const input = try allocator.print(
            "{s}a=rid:r1 send max-bpp={s}\r\n",
            .{ media_prefix, value },
        );
        defer allocator.free(input);
        var document = try sdp.structured.parse(allocator, input);
        defer document.deinit();
        try std.testing.expectEqual(
            @as(usize, 1),
            document.media[0].attributes.len,
        );
    }

    const invalid_values = [_][]const u8{
        "0.0000",
        "0.00001",
        "2.50000",
        "48.0001",
        "48.00001",
        "48.5",
        "49.0",
        "999.99999",
        "2.",
        ".5",
    };
    for (invalid_values) |value| {
        const input = try allocator.print(
            "{s}a=rid:r1 send max-bpp={s}\r\n",
            .{ media_prefix, value },
        );
        defer allocator.free(input);
        try expectParseError(allocator, input, .{}, error.InvalidRid);
    }
}

test "structured SDP checks simulcast rid references and directions" {
    const allocator = std.testing.allocator;
    const valid = media_prefix ++
        "a=rid:send1 send max-width=1280\r\n" ++
        "a=rid:recv1 recv max-width=640\r\n" ++
        "a=simulcast:send send1 recv recv1\r\n";
    var parsed = try sdp.structured.parse(allocator, valid);
    defer parsed.deinit();
    const simulcast = parsed.media[0].findAttribute("simulcast").?.parsed
        .simulcast;
    try std.testing.expectEqual(@as(usize, 1), simulcast.send.len);
    try std.testing.expectEqual(@as(usize, 1), simulcast.recv.len);

    const reversed_order = media_prefix ++
        "a=simulcast:send r1\r\n" ++
        "a=rid:r1 send\r\n";
    var reversed = try sdp.structured.parse(allocator, reversed_order);
    defer reversed.deinit();
    try std.testing.expectEqual(
        @as(usize, 2),
        reversed.media[0].attributes.len,
    );

    const missing = media_prefix ++ "a=simulcast:send r1\r\n";
    try expectParseError(allocator, missing, .{}, error.InvalidSimulcast);
    var lenient_missing = try sdp.structured.parseWithOptions(
        allocator,
        missing,
        .{ .mode = .lenient },
    );
    defer lenient_missing.deinit();
    try std.testing.expect(hasDiagnostic(
        &lenient_missing,
        .invalid_simulcast,
    ));
    try std.testing.expect(
        lenient_missing.media[0].findAttribute("simulcast") != null,
    );

    const missing_alternative = media_prefix ++
        "a=rid:r1 send\r\n" ++
        "a=simulcast:send r1,missing\r\n";
    try expectParseError(
        allocator,
        missing_alternative,
        .{},
        error.InvalidSimulcast,
    );

    const cross_media = minimal_sdp ++
        "m=video 9 RTP/AVP 96\r\n" ++
        "a=rid:r1 send\r\n" ++
        "m=video 11 RTP/AVP 96\r\n" ++
        "a=simulcast:send r1\r\n";
    try expectParseError(
        allocator,
        cross_media,
        .{},
        error.InvalidSimulcast,
    );

    const wrong_direction = media_prefix ++
        "a=rid:r1 recv\r\n" ++
        "a=simulcast:send r1\r\n";
    try expectParseError(
        allocator,
        wrong_direction,
        .{},
        error.InvalidSimulcast,
    );

    const reverse_direction = media_prefix ++
        "a=rid:r2 send\r\n" ++
        "a=simulcast:recv r2\r\n";
    try expectParseError(
        allocator,
        reverse_direction,
        .{},
        error.InvalidSimulcast,
    );
}

test "structured SDP enforces RTP-only attribute transport scope" {
    const allocator = std.testing.allocator;
    const sctp_prefix = minimal_sdp ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "a=sctp-port:5000\r\n";
    const invalid_lines = [_][]const u8{
        "a=rtpmap:96 H264/90000\r\n",
        "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n",
        "a=rtcp-fb:96 nack\r\n",
        "a=rid:r1 send\r\n",
        "a=simulcast:send r1\r\n",
    };
    for (invalid_lines) |line| {
        const input = try allocator.print("{s}{s}", .{ sctp_prefix, line });
        defer allocator.free(input);
        try expectParseError(allocator, input, .{}, error.InvalidAttribute);
    }

    // BUNDLE tag selection is outside this structural layer; RFC 8843 allows
    // transport multiplexing attributes on a non-RTP tagged section.
    const allowed = sctp_prefix ++
        "a=fmtp:0 generic-param=1\r\n" ++
        "a=extmap-allow-mixed\r\n" ++
        "a=rtcp-mux\r\n" ++
        "a=rtcp-mux-only\r\n";
    var parsed = try sdp.structured.parse(allocator, allowed);
    defer parsed.deinit();
    try std.testing.expectEqual(
        @as(usize, 5),
        parsed.media[0].attributes.len,
    );

    const session_extmap_sctp = minimal_sdp ++
        "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n" ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "a=sctp-port:5000\r\n";
    var session_extmap_doc = try sdp.structured.parse(
        allocator,
        session_extmap_sctp,
    );
    defer session_extmap_doc.deinit();
    try std.testing.expect(
        session_extmap_doc.session.findAttribute("extmap") != null,
    );

    const rtp = media_prefix ++
        "a=rtpmap:96 H264/90000\r\n" ++
        "a=fmtp:96 profile-level-id=42e01f\r\n" ++
        "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n" ++
        "a=rtcp-fb:96 nack\r\n" ++
        "a=rid:r1 send\r\n" ++
        "a=simulcast:send r1\r\n" ++
        "a=rtcp-mux\r\n" ++
        "a=rtcp-mux-only\r\n";
    var rtp_parsed = try sdp.structured.parse(allocator, rtp);
    defer rtp_parsed.deinit();
    try std.testing.expectEqual(
        @as(usize, 8),
        rtp_parsed.media[0].attributes.len,
    );

    const session_simulcast = minimal_sdp ++ "a=simulcast:send r1\r\n";
    try expectParseError(
        allocator,
        session_simulcast,
        .{},
        error.InvalidAttribute,
    );
    var lenient_session = try sdp.structured.parseWithOptions(
        allocator,
        session_simulcast,
        .{ .mode = .lenient },
    );
    defer lenient_session.deinit();
    try std.testing.expect(hasDiagnostic(
        &lenient_session,
        .invalid_attribute,
    ));
}

test "structured SDP lenient mode emits one diagnostic for empty fields" {
    const allocator = std.testing.allocator;
    try expectLenientSingleDiagnostic(
        allocator,
        "v=0\r\n" ++
            "o=\r\n" ++
            "s=Empty\r\n" ++
            "c=IN IP4 192.0.2.1\r\n" ++
            "t=0 0\r\n",
        .invalid_origin,
    );
    try expectLenientSingleDiagnostic(
        allocator,
        "v=0\r\n" ++
            "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
            "s=Empty\r\n" ++
            "c=\r\n" ++
            "t=0 0\r\n",
        .invalid_connection,
    );
    try expectLenientSingleDiagnostic(
        allocator,
        "v=0\r\n" ++
            "o=- 1234567890 1 IN IP4 192.0.2.1\r\n" ++
            "s=Empty\r\n" ++
            "c=IN IP4 192.0.2.1\r\n" ++
            "t=\r\n",
        .invalid_time,
    );
    try expectLenientSingleDiagnostic(
        allocator,
        minimal_sdp ++ "r=\r\n",
        .invalid_repeat,
    );
    try expectLenientSingleDiagnostic(
        allocator,
        minimal_sdp ++ "r=600 0 300\r\nz=\r\n",
        .invalid_zone,
    );
    try expectLenientSingleDiagnostic(
        allocator,
        minimal_sdp ++ "z=\r\n",
        .invalid_zone,
    );
}

test "structured SDP enforces resource limits and diagnostic bounds" {
    const allocator = std.testing.allocator;
    try expectParseError(
        allocator,
        minimal_sdp,
        .{ .limits = .{ .max_input_bytes = minimal_sdp.len - 1 } },
        error.InputTooLarge,
    );
    try expectParseError(
        allocator,
        minimal_sdp,
        .{ .limits = .{ .max_lines = 4 } },
        error.TooManyLines,
    );
    try expectParseError(
        allocator,
        minimal_sdp,
        .{ .limits = .{ .max_field_bytes = 2 } },
        error.FieldTooLong,
    );
    try expectParseError(
        allocator,
        minimal_sdp ++ "a=x:y\r\n",
        .{ .limits = .{ .max_attributes = 0 } },
        error.TooManyAttributes,
    );
    try expectParseError(
        allocator,
        minimal_sdp ++ "m=video 9 RTP/AVP 96\r\n",
        .{ .limits = .{ .max_media = 0 } },
        error.TooManyMedia,
    );
    try expectParseError(
        allocator,
        minimal_sdp,
        .{ .mode = .lenient, .limits = .{ .max_lines = 4 } },
        error.TooManyLines,
    );

    var document = try sdp.structured.parseWithOptions(allocator, minimal_lf, .{
        .mode = .lenient,
        .limits = .{ .max_diagnostics = 1 },
    });
    defer document.deinit();
    try std.testing.expectEqual(@as(usize, 1), document.diagnostics.len);
    try std.testing.expect(document.diagnostics_truncated);
}

test "structured SDP model rendering round-trips through strict parsing" {
    const allocator = std.testing.allocator;
    const emails = [_][]const u8{"ops@example.test"};
    const phones = [_][]const u8{"+1-555-0100"};
    const bandwidths = [_]sdp.structured.Bandwidth{
        .{ .bandwidth_type = "AS", .value = "512" },
        .{ .bandwidth_type = "X-VENDOR", .value = "9" },
    };
    const typed_times = [_][]const u8{ "0", "300" };
    const repeats = [_]sdp.structured.RepeatTime{
        .{ .interval = "600", .typed_times = &typed_times },
    };
    const zones = [_]sdp.structured.ZoneAdjustment{
        .{ .time = "2882844526", .offset = "-1h" },
    };
    const times = [_]sdp.structured.TimeDescription{
        .{
            .start = "0",
            .stop = "0",
            .repeats = &repeats,
            .zones = &zones,
        },
    };
    const session_attributes = [_]sdp.structured.Attribute{
        .{ .name = "ice-ufrag", .value = "abcd" },
        .{ .name = "group", .value = "LS" },
    };
    const session = sdp.structured.Session{
        .version = 0,
        .origin = .{
            .username = "-",
            .session_id = "1234567890",
            .session_version = "1",
            .net_type = "IN",
            .address_type = "IP4",
            .unicast_address = "192.0.2.1",
        },
        .name = "Rendered Session",
        .information = "Information",
        .uri = "https://example.test/session",
        .emails = &emails,
        .phones = &phones,
        .connection = .{
            .net_type = "IN",
            .address_type = "IP4",
            .address = "233.252.0.1/127",
            .base_address = "233.252.0.1",
            .ttl = 127,
        },
        .bandwidths = &bandwidths,
        .times = &times,
        .key = .{ .method = "clear", .value = "secret" },
        .attributes = &session_attributes,
    };
    const media_formats = [_][]const u8{ "96", "97" };
    const media_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
        .{ .name = "sendonly" },
        .{ .name = "rtpmap", .value = "96 H264/90000" },
        .{ .name = "fmtp", .value = "96 profile-level-id=42e01f" },
        .{ .name = "rtcp-mux" },
    };
    const media_connections = [_]sdp.structured.Connection{
        .{
            .net_type = "IN",
            .address_type = "IP4",
            .address = "233.252.0.1/127/3",
            .base_address = "233.252.0.1",
            .ttl = 127,
            .address_count = 3,
        },
    };
    const media = [_]sdp.structured.MediaDescription{
        .{
            .media = "video",
            .port = 9,
            .port_count = 2,
            .protocol = "RTP/AVP",
            .formats = &media_formats,
            .information = "Video",
            .connections = &media_connections,
            .bandwidths = &bandwidths,
            .attributes = &media_attributes,
        },
    };

    const rendered = try sdp.structured.renderModel(allocator, &session, &media);
    defer allocator.free(rendered);
    var parsed = try sdp.structured.parse(allocator, rendered);
    defer parsed.deinit();
    try std.testing.expectEqualStrings("Rendered Session", parsed.session.name);
    try std.testing.expectEqualStrings(
        "https://example.test/session",
        parsed.session.uri.?,
    );
    try std.testing.expectEqual(@as(usize, 2), parsed.session.bandwidths.len);
    try std.testing.expectEqual(@as(usize, 1), parsed.session.times.len);
    try std.testing.expectEqualStrings(
        "600",
        parsed.session.times[0].repeats[0].interval,
    );
    try std.testing.expectEqual(
        @as(usize, 2),
        parsed.session.times[0].repeats[0].typed_times.len,
    );
    try std.testing.expectEqualStrings(
        "-1h",
        parsed.session.times[0].zones[0].offset,
    );
    try std.testing.expectEqualStrings(
        "secret",
        parsed.session.key.?.value.?,
    );
    try std.testing.expectEqual(@as(usize, 1), parsed.media.len);
    try std.testing.expectEqual(@as(?u16, 2), parsed.media[0].port_count);
    try std.testing.expectEqual(
        @as(?u32, null),
        parsed.session.connection.?.address_count,
    );
    try std.testing.expectEqual(@as(usize, 1), parsed.media[0].connections.len);
    const parsed_media_connection = parsed.media[0].connections[0];
    try std.testing.expectEqualStrings(
        "233.252.0.1",
        parsed_media_connection.base_address,
    );
    try std.testing.expectEqual(@as(?u8, 127), parsed_media_connection.ttl);
    try std.testing.expectEqual(
        @as(?u32, 3),
        parsed_media_connection.address_count,
    );
    try std.testing.expectEqual(@as(usize, 5), parsed.media[0].attributes.len);
    try std.testing.expectEqualStrings(
        "video0",
        parsed.media[0].findAttribute("mid").?.parsed.mid,
    );
    const rendered_again = try parsed.render(allocator);
    defer allocator.free(rendered_again);
    try std.testing.expectEqualStrings(rendered, rendered_again);

    var bad_session = session;
    const empty_times = [_]sdp.structured.TimeDescription{};
    bad_session.times = &empty_times;
    try std.testing.expectError(
        error.MissingRequiredField,
        sdp.structured.renderModel(allocator, &bad_session, &media),
    );

    bad_session = session;
    bad_session.version = 1;
    try std.testing.expectError(
        error.InvalidVersion,
        sdp.structured.renderModel(allocator, &bad_session, &media),
    );

    bad_session = session;
    bad_session.connection = null;
    const no_media_connections = [_]sdp.structured.Connection{};
    var missing_connection_media = media;
    missing_connection_media[0].connections = &no_media_connections;
    try std.testing.expectError(
        error.MissingConnection,
        sdp.structured.renderModel(
            allocator,
            &bad_session,
            &missing_connection_media,
        ),
    );

    const zone_only_times = [_]sdp.structured.TimeDescription{
        .{ .start = "0", .stop = "0", .zones = &zones },
    };
    bad_session = session;
    bad_session.times = &zone_only_times;
    try std.testing.expectError(
        error.InvalidZone,
        sdp.structured.renderModel(allocator, &bad_session, &media),
    );

    const short_typed_times = [_][]const u8{"0"};
    const short_repeats = [_]sdp.structured.RepeatTime{
        .{ .interval = "600", .typed_times = &short_typed_times },
    };
    const short_repeat_times = [_]sdp.structured.TimeDescription{
        .{
            .start = "0",
            .stop = "0",
            .repeats = &short_repeats,
        },
    };
    bad_session = session;
    bad_session.times = &short_repeat_times;
    try std.testing.expectError(
        error.InvalidRepeat,
        sdp.structured.renderModel(allocator, &bad_session, &media),
    );

    bad_session = session;
    bad_session.connection = .{
        .net_type = "IN",
        .address_type = "IP6",
        .address = "192.0.2.1",
        .base_address = "192.0.2.1",
    };
    try std.testing.expectError(
        error.InvalidConnection,
        sdp.structured.renderModel(allocator, &bad_session, &media),
    );

    bad_session = session;
    bad_session.connection = .{
        .net_type = "IN",
        .address_type = "IP4",
        .address = "192.0.2.1/127",
        .base_address = "192.0.2.1",
    };
    try std.testing.expectError(
        error.InvalidConnection,
        sdp.structured.renderModel(allocator, &bad_session, &media),
    );

    bad_session = session;
    bad_session.connection = .{
        .net_type = "IN",
        .address_type = "IP4",
        .address = "224.0.0.1",
        .base_address = "224.0.0.1",
    };
    try std.testing.expectError(
        error.InvalidConnection,
        sdp.structured.renderModel(allocator, &bad_session, &media),
    );

    bad_session = session;
    bad_session.connection = .{
        .net_type = "IN",
        .address_type = "IP4",
        .address = "233.252.0.1/127/3",
        .base_address = "233.252.0.1",
        .ttl = 127,
        .address_count = 3,
    };
    try std.testing.expectError(
        error.InvalidConnection,
        sdp.structured.renderModel(allocator, &bad_session, &media),
    );

    const bad_media_connections = [_]sdp.structured.Connection{
        .{
            .net_type = "IN",
            .address_type = "IP4",
            .address = "192.0.2.1/127",
            .base_address = "192.0.2.1",
        },
    };
    var bad_connection_media = media;
    bad_connection_media[0].connections = &bad_media_connections;
    try std.testing.expectError(
        error.InvalidConnection,
        sdp.structured.renderModel(allocator, &session, &bad_connection_media),
    );

    bad_session = session;
    bad_session.origin.unicast_address = "224.0.0.1";
    try std.testing.expectError(
        error.InvalidOrigin,
        sdp.structured.renderModel(allocator, &bad_session, &media),
    );

    bad_session = session;
    bad_session.origin.unicast_address = "192.0.2.1/127";
    try std.testing.expectError(
        error.InvalidOrigin,
        sdp.structured.renderModel(allocator, &bad_session, &media),
    );

    bad_session = session;
    bad_session.origin.address_type = "IP6";
    bad_session.origin.unicast_address = "ff02::1";
    try std.testing.expectError(
        error.InvalidOrigin,
        sdp.structured.renderModel(allocator, &bad_session, &media),
    );

    bad_session = session;
    bad_session.origin.address_type = "IP6";
    bad_session.origin.unicast_address = "192.0.2.1";
    try std.testing.expectError(
        error.InvalidOrigin,
        sdp.structured.renderModel(allocator, &bad_session, &media),
    );

    const duplicate_attributes = [_]sdp.structured.Attribute{
        .{ .name = "rtpmap", .value = "96 H264/90000" },
        .{ .name = "rtpmap", .value = "96 VP8/90000" },
    };
    var bad_media = media;
    bad_media[0].attributes = &duplicate_attributes;
    try std.testing.expectError(
        error.DuplicateField,
        sdp.structured.renderModel(allocator, &session, &bad_media),
    );

    const duplicate_media = [_]sdp.structured.MediaDescription{
        media[0],
        media[0],
    };
    try std.testing.expectError(
        error.DuplicateField,
        sdp.structured.renderModel(allocator, &session, &duplicate_media),
    );

    const extmap_session_attributes = [_]sdp.structured.Attribute{
        .{ .name = "ice-ufrag", .value = "abcd" },
        .{ .name = "group", .value = "LS" },
        .{
            .name = "extmap",
            .value = "1 urn:ietf:params:rtp-hdrext:sdes:mid",
        },
    };
    const extmap_media_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
        .{ .name = "rtpmap", .value = "96 H264/90000" },
        .{
            .name = "extmap",
            .value = "2 urn:ietf:params:rtp-hdrext:abs-send-time",
        },
    };
    var extmap_session = session;
    extmap_session.attributes = &extmap_session_attributes;
    var extmap_media = media;
    extmap_media[0].attributes = &extmap_media_attributes;
    try std.testing.expectError(
        error.MixedExtmapScope,
        sdp.structured.renderModel(allocator, &extmap_session, &extmap_media),
    );

    const unicast_connections = [_]sdp.structured.Connection{
        .{
            .net_type = "IN",
            .address_type = "IP4",
            .address = "192.0.2.1",
            .base_address = "192.0.2.1",
        },
        .{
            .net_type = "IN",
            .address_type = "IP4",
            .address = "198.51.100.1",
            .base_address = "198.51.100.1",
        },
    };
    var multi_connection_media = media;
    multi_connection_media[0].connections = &unicast_connections;
    try std.testing.expectError(
        error.InvalidConnection,
        sdp.structured.renderModel(allocator, &session, &multi_connection_media),
    );

    const mixed_connections = [_]sdp.structured.Connection{
        unicast_connections[0],
        media_connections[0],
    };
    var mixed_connection_media = media;
    mixed_connection_media[0].connections = &mixed_connections;
    try std.testing.expectError(
        error.InvalidConnection,
        sdp.structured.renderModel(allocator, &session, &mixed_connection_media),
    );

    const multicast_connections = [_]sdp.structured.Connection{
        media_connections[0],
        .{
            .net_type = "IN",
            .address_type = "IP4",
            .address = "233.252.0.2/127/3",
            .base_address = "233.252.0.2",
            .ttl = 127,
            .address_count = 3,
        },
    };
    var multicast_media = media;
    multicast_media[0].connections = &multicast_connections;
    const multicast_rendered = try sdp.structured.renderModel(
        allocator,
        &session,
        &multicast_media,
    );
    defer allocator.free(multicast_rendered);
    var multicast_parsed = try sdp.structured.parse(allocator, multicast_rendered);
    defer multicast_parsed.deinit();
    try std.testing.expectEqual(
        @as(usize, 2),
        multicast_parsed.media[0].connections.len,
    );

    const negotiation_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
        .{
            .name = "extmap",
            .value = "4096 urn:ietf:params:rtp-hdrext:sdes:mid",
        },
        .{
            .name = "extmap",
            .value = "4096 urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id",
        },
    };
    var negotiation_media = media;
    negotiation_media[0].attributes = &negotiation_attributes;
    const negotiation_rendered = try sdp.structured.renderModel(
        allocator,
        &session,
        &negotiation_media,
    );
    defer allocator.free(negotiation_rendered);
    var negotiation_parsed = try sdp.structured.parse(
        allocator,
        negotiation_rendered,
    );
    defer negotiation_parsed.deinit();
    var negotiation_count: usize = 0;
    for (negotiation_parsed.media[0].attributes) |attribute| {
        switch (attribute.parsed) {
            .extmap => |extmap| {
                if (extmap.id == 4096) negotiation_count += 1;
            },
            else => {},
        }
    }
    try std.testing.expectEqual(@as(usize, 2), negotiation_count);

    const duplicate_extmap_uri_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
        .{
            .name = "extmap",
            .value = "1 urn:ietf:params:rtp-hdrext:custom opts",
        },
        .{
            .name = "extmap",
            .value = "2 urn:ietf:params:rtp-hdrext:custom opts",
        },
    };
    var duplicate_extmap_media = media;
    duplicate_extmap_media[0].attributes =
        &duplicate_extmap_uri_attributes;
    try std.testing.expectError(
        error.DuplicateField,
        sdp.structured.renderModel(
            allocator,
            &session,
            &duplicate_extmap_media,
        ),
    );

    const conflicting_extmap_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
        .{ .name = "recvonly" },
        .{
            .name = "extmap",
            .value = "1/sendonly urn:ietf:params:rtp-hdrext:toffset",
        },
    };
    var conflicting_extmap_media = media;
    conflicting_extmap_media[0].attributes =
        &conflicting_extmap_attributes;
    try std.testing.expectError(
        error.InvalidExtmap,
        sdp.structured.renderModel(
            allocator,
            &session,
            &conflicting_extmap_media,
        ),
    );

    const recvonly_session_attributes = [_]sdp.structured.Attribute{
        .{ .name = "recvonly" },
    };
    const sendonly_extmap_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
        .{
            .name = "extmap",
            .value = "1/sendonly urn:ietf:params:rtp-hdrext:toffset",
        },
    };
    var recvonly_session = session;
    recvonly_session.attributes = &recvonly_session_attributes;
    var sendonly_extmap_media = media;
    sendonly_extmap_media[0].attributes = &sendonly_extmap_attributes;
    try std.testing.expectError(
        error.InvalidExtmap,
        sdp.structured.renderModel(
            allocator,
            &recvonly_session,
            &sendonly_extmap_media,
        ),
    );

    const session_extmap_conflict_attributes =
        [_]sdp.structured.Attribute{
            .{ .name = "recvonly" },
            .{
                .name = "extmap",
                .value = "1/sendonly urn:ietf:params:rtp-hdrext:toffset",
            },
        };
    const no_media_extmap_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
    };
    var session_extmap_conflict = session;
    session_extmap_conflict.attributes =
        &session_extmap_conflict_attributes;
    var no_media_extmap = media;
    no_media_extmap[0].attributes = &no_media_extmap_attributes;
    try std.testing.expectError(
        error.InvalidExtmap,
        sdp.structured.renderModel(
            allocator,
            &session_extmap_conflict,
            &no_media_extmap,
        ),
    );

    const media_override_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
        .{ .name = "sendonly" },
        .{
            .name = "extmap",
            .value = "1/sendonly urn:ietf:params:rtp-hdrext:toffset",
        },
    };
    var media_override = media;
    media_override[0].attributes = &media_override_attributes;
    const override_rendered = try sdp.structured.renderModel(
        allocator,
        &recvonly_session,
        &media_override,
    );
    defer allocator.free(override_rendered);
    var override_parsed = try sdp.structured.parse(
        allocator,
        override_rendered,
    );
    defer override_parsed.deinit();
    try std.testing.expectEqual(
        @as(?sdp.Direction, sdp.Direction.sendonly),
        override_parsed.media[0].findAttribute("extmap").?.parsed.extmap
            .direction,
    );

    const duplicate_simulcast_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
        .{ .name = "simulcast", .value = "send r1;r1" },
    };
    var duplicate_simulcast_media = media;
    duplicate_simulcast_media[0].attributes =
        &duplicate_simulcast_attributes;
    try std.testing.expectError(
        error.InvalidSimulcast,
        sdp.structured.renderModel(
            allocator,
            &session,
            &duplicate_simulcast_media,
        ),
    );

    const rid_simulcast_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
        .{ .name = "rtpmap", .value = "96 H264/90000" },
        .{ .name = "rid", .value = "r1 send pt=96" },
        .{ .name = "simulcast", .value = "send r1" },
    };
    var rid_simulcast_media = media;
    rid_simulcast_media[0].attributes = &rid_simulcast_attributes;
    const rid_simulcast_rendered = try sdp.structured.renderModel(
        allocator,
        &session,
        &rid_simulcast_media,
    );
    defer allocator.free(rid_simulcast_rendered);
    var rid_simulcast_parsed = try sdp.structured.parse(
        allocator,
        rid_simulcast_rendered,
    );
    defer rid_simulcast_parsed.deinit();
    try std.testing.expectEqual(
        @as(usize, 4),
        rid_simulcast_parsed.media[0].attributes.len,
    );

    const missing_rid_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
        .{ .name = "simulcast", .value = "send r1" },
    };
    var missing_rid_media = media;
    missing_rid_media[0].attributes = &missing_rid_attributes;
    try std.testing.expectError(
        error.InvalidSimulcast,
        sdp.structured.renderModel(
            allocator,
            &session,
            &missing_rid_media,
        ),
    );

    const wrong_rid_direction_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
        .{ .name = "rid", .value = "r1 recv" },
        .{ .name = "simulcast", .value = "send r1" },
    };
    var wrong_rid_direction_media = media;
    wrong_rid_direction_media[0].attributes =
        &wrong_rid_direction_attributes;
    try std.testing.expectError(
        error.InvalidSimulcast,
        sdp.structured.renderModel(
            allocator,
            &session,
            &wrong_rid_direction_media,
        ),
    );

    const sctp_formats = [_][]const u8{"webrtc-datachannel"};
    const sctp_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "data0" },
        .{ .name = "sctp-port", .value = "5000" },
        .{ .name = "max-message-size", .value = "65536" },
    };
    const sctp_media = [_]sdp.structured.MediaDescription{
        .{
            .media = "application",
            .port = 9,
            .protocol = "UDP/DTLS/SCTP",
            .formats = &sctp_formats,
            .attributes = &sctp_attributes,
        },
    };
    const sctp_rendered = try sdp.structured.renderModel(
        allocator,
        &session,
        &sctp_media,
    );
    defer allocator.free(sctp_rendered);
    var sctp_parsed = try sdp.structured.parse(allocator, sctp_rendered);
    defer sctp_parsed.deinit();
    try std.testing.expectEqualStrings(
        "UDP/DTLS/SCTP",
        sctp_parsed.media[0].protocol,
    );

    const sctp_bundle_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "data0" },
        .{ .name = "sctp-port", .value = "5000" },
        .{ .name = "fmtp", .value = "0 generic-param=1" },
        .{ .name = "extmap-allow-mixed" },
        .{ .name = "rtcp-mux" },
        .{ .name = "rtcp-mux-only" },
    };
    var sctp_bundle_media = sctp_media;
    sctp_bundle_media[0].attributes = &sctp_bundle_attributes;
    const sctp_bundle_rendered = try sdp.structured.renderModel(
        allocator,
        &session,
        &sctp_bundle_media,
    );
    defer allocator.free(sctp_bundle_rendered);
    var sctp_bundle_parsed = try sdp.structured.parse(
        allocator,
        sctp_bundle_rendered,
    );
    defer sctp_bundle_parsed.deinit();
    try std.testing.expectEqual(
        @as(usize, 6),
        sctp_bundle_parsed.media[0].attributes.len,
    );

    const sctp_rtpmap_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "data0" },
        .{ .name = "sctp-port", .value = "5000" },
        .{ .name = "rtpmap", .value = "96 H264/90000" },
    };
    var sctp_rtpmap_media = sctp_media;
    sctp_rtpmap_media[0].attributes = &sctp_rtpmap_attributes;
    try std.testing.expectError(
        error.InvalidAttribute,
        sdp.structured.renderModel(
            allocator,
            &session,
            &sctp_rtpmap_media,
        ),
    );

    const sctp_missing_port_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "data0" },
    };
    var sctp_missing_port_media = sctp_media;
    sctp_missing_port_media[0].attributes = &sctp_missing_port_attributes;
    try std.testing.expectError(
        error.InvalidMedia,
        sdp.structured.renderModel(
            allocator,
            &session,
            &sctp_missing_port_media,
        ),
    );

    const sctp_two_formats = [_][]const u8{
        "webrtc-datachannel",
        "other",
    };
    var sctp_two_format_media = sctp_media;
    sctp_two_format_media[0].formats = &sctp_two_formats;
    try std.testing.expectError(
        error.InvalidMedia,
        sdp.structured.renderModel(
            allocator,
            &session,
            &sctp_two_format_media,
        ),
    );

    var sctp_wrong_kind_media = sctp_media;
    sctp_wrong_kind_media[0].media = "video";
    try std.testing.expectError(
        error.InvalidMedia,
        sdp.structured.renderModel(
            allocator,
            &session,
            &sctp_wrong_kind_media,
        ),
    );

    const rtp_sctp_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
        .{ .name = "sctp-port", .value = "5000" },
    };
    var rtp_sctp_media = media;
    rtp_sctp_media[0].attributes = &rtp_sctp_attributes;
    try std.testing.expectError(
        error.InvalidAttribute,
        sdp.structured.renderModel(allocator, &session, &rtp_sctp_media),
    );

    const rtp_message_size_attributes = [_]sdp.structured.Attribute{
        .{ .name = "mid", .value = "video0" },
        .{ .name = "max-message-size", .value = "65536" },
    };
    var rtp_message_size_media = media;
    rtp_message_size_media[0].attributes = &rtp_message_size_attributes;
    try std.testing.expectError(
        error.InvalidAttribute,
        sdp.structured.renderModel(
            allocator,
            &session,
            &rtp_message_size_media,
        ),
    );
}

test "structured SDP parsing tolerates every truncation and deterministic mutation" {
    const allocator = std.testing.allocator;
    const source: []const u8 = compact_sdp;
    var length: usize = 0;
    while (length <= source.len) : (length += 1) {
        const prefix = source[0..length];
        parseAndRelease(allocator, prefix, .{});
        parseAndRelease(allocator, prefix, .{ .mode = .lenient });
    }

    const replacements = [_]u8{ 0, '\r', '\n', ':', ';', '/', 0xff };
    var buffer: [compact_sdp.len]u8 = undefined;
    var position: usize = 0;
    while (position < source.len) : (position += 5) {
        for (replacements) |replacement| {
            @memcpy(buffer[0..], source);
            buffer[position] = replacement;
            parseAndRelease(allocator, buffer[0..], .{});
            parseAndRelease(allocator, buffer[0..], .{ .mode = .lenient });
        }
    }
}
