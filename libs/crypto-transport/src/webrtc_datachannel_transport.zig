const std = @import("std");
const dtls_pkg = @import("rivulet_dtls");
const dtls_handshake = dtls_pkg.handshake_state;
const dtls_srtp = @import("webrtc_dtls_srtp.zig");
const datachannel = @import("webrtc_datachannel.zig");
const sctp = @import("webrtc_sctp.zig");
const sctp_data = @import("webrtc_sctp_data.zig");
const dcep = @import("webrtc_dcep.zig");
const cipher = dtls_pkg.cipher;
const dtls_protocol = dtls_pkg.handshake;
const dtls_hello = dtls_pkg.hello;
const dtls_record = dtls_pkg.record;
const sdp = @import("webrtc_sdp.zig");

comptime {
    std.debug.assert(sctp.max_packet_bytes <= cipher.max_aes_gcm_plaintext_length);
}

/// Sans-I/O WebRTC DataChannel transport composition. It binds an established
/// DTLS 1.2 application-data channel to SCTP/DCEP traffic while leaving UDP
/// sockets, ICE, SDP and event-loop timer scheduling to transport adapters.
pub const Error = dtls_handshake.DtlsHandshakeError || datachannel.Error || error{
    RoleMismatch,
    DataChannelNotEstablished,
    UnexpectedDatagram,
};

pub const Config = struct {
    dtls: dtls_handshake.Config,
    data_channel: datachannel.Config,

    pub fn validate(self: *const Config) Error!void {
        try self.data_channel.validate();
        const dtls_role: dcep.DtlsRole = switch (self.dtls.role) {
            .client => .client,
            .server => .server,
        };
        if (self.data_channel.dtls_role != dtls_role) return error.RoleMismatch;
        const association_role: sctp.AssociationRole = switch (self.dtls.role) {
            .client => .client,
            .server => .server,
        };
        if (self.data_channel.association.role != association_role) {
            return error.RoleMismatch;
        }
    }
};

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

test "WebRTC DataChannel transport validates DTLS and DataChannel role parity" {
    const suites = [_]u16{dtls_protocol.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256};
    const profiles = [_]u16{dtls_protocol.srtp_profile_aes_128_gcm};
    var config: Config = .{
        .dtls = .{
            .role = .client,
            .local_random = @splat(1),
            .ephemeral_seed = @splat(2),
            .cipher_suites = &suites,
            .srtp_profiles = &profiles,
            .local_certificate_der = &.{},
            .local_private_key = @splat(3),
            .expected_peer_fingerprint = .{ .bytes = @splat(0x42) },
        },
        .data_channel = .{
            .association = .{
                .role = .client,
                .local_port = 5000,
                .remote_port = 5001,
                .local_verification_tag = 0x1111_1111,
                .local_initial_tsn = 100,
            },
            .dtls_role = .server,
        },
    };

    try std.testing.expectError(error.RoleMismatch, config.validate());
    config.data_channel.dtls_role = .client;
    config.data_channel.association.role = .server;
    try std.testing.expectError(error.RoleMismatch, config.validate());
    config.data_channel.association.role = .client;
    try config.validate();
}

test "WebRTC DataChannel transport runs SCTP and DCEP over DTLS application data" {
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

    var server = try WebRtcDataChannelTransport.init(allocator, .{
        .dtls = .{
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
            .peer_context = "rivulet-datachannel-peer",
            .now_unix_seconds = test_now_unix_seconds,
        },
        .data_channel = .{
            .association = .{
                .role = .server,
                .local_port = 5001,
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
                .maximum_message_bytes = 32 * 1024,
                .maximum_streams = 4,
                .maximum_fragments_per_message = 64,
            },
        },
    });
    defer server.deinit();
    var client = try WebRtcDataChannelTransport.init(allocator, .{
        .dtls = .{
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
        },
        .data_channel = .{
            .association = .{
                .role = .client,
                .local_port = 5000,
                .remote_port = 5001,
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
                .maximum_message_bytes = 32 * 1024,
                .maximum_streams = 4,
                .maximum_fragments_per_message = 64,
            },
        },
    });
    defer client.deinit();

    try std.testing.expectError(
        error.HandshakeNotEstablished,
        client.openChannel(.{ .channel_type = .reliable, .label = "early" }, 1),
    );

    var server_start = try server.startDtls();
    defer server_start.deinit(allocator);
    try std.testing.expect(server_start.handshake_datagram == null);
    var client_start = try client.startDtls();
    defer client_start.deinit(allocator);
    const client_hello = client_start.handshake_datagram orelse
        return error.TestExpectedDatagram;
    const retransmitted_hello = (try client.retransmitDtls()) orelse
        return error.TestExpectedDatagram;
    defer allocator.free(retransmitted_hello);
    try std.testing.expectEqualSlices(u8, client_hello, retransmitted_hello);

    var server_hvr = try server.handleDatagram(client_hello, 10);
    defer server_hvr.deinit(allocator);
    const hvr = server_hvr.handshake_datagram orelse return error.TestExpectedDatagram;
    var client_second_hello = try client.handleDatagram(hvr, 20);
    defer client_second_hello.deinit(allocator);
    const second_hello = client_second_hello.handshake_datagram orelse
        return error.TestExpectedDatagram;
    var server_flight = try server.handleDatagram(second_hello, 30);
    defer server_flight.deinit(allocator);
    const server_flight_wire = server_flight.handshake_datagram orelse
        return error.TestExpectedDatagram;
    var client_flight = try client.handleDatagram(server_flight_wire, 40);
    defer client_flight.deinit(allocator);
    const client_flight_wire = client_flight.handshake_datagram orelse
        return error.TestExpectedDatagram;
    var server_finished = try server.handleDatagram(client_flight_wire, 50);
    defer server_finished.deinit(allocator);
    try std.testing.expect(server_finished.dtls_completed);
    try std.testing.expect(server.dtlsEstablished());
    try std.testing.expect(!server.dataChannelEstablished());
    try std.testing.expect(server_finished.datagrams.len == 0);
    const server_finished_wire = server_finished.handshake_datagram orelse
        return error.TestExpectedDatagram;

    var client_done = try client.handleDatagram(server_finished_wire, 60);
    defer client_done.deinit(allocator);
    try std.testing.expect(client_done.dtls_completed);
    try std.testing.expect(client.dtlsEstablished());
    try std.testing.expect(!client.dataChannelEstablished());
    try std.testing.expect(client_done.handshake_datagram == null);
    try std.testing.expectEqual(@as(usize, 1), client_done.datagrams.len);
    try std.testing.expectError(
        error.DataChannelNotEstablished,
        client.openChannel(.{ .channel_type = .reliable, .label = "early" }, 65),
    );

    var server_init = try server.handleDatagram(client_done.datagrams[0], 70);
    defer server_init.deinit(allocator);
    try std.testing.expect(!server_init.association_completed);
    try std.testing.expect(!server_init.data_channel_established);
    try std.testing.expectEqual(@as(usize, 1), server_init.datagrams.len);
    var client_cookie_echo = try client.handleDatagram(server_init.datagrams[0], 80);
    defer client_cookie_echo.deinit(allocator);
    try std.testing.expect(!client_cookie_echo.association_completed);
    try std.testing.expectEqual(@as(usize, 1), client_cookie_echo.datagrams.len);
    var server_cookie_ack = try server.handleDatagram(client_cookie_echo.datagrams[0], 90);
    defer server_cookie_ack.deinit(allocator);
    try std.testing.expect(server_cookie_ack.association_completed);
    try std.testing.expect(server_cookie_ack.data_channel_established);
    try std.testing.expectEqual(@as(usize, 1), server_cookie_ack.datagrams.len);
    var client_established = try client.handleDatagram(server_cookie_ack.datagrams[0], 100);
    defer client_established.deinit(allocator);
    try std.testing.expect(client_established.association_completed);
    try std.testing.expect(client_established.data_channel_established);
    try std.testing.expectEqual(@as(usize, 0), client_established.datagrams.len);
    try std.testing.expect(client.dataChannelEstablished());
    try std.testing.expect(server.dataChannelEstablished());

    var opened = try client.openChannel(.{
        .channel_type = .reliable,
        .label = "chat",
        .protocol = "text",
    }, 110);
    defer opened.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 0), opened.stream_id);
    const open_record = try dtls_record.parseExactRecord(opened.packet.datagram);
    try std.testing.expectEqual(dtls_record.ContentType.application_data, open_record.content_type);
    try std.testing.expectEqual(@as(u16, 1), open_record.epoch);
    var server_open = try server.handleDatagram(opened.packet.datagram, 120);
    defer server_open.deinit(allocator);
    try std.testing.expect(server_open.datagrams.len >= 1);
    for (server_open.datagrams) |wire| {
        var client_reply = try client.handleDatagram(wire, 130);
        defer client_reply.deinit(allocator);
        for (client_reply.datagrams) |client_wire| {
            var server_sack = try server.handleDatagram(client_wire, 135);
            defer server_sack.deinit(allocator);
            try std.testing.expectEqual(@as(usize, 0), server_sack.datagrams.len);
        }
    }
    try std.testing.expectEqual(dcep.ChannelState.open, client.channel(0).?.state);
    try std.testing.expectEqual(dcep.ChannelState.open, server.channel(0).?.state);

    const payload = try allocator.alloc(u8, 300);
    defer allocator.free(payload);
    for (payload, 0..) |*byte, index| byte.* = @intCast('a' + (index % 26));
    var fragmented = try client.sendMessage(.{
        .stream_id = 0,
        .kind = .string,
        .user_data = payload,
        .maximum_fragment_bytes = 128,
    }, 140);
    defer fragmented.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 3), fragmented.packets.len);
    var fragmented_delivered = false;
    for (fragmented.packets) |packet| {
        var server_packet = try server.handleDatagram(packet.datagram, 150);
        defer server_packet.deinit(allocator);
        for (server_packet.datagrams) |wire| {
            var client_ack = try client.handleDatagram(wire, 160);
            defer client_ack.deinit(allocator);
        }
        if (server_packet.received.len != 0) {
            try std.testing.expectEqual(@as(usize, 1), server_packet.received.len);
            try std.testing.expectEqual(@as(u16, 0), server_packet.received[0].stream_id);
            try std.testing.expectEqual(
                @as(u32, sctp.ppid_webrtc_string),
                server_packet.received[0].ppid,
            );
            try std.testing.expectEqualStrings(payload, server_packet.received[0].user_data);
            fragmented_delivered = true;
        }
    }
    try std.testing.expect(fragmented_delivered);

    const large_payload = try allocator.alloc(u8, sctp_data.max_fragment_payload);
    defer allocator.free(large_payload);
    @memset(large_payload, 0x5a);
    var large = try client.sendMessage(.{
        .stream_id = 0,
        .kind = .binary,
        .user_data = large_payload,
    }, 170);
    defer large.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), large.packets.len);
    const large_record = try dtls_record.parseExactRecord(large.packets[0].datagram);
    try std.testing.expectEqual(
        @as(usize, dtls_record.max_record_payload),
        large_record.fragment.len,
    );
    var server_large = try server.handleDatagram(large.packets[0].datagram, 180);
    defer server_large.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), server_large.received.len);
    try std.testing.expectEqual(
        @as(u32, sctp.ppid_webrtc_binary),
        server_large.received[0].ppid,
    );
    try std.testing.expectEqualStrings(large_payload, server_large.received[0].user_data);
    for (server_large.datagrams) |wire| {
        var client_ack = try client.handleDatagram(wire, 190);
        defer client_ack.deinit(allocator);
    }
    try std.testing.expect(client.nextRetransmitDeadlineUs() == null);

    const retransmit_payload = "retransmit over DTLS";
    var pending = try client.sendMessage(.{
        .stream_id = 0,
        .kind = .string,
        .user_data = retransmit_payload,
    }, 200);
    defer pending.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), pending.packets.len);
    const deadline = client.nextRetransmitDeadlineUs() orelse
        return error.TestExpectedDeadline;
    try std.testing.expectEqual(@as(u64, 100_200), deadline);
    try std.testing.expect((try client.pollRetransmit(deadline - 1)) == null);
    var retransmitted = (try client.pollRetransmit(deadline)) orelse
        return error.TestExpectedDatagram;
    defer retransmitted.deinit(allocator);
    try std.testing.expectEqual(pending.packets[0].tsn, retransmitted.tsn);
    var server_retransmit = try server.handleDatagram(
        retransmitted.datagram,
        deadline + 10,
    );
    defer server_retransmit.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), server_retransmit.received.len);
    try std.testing.expectEqualStrings(
        retransmit_payload,
        server_retransmit.received[0].user_data,
    );
    for (server_retransmit.datagrams) |wire| {
        var client_ack = try client.handleDatagram(wire, deadline + 20);
        defer client_ack.deinit(allocator);
    }
    try std.testing.expect(client.nextRetransmitDeadlineUs() == null);

    var once = try client.sendMessage(.{
        .stream_id = 0,
        .kind = .binary,
        .user_data = "once",
    }, 300);
    defer once.deinit(allocator);
    var first_once = try server.handleDatagram(once.packets[0].datagram, 310);
    defer first_once.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), first_once.received.len);
    try std.testing.expectEqualStrings("once", first_once.received[0].user_data);
    for (first_once.datagrams) |wire| {
        var client_ack = try client.handleDatagram(wire, 320);
        defer client_ack.deinit(allocator);
    }
    var replayed = try server.handleDatagram(once.packets[0].datagram, 330);
    defer replayed.deinit(allocator);
    try std.testing.expect(replayed.handshake_datagram == null);
    try std.testing.expectEqual(@as(usize, 0), replayed.datagrams.len);
    try std.testing.expectEqual(@as(usize, 0), replayed.received.len);
    try std.testing.expectEqual(@as(usize, 0), replayed.data_chunks);
    try std.testing.expect(server.dtlsEstablished());

    var tamper_source = try client.sendMessage(.{
        .stream_id = 0,
        .kind = .binary,
        .user_data = "tamper source",
    }, 350);
    defer tamper_source.deinit(allocator);

    var close = try client.closeChannel(0, 390);
    defer close.deinit(allocator);
    var server_close = try server.handleDatagram(close.datagram, 400);
    defer server_close.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), server_close.datagrams.len);
    var client_close = try client.handleDatagram(server_close.datagrams[0], 410);
    defer client_close.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), client_close.closed_streams.len);
    try std.testing.expectEqual(@as(u16, 0), client_close.closed_streams[0]);
    try std.testing.expectEqual(@as(usize, 1), client_close.datagrams.len);
    var server_close_done = try server.handleDatagram(client_close.datagrams[0], 420);
    defer server_close_done.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), server_close_done.closed_streams.len);
    try std.testing.expectEqual(@as(u16, 0), server_close_done.closed_streams[0]);
    try std.testing.expectEqual(@as(usize, 0), server_close_done.datagrams.len);
    try std.testing.expect(client.channel(0) == null);
    try std.testing.expect(server.channel(0) == null);

    const tampered = try allocator.dupe(u8, tamper_source.packets[0].datagram);
    defer allocator.free(tampered);
    tampered[tampered.len - 1] ^= 1;
    try std.testing.expectError(
        error.AuthenticationFailed,
        server.handleDatagram(tampered, 500),
    );
    try std.testing.expect(!server.dtlsEstablished());
}

pub const Outcome = struct {
    /// Immediate raw DTLS handshake/retransmission datagram, when present.
    handshake_datagram: ?[]u8 = null,
    /// Owned encrypted DTLS application-data records carrying SCTP packets.
    datagrams: [][]u8 = &.{},
    received: []datachannel.ReceivedMessage = &.{},
    closed_streams: []u16 = &.{},
    dtls_completed: bool = false,
    association_completed: bool = false,
    data_channel_established: bool = false,
    data_chunks: usize = 0,
    duplicates: usize = 0,
    buffered_out_of_order: usize = 0,
    dropped_out_of_order: usize = 0,
    sacked_sent_chunks: usize = 0,
    close_failures: usize = 0,

    pub fn deinit(self: *Outcome, allocator: std.mem.Allocator) void {
        if (self.handshake_datagram) |bytes| allocator.free(bytes);
        for (self.datagrams) |bytes| allocator.free(bytes);
        if (self.datagrams.len != 0) allocator.free(self.datagrams);
        for (self.received) |*message| message.deinit(allocator);
        if (self.received.len != 0) allocator.free(self.received);
        if (self.closed_streams.len != 0) allocator.free(self.closed_streams);
        self.* = undefined;
    }
};

pub const OutboundDatagram = struct {
    datagram: []u8,
    tsn: u32,

    pub fn deinit(self: *OutboundDatagram, allocator: std.mem.Allocator) void {
        allocator.free(self.datagram);
        self.* = undefined;
    }
};

pub const OpenChannelOutcome = struct {
    stream_id: u16,
    packet: OutboundDatagram,

    pub fn deinit(self: *OpenChannelOutcome, allocator: std.mem.Allocator) void {
        self.packet.deinit(allocator);
        self.* = undefined;
    }
};

pub const CloseChannelOutcome = struct {
    stream_id: u16,
    request_sequence: u32,
    datagram: []u8,

    pub fn deinit(self: *CloseChannelOutcome, allocator: std.mem.Allocator) void {
        allocator.free(self.datagram);
        self.* = undefined;
    }
};

pub const SendMessageOutcome = struct {
    packets: []OutboundDatagram,

    pub fn deinit(self: *SendMessageOutcome, allocator: std.mem.Allocator) void {
        for (self.packets) |*packet| packet.deinit(allocator);
        if (self.packets.len != 0) allocator.free(self.packets);
        self.* = undefined;
    }
};

pub const WebRtcDataChannelTransport = struct {
    allocator: std.mem.Allocator,
    dtls: dtls_handshake.DtlsHandshake,
    data_channel: datachannel.DataChannelSession,
    data_channel_started: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        config: Config,
    ) Error!WebRtcDataChannelTransport {
        try config.validate();
        var dtls = try dtls_handshake.DtlsHandshake.init(allocator, config.dtls);
        errdefer dtls.deinit();
        var data_channel = try datachannel.DataChannelSession.init(
            allocator,
            config.data_channel,
        );
        errdefer data_channel.deinit();
        return .{
            .allocator = allocator,
            .dtls = dtls,
            .data_channel = data_channel,
        };
    }

    pub fn deinit(self: *WebRtcDataChannelTransport) void {
        self.data_channel.deinit();
        self.dtls.deinit();
        self.* = undefined;
    }

    pub fn startDtls(self: *WebRtcDataChannelTransport) Error!Outcome {
        var dtls_outcome = try self.dtls.start();
        defer dtls_outcome.deinit(self.allocator);
        var outcome: Outcome = .{};
        errdefer outcome.deinit(self.allocator);
        if (dtls_outcome.completed and !self.data_channel_started) {
            try self.startDataChannel(&outcome);
        }
        if (dtls_outcome.datagram) |wire| {
            outcome.handshake_datagram = wire;
            dtls_outcome.datagram = null;
        }
        if (dtls_outcome.application_data != null) return error.UnexpectedDatagram;
        return outcome;
    }

    pub fn retransmitDtls(self: *WebRtcDataChannelTransport) Error!?[]u8 {
        return self.dtls.retransmit();
    }

    pub fn handleDatagram(
        self: *WebRtcDataChannelTransport,
        input: []const u8,
        now_us: u64,
    ) Error!Outcome {
        if (input.len == 0) return error.UnexpectedDatagram;
        const was_dtls_established = self.dtls.isEstablished();
        var dtls_outcome = try self.dtls.handleDatagram(input);
        defer dtls_outcome.deinit(self.allocator);
        var outcome: Outcome = .{
            .dtls_completed = !was_dtls_established and self.dtls.isEstablished(),
        };
        errdefer outcome.deinit(self.allocator);

        if (self.dtls.isEstablished() and !self.data_channel_started) {
            try self.startDataChannel(&outcome);
        }
        if (dtls_outcome.application_data) |plaintext| {
            if (!self.data_channel_started) return error.DataChannelNotEstablished;
            var session_outcome = try self.data_channel.handlePacket(plaintext, now_us);
            defer session_outcome.deinit(self.allocator);
            try self.absorbSessionOutcome(&session_outcome, &outcome);
        }
        if (dtls_outcome.datagram) |wire| {
            outcome.handshake_datagram = wire;
            dtls_outcome.datagram = null;
        }
        return outcome;
    }

    pub fn openChannel(
        self: *WebRtcDataChannelTransport,
        message: dcep.OpenMessage,
        now_us: u64,
    ) Error!OpenChannelOutcome {
        try self.requireDataChannel();
        var raw = try self.data_channel.openChannel(message, now_us);
        defer raw.deinit(self.allocator);
        const encrypted = try self.dtls.protectApplicationData(
            self.allocator,
            raw.data.datagram,
        );
        return .{
            .stream_id = raw.stream_id,
            .packet = .{ .datagram = encrypted, .tsn = raw.data.tsn },
        };
    }

    pub fn sendMessage(
        self: *WebRtcDataChannelTransport,
        request: datachannel.SendMessageRequest,
        now_us: u64,
    ) Error!SendMessageOutcome {
        try self.requireDataChannel();
        var raw = try self.data_channel.sendMessage(request, now_us);
        defer raw.deinit(self.allocator);
        if (raw.packets.len == 0) return .{ .packets = &.{} };
        const packets = try self.allocator.alloc(OutboundDatagram, raw.packets.len);
        var count: usize = 0;
        errdefer {
            for (packets[0..count]) |*packet| packet.deinit(self.allocator);
            self.allocator.free(packets);
        }
        for (raw.packets, 0..) |packet, index| {
            const encrypted = try self.dtls.protectApplicationData(
                self.allocator,
                packet.datagram,
            );
            packets[index] = .{ .datagram = encrypted, .tsn = packet.tsn };
            count += 1;
        }
        return .{ .packets = packets };
    }

    pub fn closeChannel(
        self: *WebRtcDataChannelTransport,
        stream_id: u16,
        now_us: u64,
    ) Error!CloseChannelOutcome {
        try self.requireDataChannel();
        var raw = try self.data_channel.closeChannel(stream_id, now_us);
        defer raw.deinit(self.allocator);
        const encrypted = try self.dtls.protectApplicationData(
            self.allocator,
            raw.datagram,
        );
        return .{
            .stream_id = raw.stream_id,
            .request_sequence = raw.request_sequence,
            .datagram = encrypted,
        };
    }

    pub fn pollRetransmit(
        self: *WebRtcDataChannelTransport,
        now_us: u64,
    ) Error!?OutboundDatagram {
        var raw = (try self.data_channel.pollRetransmit(now_us)) orelse return null;
        defer raw.deinit(self.allocator);
        const encrypted = try self.dtls.protectApplicationData(
            self.allocator,
            raw.datagram,
        );
        return .{ .datagram = encrypted, .tsn = raw.tsn };
    }

    pub fn nextRetransmitDeadlineUs(
        self: *const WebRtcDataChannelTransport,
    ) ?u64 {
        return self.data_channel.nextRetransmitDeadlineUs();
    }

    pub fn dtlsEstablished(self: *const WebRtcDataChannelTransport) bool {
        return self.dtls.isEstablished();
    }

    pub fn dataChannelEstablished(
        self: *const WebRtcDataChannelTransport,
    ) bool {
        return self.data_channel.isEstablished();
    }

    pub fn channel(
        self: *const WebRtcDataChannelTransport,
        stream_id: u16,
    ) ?*const dcep.Channel {
        return self.data_channel.channel(stream_id);
    }

    pub fn channelCount(self: *const WebRtcDataChannelTransport) usize {
        return self.data_channel.channelCount();
    }

    fn requireDataChannel(self: *const WebRtcDataChannelTransport) Error!void {
        if (!self.dtls.isEstablished()) return error.HandshakeNotEstablished;
        if (!self.data_channel.isEstablished()) return error.DataChannelNotEstablished;
    }

    fn startDataChannel(self: *WebRtcDataChannelTransport, outcome: *Outcome) Error!void {
        var session_outcome = try self.data_channel.start();
        defer session_outcome.deinit(self.allocator);
        self.data_channel_started = true;
        try self.absorbSessionOutcome(&session_outcome, outcome);
    }

    fn absorbSessionOutcome(
        self: *WebRtcDataChannelTransport,
        source: *datachannel.SessionOutcome,
        destination: *Outcome,
    ) Error!void {
        destination.association_completed =
            destination.association_completed or source.handshake_completed;
        destination.data_channel_established =
            destination.data_channel_established or source.established;
        destination.data_chunks += source.data_chunks;
        destination.duplicates += source.duplicates;
        destination.buffered_out_of_order += source.buffered_out_of_order;
        destination.dropped_out_of_order += source.dropped_out_of_order;
        destination.sacked_sent_chunks += source.sacked_sent_chunks;
        destination.close_failures += source.close_failures;

        try self.appendEncryptedDatagrams(destination, source.datagrams);
        try self.appendReceived(destination, &source.received);
        try self.appendClosedStreams(destination, &source.closed_streams);
    }

    fn appendEncryptedDatagrams(
        self: *WebRtcDataChannelTransport,
        destination: *Outcome,
        raw_datagrams: []const []u8,
    ) Error!void {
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
            combined[index] = try self.dtls.protectApplicationData(
                self.allocator,
                raw,
            );
            encrypted_count += 1;
        }
        if (existing_len != 0) self.allocator.free(destination.datagrams);
        destination.datagrams = combined;
    }

    fn appendReceived(
        self: *WebRtcDataChannelTransport,
        destination: *Outcome,
        incoming: *[]datachannel.ReceivedMessage,
    ) Error!void {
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

    fn appendClosedStreams(
        self: *WebRtcDataChannelTransport,
        destination: *Outcome,
        incoming: *[]u16,
    ) Error!void {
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
};
