const std = @import("std");
const srtp = @import("rivulet_srtp");
const rtp = @import("rivulet_rtp");
const rtcp = @import("rivulet_rtcp");

fn rtpIv(
    salt: [srtp.salt_length]u8,
    ssrc: u32,
    roc: u32,
    sequence: u16,
) [12]u8 {
    var iv: [12]u8 = salt;
    var mask: [12]u8 = @splat(0);
    std.mem.writeInt(u32, mask[2..6], ssrc, .big);
    std.mem.writeInt(u32, mask[6..10], roc, .big);
    std.mem.writeInt(u16, mask[10..12], sequence, .big);
    for (&iv, mask) |*byte, value| byte.* ^= value;
    return iv;
}

fn srtcpIv(
    salt: [srtp.salt_length]u8,
    ssrc: u32,
    index: u31,
) [12]u8 {
    var iv: [12]u8 = salt;
    var value: [12]u8 = @splat(0);
    std.mem.writeInt(u32, value[2..6], ssrc, .big);
    std.mem.writeInt(u32, value[8..12], @as(u32, index), .big);
    for (&iv, value) |*byte, mask| byte.* ^= mask;
    return iv;
}

fn makeRtp(sequence: u16, timestamp: u32, payload: []const u8) ![]u8 {
    return rtp.encode(std.testing.allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = sequence,
        .timestamp = timestamp,
        .ssrc = 0x1234_5678,
        .payload = payload,
    });
}

fn makeRtpWithSsrc(sequence: u16, timestamp: u32, ssrc: u32, payload: []const u8) ![]u8 {
    return rtp.encode(std.testing.allocator, .{
        .marker = true,
        .payload_type = 96,
        .sequence = sequence,
        .timestamp = timestamp,
        .ssrc = ssrc,
        .payload = payload,
    });
}

fn zeroConfig() srtp.Config {
    return srtp.Config.aes128(@splat(0), @splat(0));
}

test "SRTP AES-128-GCM protects and unprotects RTP payloads" {
    const allocator = std.testing.allocator;
    const key: [srtp.key_length]u8 = @splat(0x11);
    const salt: [srtp.salt_length]u8 = @splat(0x22);
    var send = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer send.deinit();
    var receive = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer receive.deinit();

    const plaintext_rtp = try makeRtp(1, 90_000, "encrypted-media");
    defer allocator.free(plaintext_rtp);
    const protected = try send.protectRtp(allocator, plaintext_rtp);
    defer allocator.free(protected);
    try std.testing.expectEqual(plaintext_rtp.len + srtp.tag_length, protected.len);

    const plaintext = try receive.unprotectRtp(allocator, protected);
    defer allocator.free(plaintext);
    const original = try rtp.parse(plaintext_rtp);
    try std.testing.expectEqualSlices(u8, original.payload, plaintext);
    try std.testing.expectEqual(@as(u64, 1), send.protected_packets);
    try std.testing.expectEqual(@as(u64, 1), receive.unprotected_packets);

    try std.testing.expectError(error.ReplayRejected, receive.unprotectRtp(allocator, protected));
}

test "SRTP preserves encrypted RTP padding-only packets" {
    const allocator = std.testing.allocator;
    const key: [srtp.key_length]u8 = @splat(0x33);
    const salt: [srtp.salt_length]u8 = @splat(0x44);
    var send = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer send.deinit();
    var receive_datagram = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer receive_datagram.deinit();
    var receive_payload = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer receive_payload.deinit();

    const padded = try rtp.encode(allocator, .{
        .marker = false,
        .payload_type = 96,
        .sequence = 7,
        .timestamp = 90_000,
        .ssrc = 0x1234_5678,
        .payload = &.{},
        .padding_bytes = 4,
    });
    defer allocator.free(padded);
    const protected = try send.protectRtp(allocator, padded);
    defer allocator.free(protected);
    try std.testing.expectEqual(padded.len + srtp.tag_length, protected.len);

    const datagram = try receive_datagram.unprotectRtpDatagram(allocator, protected);
    defer allocator.free(datagram);
    try std.testing.expectEqualSlices(u8, padded, datagram);
    const parsed = try rtp.parse(datagram);
    try std.testing.expectEqual(@as(usize, 0), parsed.payload.len);
    try std.testing.expectEqual(@as(u8, 4), parsed.padding_bytes);

    const payload = try receive_payload.unprotectRtp(allocator, protected);
    defer allocator.free(payload);
    try std.testing.expectEqual(@as(usize, 0), payload.len);
}

test "SRTP and SRTCP AES-GCM IVs match RFC 7714 layout" {
    const salt: [srtp.salt_length]u8 = .{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
    };
    const srtp_iv = rtpIv(salt, 0x1234_5678, 0x9ABC_DEF0, 0x1357);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x01, 0x10, 0x37, 0x52, 0x7D, 0x9C, 0xBB, 0xD6, 0xF9, 0x19, 0x5C },
        &srtp_iv,
    );

    const srtcp_iv = srtcpIv(salt, 0x1234_5678, 0x1ABC_DEF0);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x01, 0x10, 0x37, 0x52, 0x7D, 0x06, 0x07, 0x12, 0xB5, 0xD4, 0xFB },
        &srtcp_iv,
    );
}

test "SRTP AES-128-GCM golden packet matches RFC 7714 IV layout" {
    const allocator = std.testing.allocator;
    const key: [srtp.key_length]u8 = .{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    };
    const salt: [srtp.salt_length]u8 = .{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
    };
    var send = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer send.deinit();

    const packet = try makeRtp(0x1357, 0x0102_0304, "rivulet");
    defer allocator.free(packet);
    const protected = try send.protectRtp(allocator, packet);
    defer allocator.free(protected);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0x80, 0xE0, 0x13, 0x57, 0x01, 0x02, 0x03, 0x04, 0x12, 0x34, 0x56, 0x78,
            0xA0, 0xDB, 0x39, 0x18, 0x45, 0x50, 0x19, 0x49, 0xBB, 0x6C, 0x0A, 0x80,
            0x63, 0x25, 0xF5, 0x80, 0xA6, 0xE4, 0x84, 0x94, 0x2B, 0xE3, 0x04,
        },
        protected,
    );

    var receive = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer receive.deinit();
    const plaintext = try receive.unprotectRtp(allocator, protected);
    defer allocator.free(plaintext);
    try std.testing.expectEqualSlices(u8, "rivulet", plaintext);
}

test "SRTP AES-256-GCM golden packet matches RFC 7714 IV layout" {
    const allocator = std.testing.allocator;
    const key: [srtp.key_length_256]u8 = .{
        0xB7, 0xA4, 0x35, 0xCE, 0x45, 0x44, 0x63, 0xB7,
        0x60, 0xDC, 0x82, 0xC8, 0x38, 0x46, 0x8A, 0x11,
        0x5C, 0x69, 0x96, 0x25, 0xAF, 0x4B, 0x93, 0xA0,
        0xF8, 0x22, 0x0A, 0x2A, 0x61, 0x19, 0xC5, 0xD0,
    };
    const salt: [srtp.salt_length]u8 = .{
        0x94, 0x4B, 0xD2, 0x1C, 0x26, 0x8A,
        0x96, 0x2C, 0xD0, 0x9C, 0x67, 0x4A,
    };
    const plain_rtp = [_]u8{
        0x80, 0x0F, 0x12, 0x34, 0xDE, 0xCA, 0xFB, 0xAD, 0xCA, 0xFE, 0xBA, 0xBE,
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0xAB, 0xAB, 0xAB, 0xAB,
    };
    const expected_rtp = [_]u8{
        0x80, 0x0F, 0x12, 0x34, 0xDE, 0xCA, 0xFB, 0xAD, 0xCA, 0xFE, 0xBA, 0xBE,
        0x0A, 0xF7, 0xF2, 0x1E, 0x8A, 0x90, 0xBD, 0xAD, 0x7A, 0x42, 0x5C, 0x9C,
        0x31, 0xED, 0x4B, 0xB1, 0xD9, 0x02, 0x38, 0x91, 0x7E, 0x73, 0x90, 0xA2,
        0x79, 0x35, 0x00, 0xE1, 0x68, 0x1A, 0xCA, 0xEA,
    };
    var send = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes256(key, salt));
    defer send.deinit();
    const protected_rtp = try send.protectRtp(allocator, &plain_rtp);
    defer allocator.free(protected_rtp);
    try std.testing.expectEqualSlices(u8, &expected_rtp, protected_rtp);

    const tampered_rtp = try allocator.dupe(u8, protected_rtp);
    defer allocator.free(tampered_rtp);
    tampered_rtp[tampered_rtp.len - 1] ^= 1;
    var tamper_receive = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes256(key, salt));
    defer tamper_receive.deinit();
    try std.testing.expectError(
        error.AuthenticationFailed,
        tamper_receive.unprotectRtpDatagram(allocator, tampered_rtp),
    );

    var receive = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes256(key, salt));
    defer receive.deinit();
    const recovered_rtp = try receive.unprotectRtpDatagram(allocator, protected_rtp);
    defer allocator.free(recovered_rtp);
    try std.testing.expectEqualSlices(u8, &plain_rtp, recovered_rtp);
}

test "SRTP rejects tampered ciphertext and old sequence packets" {
    const allocator = std.testing.allocator;
    const key: [srtp.key_length]u8 = @splat(0x33);
    const salt: [srtp.salt_length]u8 = @splat(0x44);
    var send = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer send.deinit();
    var receive = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer receive.deinit();

    const packet = try makeRtp(1, 90_000, "payload");
    defer allocator.free(packet);
    const protected = try send.protectRtp(allocator, packet);
    defer allocator.free(protected);
    const tampered = try allocator.dupe(u8, protected);
    defer allocator.free(tampered);
    tampered[tampered.len - 1] ^= 1;
    try std.testing.expectError(
        error.AuthenticationFailed,
        receive.unprotectRtp(allocator, tampered),
    );

    try std.testing.expectError(error.ReplayRejected, send.protectRtp(allocator, packet));
}

test "SRTP sequence ROC unwraps across 16-bit boundary" {
    const allocator = std.testing.allocator;
    const key: [srtp.key_length]u8 = @splat(0x55);
    const salt: [srtp.salt_length]u8 = @splat(0x66);
    var send = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer send.deinit();
    var receive = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer receive.deinit();

    const first = try makeRtp(0xffff, 90_000, "before");
    defer allocator.free(first);
    const protected_first = try send.protectRtp(allocator, first);
    defer allocator.free(protected_first);
    const unwrapped_first = try receive.unprotectRtp(allocator, protected_first);
    defer allocator.free(unwrapped_first);

    const second = try makeRtp(0, 90_160, "after");
    defer allocator.free(second);
    const protected_second = try send.protectRtp(allocator, second);
    defer allocator.free(protected_second);
    const unwrapped_second = try receive.unprotectRtp(allocator, protected_second);
    defer allocator.free(unwrapped_second);
    try std.testing.expectEqual(@as(u32, 1), send.rocForSsrc(0x1234_5678).?);
    try std.testing.expectEqualStrings("after", unwrapped_second);
}

test "SRTP keeps ROC and replay state isolated per SSRC" {
    const allocator = std.testing.allocator;
    const key: [srtp.key_length]u8 = @splat(0x15);
    const salt: [srtp.salt_length]u8 = @splat(0x26);
    var send = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer send.deinit();
    var receive = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer receive.deinit();
    const ssrc_a: u32 = 0xaaaa_aaaa;
    const ssrc_b: u32 = 0xbbbb_bbbb;

    const a1 = try makeRtpWithSsrc(0xffff, 1, ssrc_a, "a1");
    defer allocator.free(a1);
    const b1 = try makeRtpWithSsrc(1, 2, ssrc_b, "b1");
    defer allocator.free(b1);
    const a2 = try makeRtpWithSsrc(0, 3, ssrc_a, "a2");
    defer allocator.free(a2);
    const b2 = try makeRtpWithSsrc(2, 4, ssrc_b, "b2");
    defer allocator.free(b2);
    const pa1 = try send.protectRtp(allocator, a1);
    defer allocator.free(pa1);
    const pb1 = try send.protectRtp(allocator, b1);
    defer allocator.free(pb1);
    const pa2 = try send.protectRtp(allocator, a2);
    defer allocator.free(pa2);
    const pb2 = try send.protectRtp(allocator, b2);
    defer allocator.free(pb2);

    const ua1 = try receive.unprotectRtp(allocator, pa1);
    defer allocator.free(ua1);
    const ub1 = try receive.unprotectRtp(allocator, pb1);
    defer allocator.free(ub1);
    const ua2 = try receive.unprotectRtp(allocator, pa2);
    defer allocator.free(ua2);
    const ub2 = try receive.unprotectRtp(allocator, pb2);
    defer allocator.free(ub2);
    try std.testing.expectEqualStrings("a1", ua1);
    try std.testing.expectEqualStrings("b1", ub1);
    try std.testing.expectEqualStrings("a2", ua2);
    try std.testing.expectEqualStrings("b2", ub2);
    try std.testing.expectEqual(@as(u32, 1), receive.rocForSsrc(ssrc_a).?);
    try std.testing.expectEqual(@as(u32, 0), receive.rocForSsrc(ssrc_b).?);
}

test "SRTP rejects zero key material and oversized datagrams" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        error.InvalidKeyMaterial,
        srtp.SrtpRtpContext.init(allocator, zeroConfig()),
    );
    try std.testing.expectError(
        error.InvalidKeyMaterial,
        srtp.SrtpRtpContext.init(allocator, srtp.Config.aes256(@splat(0), @splat(2))),
    );
    var context = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(@splat(1), @splat(2)));
    defer context.deinit();
    const oversized = try allocator.alloc(u8, srtp.maximum_packet + 1);
    defer allocator.free(oversized);
    @memset(oversized, 0);
    oversized[0] = 0x80;
    try std.testing.expectError(error.PacketTooLarge, context.protectRtp(allocator, oversized));
}

test "SRTP accepts in-window reordered protected packets" {
    const allocator = std.testing.allocator;
    const key: [srtp.key_length]u8 = @splat(0x77);
    const salt: [srtp.salt_length]u8 = @splat(0x88);
    var send = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer send.deinit();
    var receive = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer receive.deinit();

    const sequences = [_]u16{ 3, 1, 2 };
    var protected: [3][]u8 = undefined;
    for (sequences, 0..) |sequence, index| {
        const packet = try makeRtp(sequence, 90_000 + @as(u32, sequence), "sample");
        defer allocator.free(packet);
        protected[index] = try send.protectRtp(allocator, packet);
    }
    defer for (&protected) |wire| allocator.free(wire);

    const third = try receive.unprotectRtp(allocator, protected[0]);
    defer allocator.free(third);
    try std.testing.expectEqual(@as(u32, 0), receive.rocForSsrc(0x1234_5678).?);
    const first = try receive.unprotectRtp(allocator, protected[1]);
    defer allocator.free(first);
    const second = try receive.unprotectRtp(allocator, protected[2]);
    defer allocator.free(second);
    try std.testing.expectEqualStrings("sample", first);
    try std.testing.expectEqualStrings("sample", second);
    try std.testing.expectEqual(@as(u64, 3), receive.unprotected_packets);
}

test "SRTP and SRTCP context replacement preserves ROC, indexes and counters" {
    const allocator = std.testing.allocator;
    const old_config = srtp.Config.aes128(@splat(0x11), @splat(0x22));
    const new_config = srtp.Config.aes128(@splat(0x33), @splat(0x44));
    const ssrc: u32 = 0x1234_5678;

    var old_send = try srtp.SrtpRtpContext.init(allocator, old_config);
    defer old_send.deinit();
    var old_receive = try srtp.SrtpRtpContext.init(allocator, old_config);
    defer old_receive.deinit();
    const before_wrap_a = try makeRtp(0xFFFE, 90_000, "before-wrap-a");
    defer allocator.free(before_wrap_a);
    const protected_before_wrap_a = try old_send.protectRtp(
        allocator,
        before_wrap_a,
    );
    defer allocator.free(protected_before_wrap_a);
    const plain_before_wrap_a = try old_receive.unprotectRtp(
        allocator,
        protected_before_wrap_a,
    );
    defer allocator.free(plain_before_wrap_a);
    const before_wrap_b = try makeRtp(0xFFFF, 90_000, "before-wrap-b");
    defer allocator.free(before_wrap_b);
    const protected_before_wrap_b = try old_send.protectRtp(
        allocator,
        before_wrap_b,
    );
    defer allocator.free(protected_before_wrap_b);
    const plain_before_wrap_b = try old_receive.unprotectRtp(
        allocator,
        protected_before_wrap_b,
    );
    defer allocator.free(plain_before_wrap_b);

    var new_send = try srtp.SrtpRtpContext.init(allocator, new_config);
    defer new_send.deinit();
    new_send.adoptState(&old_send);
    var new_receive = try srtp.SrtpRtpContext.init(allocator, new_config);
    defer new_receive.deinit();
    new_receive.adoptState(&old_receive);

    const after_wrap = try makeRtp(0, 93_000, "after-wrap");
    defer allocator.free(after_wrap);
    const protected_after_wrap = try new_send.protectRtp(allocator, after_wrap);
    defer allocator.free(protected_after_wrap);
    try std.testing.expectEqual(@as(u32, 1), new_send.rocForSsrc(ssrc).?);
    const plain_after_wrap = try new_receive.unprotectRtp(
        allocator,
        protected_after_wrap,
    );
    defer allocator.free(plain_after_wrap);
    try std.testing.expectEqualSlices(u8, "after-wrap", plain_after_wrap);
    try std.testing.expectEqual(@as(u32, 1), new_receive.rocForSsrc(ssrc).?);
    try std.testing.expectEqual(@as(u64, 3), new_send.protected_packets);
    try std.testing.expectEqual(@as(u64, 3), new_receive.unprotected_packets);

    var old_srtcp_send = try srtp.SrtcpContext.init(allocator, old_config);
    defer old_srtcp_send.deinit();
    var old_srtcp_receive = try srtp.SrtcpContext.init(allocator, old_config);
    defer old_srtcp_receive.deinit();
    const rtcp_packet = [_]u8{
        0x80, 0xC9, 0x00, 0x01, 0x12, 0x34, 0x56, 0x78,
    };
    const first_srtcp = try old_srtcp_send.protectRtcp(allocator, &rtcp_packet);
    defer allocator.free(first_srtcp);
    const plain_first_srtcp = try old_srtcp_receive.unprotectRtcp(
        allocator,
        first_srtcp,
    );
    defer allocator.free(plain_first_srtcp);

    var new_srtcp_send = try srtp.SrtcpContext.init(allocator, new_config);
    defer new_srtcp_send.deinit();
    new_srtcp_send.adoptState(&old_srtcp_send);
    var new_srtcp_receive = try srtp.SrtcpContext.init(allocator, new_config);
    defer new_srtcp_receive.deinit();
    new_srtcp_receive.adoptState(&old_srtcp_receive);

    const second_srtcp = try new_srtcp_send.protectRtcp(allocator, &rtcp_packet);
    defer allocator.free(second_srtcp);
    const plain_second_srtcp = try new_srtcp_receive.unprotectRtcp(
        allocator,
        second_srtcp,
    );
    defer allocator.free(plain_second_srtcp);
    try std.testing.expectEqual(@as(u31, 2), new_srtcp_send.next_index);
    try std.testing.expectEqual(@as(?u31, 1), new_srtcp_receive.last_received_index);
    try std.testing.expectEqual(@as(u64, 2), new_srtcp_send.protected_packets);
    try std.testing.expectEqual(@as(u64, 2), new_srtcp_receive.unprotected_packets);
}

test "SRTP rejects packets outside the bounded replay window" {
    const allocator = std.testing.allocator;
    const key: [srtp.key_length]u8 = @splat(0x99);
    const salt: [srtp.salt_length]u8 = @splat(0xaa);
    var send = try srtp.SrtpRtpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer send.deinit();
    var receive_config = srtp.Config.aes128(key, salt);
    receive_config.replay_window_packets = 2;
    var receive = try srtp.SrtpRtpContext.init(allocator, receive_config);
    defer receive.deinit();

    const sequences = [_]u16{ 10, 11, 12 };
    var protected: [3][]u8 = undefined;
    for (sequences, 0..) |sequence, index| {
        const packet = try makeRtp(sequence, 90_000 + @as(u32, sequence), "sample");
        defer allocator.free(packet);
        protected[index] = try send.protectRtp(allocator, packet);
    }
    defer for (&protected) |wire| allocator.free(wire);

    const second_plaintext = try receive.unprotectRtp(allocator, protected[1]);
    defer allocator.free(second_plaintext);
    const third_plaintext = try receive.unprotectRtp(allocator, protected[2]);
    defer allocator.free(third_plaintext);
    try std.testing.expectError(
        error.ReplayRejected,
        receive.unprotectRtp(allocator, protected[0]),
    );
}

fn makeReceiverReport() ![]u8 {
    return rtcp.encodeCompound(std.testing.allocator, &.{
        .{ .receiver_report = .{
            .sender_ssrc = 0x1234_5678,
            .reports = &.{
                .{
                    .source_ssrc = 0x8765_4321,
                    .fraction_lost = 0,
                    .total_lost = 0,
                    .highest_sequence = 42,
                    .jitter = 3,
                    .last_sender_report = 0,
                    .delay_since_sender_report = 0,
                },
            },
        } },
    });
}

test "SRTCP AES-128-GCM protects and unprotects compound packets" {
    const allocator = std.testing.allocator;
    const key: [srtp.key_length]u8 = @splat(0x11);
    const salt: [srtp.salt_length]u8 = @splat(0x22);
    var send = try srtp.SrtcpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer send.deinit();
    var receive = try srtp.SrtcpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer receive.deinit();

    const original = try makeReceiverReport();
    defer allocator.free(original);
    const protected = try send.protectRtcp(allocator, original);
    defer allocator.free(protected);
    try std.testing.expectEqual(original.len + 4 + srtp.tag_length, protected.len);

    const trailer_offset = protected.len - 4;
    const trailer = std.mem.readInt(u32, protected[trailer_offset..][0..4], .big);
    try std.testing.expectEqual(@as(u32, 0x8000_0000), trailer & 0x8000_0000);
    try std.testing.expectEqual(@as(u31, 0), @as(u31, @truncate(trailer)));

    const decrypted = try receive.unprotectRtcp(allocator, protected);
    defer allocator.free(decrypted);
    try std.testing.expectEqual(@as(?u31, 0), receive.last_received_index);
    try std.testing.expectEqualSlices(u8, original, decrypted);
    try std.testing.expectEqual(@as(u64, 1), send.protected_packets);
    try std.testing.expectEqual(@as(u64, 1), receive.unprotected_packets);

    const replay = try send.protectRtcp(allocator, original);
    defer allocator.free(replay);
    const replay_trailer_offset = replay.len - 4;
    const replay_trailer = std.mem.readInt(u32, replay[replay_trailer_offset..][0..4], .big);
    try std.testing.expectEqual(@as(u31, 1), @as(u31, @truncate(replay_trailer)));
    try std.testing.expectError(error.ReplayRejected, receive.unprotectRtcp(allocator, protected));
    const replayed = try receive.unprotectRtcp(allocator, replay);
    defer allocator.free(replayed);
    try std.testing.expectEqualSlices(u8, original, replayed);
}

test "SRTCP AES-256-GCM golden packet matches RFC 7714 layout" {
    const allocator = std.testing.allocator;
    const key: [srtp.key_length_256]u8 = .{
        0x3C, 0x90, 0xF5, 0x2A, 0x0A, 0x13, 0xFF, 0x8A,
        0x85, 0x33, 0x97, 0xCA, 0xDC, 0x24, 0x5B, 0x9E,
        0xAC, 0x76, 0xB3, 0x6E, 0xDB, 0x4A, 0x60, 0x62,
        0xBF, 0x62, 0x4A, 0xA1, 0x17, 0x4E, 0xEB, 0xF2,
    };
    const salt: [srtp.salt_length]u8 = .{
        0x25, 0x8C, 0x54, 0x0C, 0xF3, 0x8D,
        0xDD, 0x40, 0x84, 0x8C, 0xEA, 0xED,
    };
    const plain_rtcp = [_]u8{
        0x80, 0xC9, 0x00, 0x05, 0xCA, 0xFE, 0xBA, 0xBE,
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
    };
    const expected_srtcp = [_]u8{
        0x80, 0xC9, 0x00, 0x05, 0xCA, 0xFE, 0xBA, 0xBE,
        0xD0, 0xB1, 0x04, 0x66, 0x7A, 0x40, 0x19, 0xBF,
        0x87, 0x8D, 0xD9, 0xA2, 0x0A, 0x6F, 0x32, 0x6B,
        0x46, 0x6F, 0x65, 0xC4, 0x4B, 0x4F, 0x82, 0xF7,
        0xD5, 0xAF, 0x92, 0xED, 0xFF, 0x13, 0x0B, 0x80,
        0x80, 0x00, 0x00, 0x00,
    };
    var send = try srtp.SrtcpContext.init(allocator, srtp.Config.aes256(key, salt));
    defer send.deinit();
    const protected_srtcp = try send.protectRtcp(allocator, &plain_rtcp);
    defer allocator.free(protected_srtcp);
    try std.testing.expectEqualSlices(u8, &expected_srtcp, protected_srtcp);

    const tampered_srtcp = try allocator.dupe(u8, protected_srtcp);
    defer allocator.free(tampered_srtcp);
    tampered_srtcp[8] ^= 1;
    var tamper_receive_srtcp = try srtp.SrtcpContext.init(allocator, srtp.Config.aes256(key, salt));
    defer tamper_receive_srtcp.deinit();
    try std.testing.expectError(
        error.AuthenticationFailed,
        tamper_receive_srtcp.unprotectRtcp(allocator, tampered_srtcp),
    );

    var receive = try srtp.SrtcpContext.init(allocator, srtp.Config.aes256(key, salt));
    defer receive.deinit();
    const recovered_srtcp = try receive.unprotectRtcp(allocator, protected_srtcp);
    defer allocator.free(recovered_srtcp);
    try std.testing.expectEqualSlices(u8, &plain_rtcp, recovered_srtcp);
}

test "SRTCP rejects tampered packets and out-of-order indexes" {
    const allocator = std.testing.allocator;
    const key: [srtp.key_length]u8 = @splat(0x33);
    const salt: [srtp.salt_length]u8 = @splat(0x44);
    var send = try srtp.SrtcpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer send.deinit();
    var receive = try srtp.SrtcpContext.init(allocator, srtp.Config.aes128(key, salt));
    defer receive.deinit();

    const original = try makeReceiverReport();
    defer allocator.free(original);
    const protected = try send.protectRtcp(allocator, original);
    defer allocator.free(protected);
    const tampered = try allocator.dupe(u8, protected);
    defer allocator.free(tampered);
    tampered[8] ^= 1;
    try std.testing.expectError(
        error.AuthenticationFailed,
        receive.unprotectRtcp(allocator, tampered),
    );

    const second = try send.protectRtcp(allocator, original);
    defer allocator.free(second);
    try std.testing.expectEqual(
        @as(u31, 1),
        @as(u31, @truncate(std.mem.readInt(
            u32,
            second[second.len - 4 ..][0..4],
            .big,
        ))),
    );
    const decrypted = try receive.unprotectRtcp(allocator, protected);
    defer allocator.free(decrypted);
    try std.testing.expectError(error.ReplayRejected, receive.unprotectRtcp(allocator, protected));
}

test "SRTCP rejects zero key material" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        error.InvalidKeyMaterial,
        srtp.SrtcpContext.init(allocator, zeroConfig()),
    );
    try std.testing.expectError(
        error.InvalidKeyMaterial,
        srtp.SrtcpContext.init(allocator, srtp.Config.aes256(@splat(0), @splat(2))),
    );
}

test "SRTCP AES-GCM wire format matches RFC 7714 encrypted vectors" {
    const allocator = std.testing.allocator;
    const salt = [srtp.salt_length]u8{
        0x51, 0x75, 0x69, 0x64, 0x20, 0x70,
        0x72, 0x6F, 0x20, 0x71, 0x75, 0x6F,
    };
    const plaintext = [_]u8{
        0x81, 0xC8, 0x00, 0x0D, 0x4D, 0x61, 0x72, 0x73,
        0x4E, 0x54, 0x50, 0x31, 0x4E, 0x54, 0x50, 0x32,
        0x52, 0x54, 0x50, 0x20, 0x00, 0x00, 0x04, 0x2A,
        0x00, 0x00, 0xE9, 0x30, 0x4C, 0x75, 0x6E, 0x61,
        0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF,
        0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF,
        0xDE, 0xAD, 0xBE, 0xEF,
    };
    const aes128_wire = [_]u8{
        0x81, 0xC8, 0x00, 0x0D, 0x4D, 0x61, 0x72, 0x73,
        0x63, 0xE9, 0x48, 0x85, 0xDC, 0xDA, 0xB6, 0x7C,
        0xA7, 0x27, 0xD7, 0x66, 0x2F, 0x6B, 0x7E, 0x99,
        0x7F, 0xF5, 0xC0, 0xF7, 0x6C, 0x06, 0xF3, 0x2D,
        0xC6, 0x76, 0xA5, 0xF1, 0x73, 0x0D, 0x6F, 0xDA,
        0x4C, 0xE0, 0x9B, 0x46, 0x86, 0x30, 0x3D, 0xED,
        0x0B, 0xB9, 0x27, 0x5B, 0xC8, 0x4A, 0xA4, 0x58,
        0x96, 0xCF, 0x4D, 0x2F, 0xC5, 0xAB, 0xF8, 0x72,
        0x45, 0xD9, 0xEA, 0xDE, 0x80, 0x00, 0x05, 0xD4,
    };
    const aes256_wire = [_]u8{
        0x81, 0xC8, 0x00, 0x0D, 0x4D, 0x61, 0x72, 0x73,
        0xD5, 0x0A, 0xE4, 0xD1, 0xF5, 0xCE, 0x5D, 0x30,
        0x4B, 0xA2, 0x97, 0xE4, 0x7D, 0x47, 0x0C, 0x28,
        0x2C, 0x3E, 0xCE, 0x5D, 0xBF, 0xFE, 0x0A, 0x50,
        0xA2, 0xEA, 0xA5, 0xC1, 0x11, 0x05, 0x55, 0xBE,
        0x84, 0x15, 0xF6, 0x58, 0xC6, 0x1D, 0xE0, 0x47,
        0x6F, 0x1B, 0x6F, 0xAD, 0x1D, 0x1E, 0xB3, 0x0C,
        0x44, 0x46, 0x83, 0x9F, 0x57, 0xFF, 0x6F, 0x6C,
        0xB2, 0x6A, 0xC3, 0xBE, 0x80, 0x00, 0x05, 0xD4,
    };
    const key128 = [srtp.key_length]u8{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    };
    const key256 = [srtp.key_length_256]u8{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    };

    var receive128 = try srtp.SrtcpContext.init(
        allocator,
        srtp.Config.aes128(key128, salt),
    );
    defer receive128.deinit();
    const decrypted128 = try receive128.unprotectRtcp(allocator, &aes128_wire);
    defer allocator.free(decrypted128);
    try std.testing.expectEqualSlices(u8, &plaintext, decrypted128);

    var receive256 = try srtp.SrtcpContext.init(
        allocator,
        srtp.Config.aes256(key256, salt),
    );
    defer receive256.deinit();
    const decrypted256 = try receive256.unprotectRtcp(allocator, &aes256_wire);
    defer allocator.free(decrypted256);
    try std.testing.expectEqualSlices(u8, &plaintext, decrypted256);
}
