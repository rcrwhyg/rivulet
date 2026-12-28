const std = @import("std");
const dtls = @import("rivulet_dtls");
const dtls_srtp = dtls.dtls_srtp;
const sdp = @import("rivulet_sdp");
const srtp = @import("rivulet_srtp");

fn testFingerprint(seed: u8) sdp.Fingerprint {
    var fingerprint: sdp.Fingerprint = .{ .bytes = undefined };
    for (&fingerprint.bytes, 0..) |*byte, index| {
        byte.* = seed +% @as(u8, @intCast(index));
    }
    return fingerprint;
}

const test_exported_material = [_]u8{
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xB0, 0xB1, 0xB2, 0xB3,
    0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB,
};

test "DTLS-SRTP verifies remote fingerprints" {
    const signaling_fingerprint = testFingerprint(0x20);
    const verified_fingerprint = testFingerprint(0x20);
    try dtls_srtp.verifyRemoteFingerprint(signaling_fingerprint, verified_fingerprint);
    try std.testing.expectError(
        error.FingerprintMismatch,
        dtls_srtp.verifyRemoteFingerprint(signaling_fingerprint, testFingerprint(0x21)),
    );
}

test "DTLS-SRTP derives RFC 7714 session keys for client and server roles" {
    const profile = dtls_srtp.ProtectionProfile.aes_128_gcm;
    try std.testing.expectEqual(@as(usize, 56), dtls_srtp.expectedExportedLength(profile));

    const client_srtp_key = [srtp.key_length]u8{
        0x07, 0x7C, 0x61, 0x43, 0xCB, 0x22, 0x1B, 0xC3,
        0x55, 0xFF, 0x23, 0xD5, 0xF9, 0x84, 0xA1, 0x6E,
    };
    const client_srtp_salt = [srtp.salt_length]u8{
        0x9A, 0xF3, 0xE9, 0x53, 0x64, 0xEB, 0xAC, 0x9C, 0x99, 0xC5, 0xA7, 0xC4,
    };
    const client_srtcp_key = [srtp.key_length]u8{
        0x61, 0x5D, 0xCD, 0x90, 0x42, 0x60, 0x06, 0x66,
        0xF6, 0xFD, 0x4D, 0x9E, 0x4F, 0xE4, 0x51, 0x9F,
    };
    const client_srtcp_salt = [srtp.salt_length]u8{
        0xFC, 0xCA, 0x93, 0x7B, 0x91, 0x12, 0xA5, 0x00, 0xDA, 0xC7, 0x22, 0x69,
    };
    const server_srtp_key = [srtp.key_length]u8{
        0x3D, 0xD4, 0x5C, 0x80, 0xCE, 0xA4, 0xB5, 0x04,
        0x5B, 0xAD, 0x7F, 0xE2, 0x74, 0x30, 0x24, 0x76,
    };
    const server_srtp_salt = [srtp.salt_length]u8{
        0x97, 0xDA, 0x5F, 0x78, 0x27, 0x02, 0xC7, 0x6F, 0x1E, 0xA7, 0x6D, 0xD6,
    };
    const server_srtcp_key = [srtp.key_length]u8{
        0x33, 0xCE, 0xE7, 0xF3, 0x79, 0x90, 0x49, 0x87,
        0xB2, 0xC2, 0x29, 0x2F, 0x1D, 0x09, 0x41, 0x3C,
    };
    const server_srtcp_salt = [srtp.salt_length]u8{
        0xE0, 0x33, 0xC2, 0x9A, 0x04, 0xE3, 0x44, 0x43, 0x99, 0xA9, 0xE6, 0xDE,
    };

    const verified_fingerprint = testFingerprint(0x20);
    var client_keys = try dtls_srtp.deriveSessionKeys(
        profile,
        .client,
        &test_exported_material,
        verified_fingerprint,
    );
    defer client_keys.deinit();
    try std.testing.expectEqualDeep(
        srtp.Config.aes128(client_srtp_key, client_srtp_salt),
        client_keys.srtp_send,
    );
    try std.testing.expectEqualDeep(
        srtp.Config.aes128(server_srtp_key, server_srtp_salt),
        client_keys.srtp_receive,
    );
    try std.testing.expectEqualDeep(
        srtp.Config.aes128(client_srtcp_key, client_srtcp_salt),
        client_keys.srtcp_send,
    );
    try std.testing.expectEqualDeep(
        srtp.Config.aes128(server_srtcp_key, server_srtcp_salt),
        client_keys.srtcp_receive,
    );
    try std.testing.expect(client_keys.remote_fingerprint.eql(verified_fingerprint));

    var server_keys = try dtls_srtp.deriveSessionKeys(
        profile,
        .server,
        &test_exported_material,
        verified_fingerprint,
    );
    defer server_keys.deinit();
    try std.testing.expectEqualDeep(
        srtp.Config.aes128(server_srtp_key, server_srtp_salt),
        server_keys.srtp_send,
    );
    try std.testing.expectEqualDeep(
        srtp.Config.aes128(client_srtp_key, client_srtp_salt),
        server_keys.srtp_receive,
    );
    try std.testing.expectEqualDeep(
        srtp.Config.aes128(server_srtcp_key, server_srtcp_salt),
        server_keys.srtcp_send,
    );
    try std.testing.expectEqualDeep(
        srtp.Config.aes128(client_srtcp_key, client_srtcp_salt),
        server_keys.srtcp_receive,
    );
}

test "DTLS-SRTP derived keys protect RFC 7714 RTP and SRTCP golden packets" {
    const allocator = std.testing.allocator;
    const profile = dtls_srtp.ProtectionProfile.aes_128_gcm;
    const verified_fingerprint = testFingerprint(0x20);
    var client_keys = try dtls_srtp.deriveSessionKeys(
        profile,
        .client,
        &test_exported_material,
        verified_fingerprint,
    );
    defer client_keys.deinit();
    var server_keys = try dtls_srtp.deriveSessionKeys(
        profile,
        .server,
        &test_exported_material,
        verified_fingerprint,
    );
    defer server_keys.deinit();

    const plain_rtp = [_]u8{
        0x80, 0x0F, 0x12, 0x34, 0xDE, 0xCA, 0xFB, 0xAD, 0xCA, 0xFE, 0xBA, 0xBE,
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0xAB, 0xAB, 0xAB, 0xAB,
    };
    const expected_rtp = [_]u8{
        0x80, 0x0F, 0x12, 0x34, 0xDE, 0xCA, 0xFB, 0xAD, 0xCA, 0xFE, 0xBA, 0xBE,
        0xC5, 0x00, 0x2E, 0xDE, 0x04, 0xCF, 0xDD, 0x2E, 0xB9, 0x11, 0x59, 0xE0,
        0x88, 0x0A, 0xA0, 0x6E, 0xD2, 0x97, 0x68, 0x26, 0xF7, 0x96, 0xB2, 0x01,
        0xDF, 0x31, 0x31, 0xA1, 0x27, 0xE8, 0xA3, 0x92,
    };
    var srtp_send = try srtp.SrtpRtpContext.init(allocator, client_keys.srtp_send);
    defer srtp_send.deinit();
    const protected_rtp = try srtp_send.protectRtp(allocator, &plain_rtp);
    defer allocator.free(protected_rtp);
    try std.testing.expectEqualSlices(u8, &expected_rtp, protected_rtp);

    var srtp_receive = try srtp.SrtpRtpContext.init(allocator, server_keys.srtp_receive);
    defer srtp_receive.deinit();
    const recovered_rtp = try srtp_receive.unprotectRtpDatagram(allocator, protected_rtp);
    defer allocator.free(recovered_rtp);
    try std.testing.expectEqualSlices(u8, &plain_rtp, recovered_rtp);

    const plain_srtcp = [_]u8{
        0x80, 0xC9, 0x00, 0x05, 0xCA, 0xFE, 0xBA, 0xBE,
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
        0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
    };
    const expected_srtcp = [_]u8{
        0x80, 0xC9, 0x00, 0x05, 0xCA, 0xFE, 0xBA, 0xBE,
        0x1F, 0x35, 0x87, 0xA6, 0x41, 0x5D, 0xE2, 0xB3,
        0x7B, 0xB8, 0xF1, 0x9D, 0x9F, 0x2D, 0xCC, 0xBC,
        0xB6, 0x78, 0x73, 0xA4, 0xFA, 0x1C, 0x14, 0xF0,
        0x1A, 0x1E, 0x3C, 0x8F, 0xCE, 0xFD, 0x02, 0x36,
        0x80, 0x00, 0x00, 0x00,
    };
    var srtcp_send = try srtp.SrtcpContext.init(allocator, client_keys.srtcp_send);
    defer srtcp_send.deinit();
    const protected_srtcp = try srtcp_send.protectRtcp(allocator, &plain_srtcp);
    defer allocator.free(protected_srtcp);
    try std.testing.expectEqualSlices(u8, &expected_srtcp, protected_srtcp);

    var srtcp_receive = try srtp.SrtcpContext.init(allocator, server_keys.srtcp_receive);
    defer srtcp_receive.deinit();
    const recovered_srtcp = try srtcp_receive.unprotectRtcp(allocator, protected_srtcp);
    defer allocator.free(recovered_srtcp);
    try std.testing.expectEqualSlices(u8, &plain_srtcp, recovered_srtcp);
}

test "DTLS-SRTP derives and protects AES-256-GCM golden packets" {
    const allocator = std.testing.allocator;
    const profile = dtls_srtp.ProtectionProfile.aes_256_gcm;
    try std.testing.expectEqual(@as(usize, 88), dtls_srtp.expectedExportedLength(profile));

    const exported = [_]u8{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
        0xA8, 0xA9, 0xAA, 0xAB, 0xB0, 0xB1, 0xB2, 0xB3,
        0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB,
    };
    const client_srtp_key = [srtp.key_length_256]u8{
        0xB7, 0xA4, 0x35, 0xCE, 0x45, 0x44, 0x63, 0xB7,
        0x60, 0xDC, 0x82, 0xC8, 0x38, 0x46, 0x8A, 0x11,
        0x5C, 0x69, 0x96, 0x25, 0xAF, 0x4B, 0x93, 0xA0,
        0xF8, 0x22, 0x0A, 0x2A, 0x61, 0x19, 0xC5, 0xD0,
    };
    const client_srtp_salt = [srtp.salt_length]u8{
        0x94, 0x4B, 0xD2, 0x1C, 0x26, 0x8A, 0x96, 0x2C, 0xD0, 0x9C, 0x67, 0x4A,
    };
    const client_srtcp_key = [srtp.key_length_256]u8{
        0x3C, 0x90, 0xF5, 0x2A, 0x0A, 0x13, 0xFF, 0x8A,
        0x85, 0x33, 0x97, 0xCA, 0xDC, 0x24, 0x5B, 0x9E,
        0xAC, 0x76, 0xB3, 0x6E, 0xDB, 0x4A, 0x60, 0x62,
        0xBF, 0x62, 0x4A, 0xA1, 0x17, 0x4E, 0xEB, 0xF2,
    };
    const client_srtcp_salt = [srtp.salt_length]u8{
        0x25, 0x8C, 0x54, 0x0C, 0xF3, 0x8D, 0xDD, 0x40, 0x84, 0x8C, 0xEA, 0xED,
    };
    const server_srtp_key = [srtp.key_length_256]u8{
        0x24, 0xEF, 0x3F, 0xEE, 0xCC, 0x5B, 0x38, 0x9C,
        0xE2, 0x46, 0x42, 0xB7, 0x53, 0x5B, 0xEF, 0x38,
        0xC4, 0x9A, 0x3F, 0xDB, 0x1E, 0x06, 0x21, 0xE1,
        0xAB, 0x7A, 0x5E, 0x11, 0x29, 0x07, 0x1B, 0xE9,
    };
    const server_srtp_salt = [srtp.salt_length]u8{
        0x58, 0x6F, 0xB3, 0x51, 0x39, 0x84, 0x60, 0x80, 0x26, 0xE9, 0x22, 0x3C,
    };
    const server_srtcp_key = [srtp.key_length_256]u8{
        0xEC, 0x43, 0x29, 0xD3, 0xBD, 0x74, 0x12, 0xF2,
        0x3D, 0xDB, 0x38, 0xDC, 0x94, 0x4C, 0xA6, 0x26,
        0xD3, 0xEB, 0x20, 0x70, 0xC5, 0x77, 0xA2, 0x0C,
        0x27, 0x5C, 0x74, 0x9C, 0xD8, 0x9C, 0x3A, 0x27,
    };
    const server_srtcp_salt = [srtp.salt_length]u8{
        0x02, 0x51, 0x60, 0x7E, 0x94, 0xFF, 0xC6, 0x1A, 0xD9, 0xF7, 0x34, 0xA3,
    };

    const verified_fingerprint = testFingerprint(0x20);
    var client_keys = try dtls_srtp.deriveSessionKeys(
        profile,
        .client,
        &exported,
        verified_fingerprint,
    );
    defer client_keys.deinit();
    try std.testing.expectEqualDeep(
        srtp.Config.aes256(client_srtp_key, client_srtp_salt),
        client_keys.srtp_send,
    );
    try std.testing.expectEqualDeep(
        srtp.Config.aes256(server_srtp_key, server_srtp_salt),
        client_keys.srtp_receive,
    );
    try std.testing.expectEqualDeep(
        srtp.Config.aes256(client_srtcp_key, client_srtcp_salt),
        client_keys.srtcp_send,
    );
    try std.testing.expectEqualDeep(
        srtp.Config.aes256(server_srtcp_key, server_srtcp_salt),
        client_keys.srtcp_receive,
    );

    var server_keys = try dtls_srtp.deriveSessionKeys(
        profile,
        .server,
        &exported,
        verified_fingerprint,
    );
    defer server_keys.deinit();
    try std.testing.expectEqualDeep(
        srtp.Config.aes256(server_srtp_key, server_srtp_salt),
        server_keys.srtp_send,
    );
    try std.testing.expectEqualDeep(
        srtp.Config.aes256(client_srtp_key, client_srtp_salt),
        server_keys.srtp_receive,
    );
    try std.testing.expectEqualDeep(
        srtp.Config.aes256(server_srtcp_key, server_srtcp_salt),
        server_keys.srtcp_send,
    );
    try std.testing.expectEqualDeep(
        srtp.Config.aes256(client_srtcp_key, client_srtcp_salt),
        server_keys.srtcp_receive,
    );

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
    var srtp_send = try srtp.SrtpRtpContext.init(allocator, client_keys.srtp_send);
    defer srtp_send.deinit();
    const protected_rtp = try srtp_send.protectRtp(allocator, &plain_rtp);
    defer allocator.free(protected_rtp);
    try std.testing.expectEqualSlices(u8, &expected_rtp, protected_rtp);

    var srtp_receive = try srtp.SrtpRtpContext.init(allocator, server_keys.srtp_receive);
    defer srtp_receive.deinit();
    const recovered_rtp = try srtp_receive.unprotectRtpDatagram(allocator, protected_rtp);
    defer allocator.free(recovered_rtp);
    try std.testing.expectEqualSlices(u8, &plain_rtp, recovered_rtp);

    const plain_srtcp = [_]u8{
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
    var srtcp_send = try srtp.SrtcpContext.init(allocator, client_keys.srtcp_send);
    defer srtcp_send.deinit();
    const protected_srtcp = try srtcp_send.protectRtcp(allocator, &plain_srtcp);
    defer allocator.free(protected_srtcp);
    try std.testing.expectEqualSlices(u8, &expected_srtcp, protected_srtcp);

    var srtcp_receive = try srtp.SrtcpContext.init(allocator, server_keys.srtcp_receive);
    defer srtcp_receive.deinit();
    const recovered_srtcp = try srtcp_receive.unprotectRtcp(allocator, protected_srtcp);
    defer allocator.free(recovered_srtcp);
    try std.testing.expectEqualSlices(u8, &plain_srtcp, recovered_srtcp);
}

test "DTLS-SRTP rejects invalid exporter lengths" {
    const allocator = std.testing.allocator;
    try std.testing.expectEqual(@as(usize, 88), dtls_srtp.expectedExportedLength(.aes_256_gcm));

    const short = try dtls_srtp.createExportedKeyingMaterial(allocator, .aes_128_gcm);
    var short_material = short;
    defer short_material.deinit(allocator);
    try std.testing.expectError(
        error.InvalidExportedKeyingMaterial,
        dtls_srtp.deriveSessionKeys(
            .aes_128_gcm,
            .client,
            short_material.bytes[0 .. short_material.bytes.len - 1],
            testFingerprint(1),
        ),
    );

    const exported = try dtls_srtp.createExportedKeyingMaterial(allocator, .aes_256_gcm);
    var material = exported;
    defer material.deinit(allocator);
    try std.testing.expectError(
        error.InvalidExportedKeyingMaterial,
        dtls_srtp.deriveSessionKeys(
            .aes_256_gcm,
            .client,
            material.bytes[0 .. material.bytes.len - 1],
            testFingerprint(1),
        ),
    );
}
