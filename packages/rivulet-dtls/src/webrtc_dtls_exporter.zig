const std = @import("std");
const dtls_srtp = @import("dtls_srtp.zig");
const handshake = @import("webrtc_dtls_handshake.zig");
const key_schedule = @import("webrtc_dtls_key_schedule.zig");
const fingerprint_mod = @import("fingerprint.zig");
const Fingerprint = fingerprint_mod.Fingerprint;

/// Bounded, sans-I/O DTLS 1.2 keying-material exporter (RFC 5705) and
/// DTLS-SRTP master-key exporter (RFC 5764).
pub const DtlsExporterError = key_schedule.DtlsKeyScheduleError ||
    dtls_srtp.DtlsSrtpError || error{
    InvalidExporterLabel,
    ReservedExporterLabel,
    InvalidOutputLength,
    ContextTooLong,
};

pub const srtp_exporter_label = "EXTRACTOR-dtls_srtp";
pub const max_exporter_label_length = key_schedule.max_label_length;
pub const max_export_length = key_schedule.max_prf_output_length;
pub const max_context_length =
    key_schedule.max_seed_length - 2 * handshake.random_length - 2;

const reserved_exporter_labels = [_][]const u8{
    key_schedule.client_finished_label,
    key_schedule.server_finished_label,
    key_schedule.master_secret_label,
    key_schedule.key_expansion_label,
};

/// Exports keying material using the TLS 1.2 PRF selected by
/// `hash_algorithm`. A null `context` omits the context length and value from
/// the PRF seed; a non-null context (including an empty slice) contributes a
/// two-byte big-endian length followed by the context bytes.
pub fn exportKeyingMaterial(
    master_secret: *const key_schedule.MasterSecret,
    hash_algorithm: key_schedule.HashAlgorithm,
    client_random: [handshake.random_length]u8,
    server_random: [handshake.random_length]u8,
    label: []const u8,
    context: ?[]const u8,
    output: []u8,
) DtlsExporterError!void {
    if (output.len == 0) return error.InvalidOutputLength;
    try validateExporterLabel(label);

    var seed: [key_schedule.max_seed_length]u8 = undefined;
    var cursor: usize = 0;
    @memcpy(seed[cursor..][0..handshake.random_length], &client_random);
    cursor += handshake.random_length;
    @memcpy(seed[cursor..][0..handshake.random_length], &server_random);
    cursor += handshake.random_length;
    if (context) |value| {
        if (value.len > max_context_length) return error.ContextTooLong;
        std.mem.writeInt(u16, seed[cursor..][0..2], @intCast(value.len), .big);
        cursor += 2;
        @memcpy(seed[cursor..][0..value.len], value);
        cursor += value.len;
    }

    try key_schedule.tls12Prf(
        hash_algorithm,
        master_secret[0..],
        label,
        seed[0..cursor],
        output,
    );
}

pub fn protectionProfileFromId(
    profile_id: u16,
) DtlsExporterError!dtls_srtp.ProtectionProfile {
    return std.enums.fromInt(dtls_srtp.ProtectionProfile, profile_id) orelse
        error.UnsupportedProfile;
}

/// Exports the RFC 5764 DTLS-SRTP master keying material for one negotiated
/// `use_srtp` profile. The returned buffer is zeroized by its `deinit`.
pub fn exportSrtpKeyingMaterial(
    allocator: std.mem.Allocator,
    master_secret: *const key_schedule.MasterSecret,
    cipher_suite: u16,
    client_random: [handshake.random_length]u8,
    server_random: [handshake.random_length]u8,
    profile: dtls_srtp.ProtectionProfile,
) DtlsExporterError!dtls_srtp.ExportedKeyingMaterial {
    const hash_algorithm = try key_schedule.hashAlgorithmForCipherSuite(cipher_suite);
    var exported = try dtls_srtp.createExportedKeyingMaterial(allocator, profile);
    errdefer exported.deinit(allocator);
    try exportKeyingMaterial(
        master_secret,
        hash_algorithm,
        client_random,
        server_random,
        srtp_exporter_label,
        null,
        exported.bytes,
    );
    return exported;
}

/// Exports DTLS-SRTP keying material and derives the directional SRTP and
/// SRTCP send/receive configurations in one bounded step.
pub fn deriveSrtpSessionKeys(
    allocator: std.mem.Allocator,
    role: dtls_srtp.DtlsRole,
    master_secret: *const key_schedule.MasterSecret,
    cipher_suite: u16,
    client_random: [handshake.random_length]u8,
    server_random: [handshake.random_length]u8,
    srtp_profile_id: u16,
    remote_fingerprint: Fingerprint,
) DtlsExporterError!dtls_srtp.SessionKeys {
    const profile = try protectionProfileFromId(srtp_profile_id);
    var exported = try exportSrtpKeyingMaterial(
        allocator,
        master_secret,
        cipher_suite,
        client_random,
        server_random,
        profile,
    );
    defer exported.deinit(allocator);
    return dtls_srtp.deriveSessionKeys(
        profile,
        role,
        exported.bytes,
        remote_fingerprint,
    );
}

fn validateExporterLabel(label: []const u8) DtlsExporterError!void {
    if (label.len == 0 or label.len > max_exporter_label_length) {
        return error.InvalidExporterLabel;
    }
    for (reserved_exporter_labels) |reserved| {
        if (std.mem.eql(u8, label, reserved)) return error.ReservedExporterLabel;
    }
}

fn testSequence(start: u8, comptime length: usize) [length]u8 {
    var output: [length]u8 = undefined;
    for (&output, 0..) |*byte, index| byte.* = start +% @as(u8, @intCast(index));
    return output;
}

fn expectHex(actual: []const u8, hex: []const u8) !void {
    var buffer: [256]u8 = undefined;
    const expected = std.fmt.hexToBytes(&buffer, hex) catch
        return error.InvalidTestVector;
    try std.testing.expectEqualSlices(u8, expected, actual);
}

fn testFingerprint(seed: u8) Fingerprint {
    var fingerprint: Fingerprint = .{ .bytes = undefined };
    for (&fingerprint.bytes, 0..) |*byte, index| {
        byte.* = seed +% @as(u8, @intCast(index));
    }
    return fingerprint;
}

test "DTLS 1.2 exporter matches independent RFC 5705 SHA-256 and SHA-384 vectors" {
    const master_secret = testSequence(0x30, key_schedule.master_secret_length);
    const client_random = testSequence(0x00, handshake.random_length);
    const server_random = testSequence(0x20, handshake.random_length);

    var output: [88]u8 = undefined;
    try exportKeyingMaterial(
        &master_secret,
        .sha256,
        client_random,
        server_random,
        srtp_exporter_label,
        null,
        output[0..56],
    );
    try expectHex(
        output[0..56],
        "c1cc7e2911300e1b4185078242c47c7fd98f498b063316739c0abf53e3927a4a" ++
            "aa445a750471e0442c1077b38d6c58dedc0595943cba39ef",
    );

    try exportKeyingMaterial(
        &master_secret,
        .sha384,
        client_random,
        server_random,
        srtp_exporter_label,
        null,
        output[0..88],
    );
    try expectHex(
        output[0..88],
        "cc66098ba038103002d073719b0cb1dfb3986cd3158a74500b18932d6c14b128" ++
            "606cd316a3a5d7dad072074bc3b9f149b823a10bb011057b924735b84b13ecdc" ++
            "98ef6e42bfa22cdf6d51da479da9283896a7cea718feb5f8",
    );

    var contextual: [32]u8 = undefined;
    try exportKeyingMaterial(
        &master_secret,
        .sha256,
        client_random,
        server_random,
        "EXTRACTOR-rivulet-test",
        "rivulet-context",
        &contextual,
    );
    try expectHex(
        &contextual,
        "a7941e4bbceff5d25aa8cfa774caba07d95b4fe9f683312de5d3a43bf5b3e25e",
    );

    var empty_context: [32]u8 = undefined;
    try exportKeyingMaterial(
        &master_secret,
        .sha256,
        client_random,
        server_random,
        "EXTRACTOR-rivulet-test",
        &.{},
        &empty_context,
    );
    try expectHex(
        &empty_context,
        "fe12f4bd65ec498af1a83f4498aa6bd09922de7e1e1d8da7b806ac2151da1101",
    );

    var no_context: [32]u8 = undefined;
    try exportKeyingMaterial(
        &master_secret,
        .sha256,
        client_random,
        server_random,
        "EXTRACTOR-rivulet-test",
        null,
        &no_context,
    );
    try std.testing.expect(!std.mem.eql(u8, &no_context, &empty_context));
}

test "DTLS 1.2 SRTP exporter binds master secret to directional session keys" {
    var safe_allocator: std.heap.SafeAllocator = .init(std.testing.allocator, .{});
    defer std.debug.assert(safe_allocator.deinit() == 0);
    const allocator = safe_allocator.allocator();

    const master_secret = testSequence(0x30, key_schedule.master_secret_length);
    const client_random = testSequence(0x00, handshake.random_length);
    const server_random = testSequence(0x20, handshake.random_length);
    const fingerprint = testFingerprint(0x20);

    var exported = try exportSrtpKeyingMaterial(
        allocator,
        &master_secret,
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        client_random,
        server_random,
        .aes_128_gcm,
    );
    defer exported.deinit(allocator);
    try expectHex(
        exported.bytes,
        "c1cc7e2911300e1b4185078242c47c7fd98f498b063316739c0abf53e3927a4a" ++
            "aa445a750471e0442c1077b38d6c58dedc0595943cba39ef",
    );

    var expected_client = try dtls_srtp.deriveSessionKeys(
        .aes_128_gcm,
        .client,
        exported.bytes,
        fingerprint,
    );
    defer expected_client.deinit();
    var client_keys = try deriveSrtpSessionKeys(
        allocator,
        .client,
        &master_secret,
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        client_random,
        server_random,
        handshake.srtp_profile_aes_128_gcm,
        fingerprint,
    );
    defer client_keys.deinit();
    try std.testing.expectEqualDeep(expected_client, client_keys);

    var server_keys = try deriveSrtpSessionKeys(
        allocator,
        .server,
        &master_secret,
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        client_random,
        server_random,
        handshake.srtp_profile_aes_128_gcm,
        fingerprint,
    );
    defer server_keys.deinit();
    try std.testing.expectEqualDeep(client_keys.srtp_send, server_keys.srtp_receive);
    try std.testing.expectEqualDeep(client_keys.srtp_receive, server_keys.srtp_send);
    try std.testing.expectEqualDeep(client_keys.srtcp_send, server_keys.srtcp_receive);
    try std.testing.expectEqualDeep(client_keys.srtcp_receive, server_keys.srtcp_send);
    try std.testing.expect(client_keys.remote_fingerprint.eql(fingerprint));

    var exported_256 = try exportSrtpKeyingMaterial(
        allocator,
        &master_secret,
        handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256,
        client_random,
        server_random,
        .aes_256_gcm,
    );
    defer exported_256.deinit(allocator);
    try expectHex(
        exported_256.bytes,
        "c1cc7e2911300e1b4185078242c47c7fd98f498b063316739c0abf53e3927a4a" ++
            "aa445a750471e0442c1077b38d6c58dedc0595943cba39efb93c650e903e4009" ++
            "bdfe44954073fab02552e5f16f30bef7522aa2f9cfced17d",
    );
    var keys_256 = try deriveSrtpSessionKeys(
        allocator,
        .server,
        &master_secret,
        handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256,
        client_random,
        server_random,
        handshake.srtp_profile_aes_256_gcm,
        fingerprint,
    );
    defer keys_256.deinit();
    try std.testing.expectEqual(
        dtls_srtp.ProtectionProfile.aes_256_gcm,
        keys_256.profile,
    );

    var exported_sha384 = try exportSrtpKeyingMaterial(
        allocator,
        &master_secret,
        handshake.cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384,
        client_random,
        server_random,
        .aes_256_gcm,
    );
    defer exported_sha384.deinit(allocator);
    try expectHex(
        exported_sha384.bytes,
        "cc66098ba038103002d073719b0cb1dfb3986cd3158a74500b18932d6c14b128" ++
            "606cd316a3a5d7dad072074bc3b9f149b823a10bb011057b924735b84b13ecdc" ++
            "98ef6e42bfa22cdf6d51da479da9283896a7cea718feb5f8",
    );
}

test "DTLS 1.2 exporter rejects invalid and reserved labels and bounds" {
    const master_secret = testSequence(0x30, key_schedule.master_secret_length);
    const client_random = testSequence(0x00, handshake.random_length);
    const server_random = testSequence(0x20, handshake.random_length);
    var output: [1]u8 = undefined;

    try std.testing.expectError(
        error.InvalidOutputLength,
        exportKeyingMaterial(
            &master_secret,
            .sha256,
            client_random,
            server_random,
            srtp_exporter_label,
            null,
            &.{},
        ),
    );
    try std.testing.expectError(
        error.InvalidExporterLabel,
        exportKeyingMaterial(
            &master_secret,
            .sha256,
            client_random,
            server_random,
            &.{},
            null,
            &output,
        ),
    );

    const maximum_label: [max_exporter_label_length]u8 = @splat('A');
    try exportKeyingMaterial(
        &master_secret,
        .sha256,
        client_random,
        server_random,
        &maximum_label,
        null,
        &output,
    );
    const oversized_label: [max_exporter_label_length + 1]u8 = @splat('A');
    try std.testing.expectError(
        error.InvalidExporterLabel,
        exportKeyingMaterial(
            &master_secret,
            .sha256,
            client_random,
            server_random,
            &oversized_label,
            null,
            &output,
        ),
    );

    for (reserved_exporter_labels) |label| {
        try std.testing.expectError(
            error.ReservedExporterLabel,
            exportKeyingMaterial(
                &master_secret,
                .sha256,
                client_random,
                server_random,
                label,
                null,
                &output,
            ),
        );
    }

    const maximum_context: [max_context_length]u8 = @splat(0x5A);
    try exportKeyingMaterial(
        &master_secret,
        .sha256,
        client_random,
        server_random,
        "EXTRACTOR-rivulet-test",
        &maximum_context,
        &output,
    );
    const oversized_context: [max_context_length + 1]u8 = @splat(0);
    try std.testing.expectError(
        error.ContextTooLong,
        exportKeyingMaterial(
            &master_secret,
            .sha256,
            client_random,
            server_random,
            "EXTRACTOR-rivulet-test",
            &oversized_context,
            &output,
        ),
    );

    var oversized_output: [max_export_length + 1]u8 = undefined;
    try std.testing.expectError(
        error.TooMuchPrfOutput,
        exportKeyingMaterial(
            &master_secret,
            .sha256,
            client_random,
            server_random,
            srtp_exporter_label,
            null,
            &oversized_output,
        ),
    );

    const allocator = std.testing.allocator;
    try std.testing.expectError(
        error.UnsupportedCipherSuite,
        exportSrtpKeyingMaterial(
            allocator,
            &master_secret,
            0xFFFF,
            client_random,
            server_random,
            .aes_128_gcm,
        ),
    );
    try std.testing.expectError(
        error.UnsupportedProfile,
        deriveSrtpSessionKeys(
            allocator,
            .client,
            &master_secret,
            handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
            client_random,
            server_random,
            0x0001,
            testFingerprint(0x20),
        ),
    );
    try std.testing.expectEqual(
        dtls_srtp.ProtectionProfile.aes_128_gcm,
        try protectionProfileFromId(handshake.srtp_profile_aes_128_gcm),
    );
    try std.testing.expectEqual(
        dtls_srtp.ProtectionProfile.aes_256_gcm,
        try protectionProfileFromId(handshake.srtp_profile_aes_256_gcm),
    );
}

test "DTLS 1.2 exporter binds both randoms, label and context" {
    const master_secret = testSequence(0x30, key_schedule.master_secret_length);
    const client_random = testSequence(0x00, handshake.random_length);
    const server_random = testSequence(0x20, handshake.random_length);
    const label = "EXTRACTOR-rivulet-test";
    const context = "rivulet-context";

    var baseline: [32]u8 = undefined;
    try exportKeyingMaterial(
        &master_secret,
        .sha256,
        client_random,
        server_random,
        label,
        context,
        &baseline,
    );

    var altered: [32]u8 = undefined;
    var changed_client = client_random;
    changed_client[0] ^= 1;
    try exportKeyingMaterial(
        &master_secret,
        .sha256,
        changed_client,
        server_random,
        label,
        context,
        &altered,
    );
    try std.testing.expect(!std.mem.eql(u8, &baseline, &altered));

    var changed_server = server_random;
    changed_server[0] ^= 1;
    try exportKeyingMaterial(
        &master_secret,
        .sha256,
        client_random,
        changed_server,
        label,
        context,
        &altered,
    );
    try std.testing.expect(!std.mem.eql(u8, &baseline, &altered));

    try exportKeyingMaterial(
        &master_secret,
        .sha256,
        client_random,
        server_random,
        "EXTRACTOR-rivulet-tesu",
        context,
        &altered,
    );
    try std.testing.expect(!std.mem.eql(u8, &baseline, &altered));

    try exportKeyingMaterial(
        &master_secret,
        .sha256,
        client_random,
        server_random,
        label,
        "rivulet-contexu",
        &altered,
    );
    try std.testing.expect(!std.mem.eql(u8, &baseline, &altered));
}
