const std = @import("std");
const dtls = @import("webrtc_dtls.zig");
const handshake = @import("webrtc_dtls_handshake.zig");
const key_schedule = @import("webrtc_dtls_key_schedule.zig");

/// Bounded, sans-I/O DTLS 1.2 AEAD record protection for the WebRTC
/// AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 cipher suites.
///
/// The cipher owns a directional write key and fixed IV but no epoch or
/// sequence-number state. Callers must supply unique `(key, epoch, sequence)`
/// tuples for every record and must not encrypt ChangeCipherSpec records.
pub const DtlsCipherError = dtls.DtlsError ||
    std.crypto.errors.AuthenticationError || error{
    UnsupportedCipherSuite,
    InvalidKeyMaterial,
    UnprotectedContentType,
    PlaintextTooLarge,
};

pub const tag_length = 16;
pub const explicit_nonce_length = 8;
pub const nonce_length = 12;
pub const additional_data_length = 13;
pub const max_record_fragment_length = dtls.max_record_payload;
pub const max_aes_gcm_plaintext_length =
    max_record_fragment_length - explicit_nonce_length - tag_length;
pub const max_chacha20_plaintext_length = max_record_fragment_length - tag_length;

pub const CipherAlgorithm = enum(u8) {
    aes_128_gcm,
    aes_256_gcm,
    chacha20_poly1305,
};

pub const Direction = enum(u8) {
    client_write,
    server_write,
};

pub const RecordMetadata = struct {
    content_type: dtls.ContentType,
    version: dtls.ProtocolVersion = .dtls_1_2,
    epoch: u16,
    sequence_number: u48,
};

pub fn cipherAlgorithm(cipher_suite: u16) DtlsCipherError!CipherAlgorithm {
    return switch (cipher_suite) {
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        handshake.cipher_suite_ecdhe_rsa_aes_128_gcm_sha256,
        => .aes_128_gcm,
        handshake.cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384 => .aes_256_gcm,
        handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256 => .chacha20_poly1305,
        else => error.UnsupportedCipherSuite,
    };
}

pub fn keyLength(algorithm: CipherAlgorithm) usize {
    return switch (algorithm) {
        .aes_128_gcm => 16,
        .aes_256_gcm, .chacha20_poly1305 => 32,
    };
}

pub fn fixedIvLength(algorithm: CipherAlgorithm) usize {
    return switch (algorithm) {
        .aes_128_gcm, .aes_256_gcm => 4,
        .chacha20_poly1305 => 12,
    };
}

/// Number of bytes added to a plaintext record fragment, including the AES-GCM
/// explicit nonce and authentication tag.
pub fn protectedOverhead(algorithm: CipherAlgorithm) usize {
    return switch (algorithm) {
        .aes_128_gcm, .aes_256_gcm => explicit_nonce_length + tag_length,
        .chacha20_poly1305 => tag_length,
    };
}

/// Maximum plaintext bytes that fit within the record layer's protected
/// fragment budget for the selected cipher.
pub fn maxPlaintextLength(algorithm: CipherAlgorithm) usize {
    return max_record_fragment_length - protectedOverhead(algorithm);
}

pub const RecordCipher = struct {
    algorithm: CipherAlgorithm,
    key: [key_schedule.max_key_length]u8,
    key_length: usize,
    fixed_iv: [key_schedule.max_fixed_iv_length]u8,
    fixed_iv_length: usize,

    pub fn init(
        cipher_suite: u16,
        key: []const u8,
        fixed_iv: []const u8,
    ) DtlsCipherError!RecordCipher {
        const algorithm = try cipherAlgorithm(cipher_suite);
        if (key.len != keyLength(algorithm) or
            fixed_iv.len != fixedIvLength(algorithm))
        {
            return error.InvalidKeyMaterial;
        }

        var cipher: RecordCipher = .{
            .algorithm = algorithm,
            .key = @splat(0),
            .key_length = key.len,
            .fixed_iv = @splat(0),
            .fixed_iv_length = fixed_iv.len,
        };
        @memcpy(cipher.key[0..key.len], key);
        @memcpy(cipher.fixed_iv[0..fixed_iv.len], fixed_iv);
        return cipher;
    }

    pub fn fromTrafficKeys(
        keys: *const key_schedule.TrafficKeys,
        direction: Direction,
    ) DtlsCipherError!RecordCipher {
        return switch (direction) {
            .client_write => init(
                keys.cipher_suite,
                keys.clientKey(),
                keys.clientIv(),
            ),
            .server_write => init(
                keys.cipher_suite,
                keys.serverKey(),
                keys.serverIv(),
            ),
        };
    }

    pub fn deinit(self: *RecordCipher) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        self.* = undefined;
    }

    /// Encrypts one record and returns its complete wire encoding:
    /// `header || [explicit nonce ||] ciphertext || tag`.
    pub fn protectRecord(
        self: *const RecordCipher,
        allocator: std.mem.Allocator,
        metadata: RecordMetadata,
        plaintext: []const u8,
    ) DtlsCipherError![]u8 {
        try validateMetadata(metadata);
        if (plaintext.len > maxPlaintextLength(self.algorithm)) {
            return error.PlaintextTooLarge;
        }

        const protected_length = plaintext.len + protectedOverhead(self.algorithm);
        std.debug.assert(protected_length <= max_record_fragment_length);
        const aad = try buildAdditionalData(metadata, plaintext.len);
        const output = try allocator.alloc(
            u8,
            dtls.record_header_length + protected_length,
        );

        writeRecordHeader(output, metadata, protected_length);
        const fragment = output[dtls.record_header_length..];
        switch (self.algorithm) {
            .aes_128_gcm => {
                const explicit = explicitNonce(
                    metadata.epoch,
                    metadata.sequence_number,
                );
                @memcpy(fragment[0..explicit_nonce_length], &explicit);
                const nonce = aesGcmNonce(self.fixed_iv[0..4], explicit);
                var key: [16]u8 = self.key[0..16].*;
                defer std.crypto.secureZero(u8, &key);
                var tag: [tag_length]u8 = undefined;
                std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(
                    fragment[explicit_nonce_length..][0..plaintext.len],
                    &tag,
                    plaintext,
                    &aad,
                    nonce,
                    key,
                );
                @memcpy(
                    fragment[explicit_nonce_length + plaintext.len ..][0..tag_length],
                    &tag,
                );
            },
            .aes_256_gcm => {
                const explicit = explicitNonce(
                    metadata.epoch,
                    metadata.sequence_number,
                );
                @memcpy(fragment[0..explicit_nonce_length], &explicit);
                const nonce = aesGcmNonce(self.fixed_iv[0..4], explicit);
                var key: [32]u8 = self.key[0..32].*;
                defer std.crypto.secureZero(u8, &key);
                var tag: [tag_length]u8 = undefined;
                std.crypto.aead.aes_gcm.Aes256Gcm.encrypt(
                    fragment[explicit_nonce_length..][0..plaintext.len],
                    &tag,
                    plaintext,
                    &aad,
                    nonce,
                    key,
                );
                @memcpy(
                    fragment[explicit_nonce_length + plaintext.len ..][0..tag_length],
                    &tag,
                );
            },
            .chacha20_poly1305 => {
                const nonce = chacha20Nonce(
                    self.fixed_iv[0..nonce_length],
                    metadata.epoch,
                    metadata.sequence_number,
                );
                var key: [32]u8 = self.key[0..32].*;
                defer std.crypto.secureZero(u8, &key);
                var tag: [tag_length]u8 = undefined;
                std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(
                    fragment[0..plaintext.len],
                    &tag,
                    plaintext,
                    &aad,
                    nonce,
                    key,
                );
                @memcpy(fragment[plaintext.len..][0..tag_length], &tag);
            },
        }
        return output;
    }

    /// Authenticates and decrypts one parsed record, returning owned plaintext.
    pub fn unprotectRecord(
        self: *const RecordCipher,
        allocator: std.mem.Allocator,
        record: dtls.Record,
    ) DtlsCipherError![]u8 {
        const metadata: RecordMetadata = .{
            .content_type = record.content_type,
            .version = record.version,
            .epoch = record.epoch,
            .sequence_number = record.sequence_number,
        };
        try validateMetadata(metadata);
        if (record.fragment.len > max_record_fragment_length) {
            return error.RecordTooLarge;
        }

        const overhead = protectedOverhead(self.algorithm);
        if (record.fragment.len < overhead) return error.Truncated;
        const ciphertext_length = record.fragment.len - overhead;
        const aad = try buildAdditionalData(metadata, ciphertext_length);
        const plaintext = try allocator.alloc(u8, ciphertext_length);
        errdefer {
            std.crypto.secureZero(u8, plaintext);
            allocator.free(plaintext);
        }

        const fragment = record.fragment;
        switch (self.algorithm) {
            .aes_128_gcm => {
                const explicit: [explicit_nonce_length]u8 =
                    fragment[0..explicit_nonce_length].*;
                const nonce = aesGcmNonce(self.fixed_iv[0..4], explicit);
                const ciphertext = fragment[explicit_nonce_length..][0..ciphertext_length];
                const stored_tag: [tag_length]u8 =
                    fragment[explicit_nonce_length + ciphertext_length ..][0..tag_length].*;
                var key: [16]u8 = self.key[0..16].*;
                defer std.crypto.secureZero(u8, &key);
                std.crypto.aead.aes_gcm.Aes128Gcm.decrypt(
                    plaintext,
                    ciphertext,
                    stored_tag,
                    &aad,
                    nonce,
                    key,
                ) catch |err| return err;
            },
            .aes_256_gcm => {
                const explicit: [explicit_nonce_length]u8 =
                    fragment[0..explicit_nonce_length].*;
                const nonce = aesGcmNonce(self.fixed_iv[0..4], explicit);
                const ciphertext = fragment[explicit_nonce_length..][0..ciphertext_length];
                const stored_tag: [tag_length]u8 =
                    fragment[explicit_nonce_length + ciphertext_length ..][0..tag_length].*;
                var key: [32]u8 = self.key[0..32].*;
                defer std.crypto.secureZero(u8, &key);
                std.crypto.aead.aes_gcm.Aes256Gcm.decrypt(
                    plaintext,
                    ciphertext,
                    stored_tag,
                    &aad,
                    nonce,
                    key,
                ) catch |err| return err;
            },
            .chacha20_poly1305 => {
                const nonce = chacha20Nonce(
                    self.fixed_iv[0..nonce_length],
                    metadata.epoch,
                    metadata.sequence_number,
                );
                const ciphertext = fragment[0..ciphertext_length];
                const stored_tag: [tag_length]u8 =
                    fragment[ciphertext_length..][0..tag_length].*;
                var key: [32]u8 = self.key[0..32].*;
                defer std.crypto.secureZero(u8, &key);
                std.crypto.aead.chacha_poly.ChaCha20Poly1305.decrypt(
                    plaintext,
                    ciphertext,
                    stored_tag,
                    &aad,
                    nonce,
                    key,
                ) catch |err| return err;
            },
        }
        return plaintext;
    }
};

fn validateMetadata(metadata: RecordMetadata) DtlsCipherError!void {
    if (metadata.version != .dtls_1_2) return error.UnsupportedVersion;
    if (metadata.content_type == .change_cipher_spec) {
        return error.UnprotectedContentType;
    }
}

fn buildAdditionalData(
    metadata: RecordMetadata,
    plaintext_length: usize,
) DtlsCipherError![additional_data_length]u8 {
    if (plaintext_length > std.math.maxInt(u16)) {
        return error.PlaintextTooLarge;
    }
    var aad: [additional_data_length]u8 = undefined;
    std.mem.writeInt(u16, aad[0..2], metadata.epoch, .big);
    std.mem.writeInt(u48, aad[2..8], metadata.sequence_number, .big);
    aad[8] = @backingInt(metadata.content_type);
    std.mem.writeInt(u16, aad[9..11], @backingInt(metadata.version), .big);
    std.mem.writeInt(u16, aad[11..13], @intCast(plaintext_length), .big);
    return aad;
}

fn writeRecordHeader(
    output: []u8,
    metadata: RecordMetadata,
    fragment_length: usize,
) void {
    std.debug.assert(output.len >= dtls.record_header_length);
    std.debug.assert(fragment_length <= max_record_fragment_length);
    output[0] = @backingInt(metadata.content_type);
    std.mem.writeInt(u16, output[1..3], @backingInt(metadata.version), .big);
    std.mem.writeInt(u16, output[3..5], metadata.epoch, .big);
    std.mem.writeInt(u48, output[5..11], metadata.sequence_number, .big);
    std.mem.writeInt(u16, output[11..13], @intCast(fragment_length), .big);
}

/// The DTLS AES-GCM explicit nonce is the 64-bit epoch/sequence identifier.
fn explicitNonce(epoch: u16, sequence_number: u48) [explicit_nonce_length]u8 {
    var explicit: [explicit_nonce_length]u8 = undefined;
    std.mem.writeInt(u16, explicit[0..2], epoch, .big);
    std.mem.writeInt(u48, explicit[2..8], sequence_number, .big);
    return explicit;
}

fn aesGcmNonce(
    fixed_iv: []const u8,
    explicit: [explicit_nonce_length]u8,
) [nonce_length]u8 {
    std.debug.assert(fixed_iv.len == 4);
    var nonce: [nonce_length]u8 = undefined;
    @memcpy(nonce[0..4], fixed_iv[0..4]);
    @memcpy(nonce[4..nonce_length], &explicit);
    return nonce;
}

/// RFC 7905: `write_iv XOR (0x00000000 || epoch || sequence_number)`.
fn chacha20Nonce(
    fixed_iv: []const u8,
    epoch: u16,
    sequence_number: u48,
) [nonce_length]u8 {
    std.debug.assert(fixed_iv.len == nonce_length);
    var nonce: [nonce_length]u8 = undefined;
    @memcpy(&nonce, fixed_iv[0..nonce_length]);
    var mask: [nonce_length]u8 = @splat(0);
    std.mem.writeInt(u16, mask[4..6], epoch, .big);
    std.mem.writeInt(u48, mask[6..12], sequence_number, .big);
    for (&nonce, mask) |*byte, value| byte.* ^= value;
    return nonce;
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

const golden_plaintext = "Rivulet DTLS 1.2 AEAD record";
const golden_metadata: RecordMetadata = .{
    .content_type = .handshake,
    .version = .dtls_1_2,
    .epoch = 3,
    .sequence_number = 0x0102_0304_0506,
};

fn expectGoldenClientRecord(cipher_suite: u16, expected_hex: []const u8) !void {
    const allocator = std.testing.allocator;
    const master_secret = testSequence(0x30, key_schedule.master_secret_length);
    const client_random = testSequence(0x00, handshake.random_length);
    const server_random = testSequence(0x20, handshake.random_length);
    var traffic_keys: key_schedule.TrafficKeys = undefined;
    try key_schedule.deriveTrafficKeys(
        &master_secret,
        cipher_suite,
        client_random,
        server_random,
        &traffic_keys,
    );
    defer traffic_keys.deinit();

    var sender = try RecordCipher.fromTrafficKeys(&traffic_keys, .client_write);
    defer sender.deinit();
    const wire = try sender.protectRecord(allocator, golden_metadata, golden_plaintext);
    defer allocator.free(wire);
    try expectHex(wire, expected_hex);

    const parsed = try dtls.parseExactRecord(wire);
    try std.testing.expectEqual(dtls.ContentType.handshake, parsed.content_type);
    try std.testing.expectEqual(dtls.ProtocolVersion.dtls_1_2, parsed.version);
    try std.testing.expectEqual(golden_metadata.epoch, parsed.epoch);
    try std.testing.expectEqual(
        golden_metadata.sequence_number,
        parsed.sequence_number,
    );

    var receiver = try RecordCipher.fromTrafficKeys(&traffic_keys, .client_write);
    defer receiver.deinit();
    const opened = try receiver.unprotectRecord(allocator, parsed);
    defer allocator.free(opened);
    try std.testing.expectEqualStrings(golden_plaintext, opened);
}

test "DTLS 1.2 AEAD golden records match independent AES-GCM and ChaCha20 vectors" {
    try expectGoldenClientRecord(
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        "16fefd000301020304050600340003010203040506eccf4dbbdc0e9b94c5eb4def201e8da7" ++
            "941e1e52605d9b140df4fce894cdb7e4606b5fd2727dbe617c66c526",
    );
    try expectGoldenClientRecord(
        handshake.cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384,
        "16fefd0003010203040506003400030102030405060879ef8f66c0eb6537296c3c2dfe0e56" ++
            "0a749de86c97c6c05fd7db339d6e69272138c25ca96370ec60757ffc",
    );
    try expectGoldenClientRecord(
        handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256,
        "16fefd0003010203040506002c09c179f9a6cbf74adb1269fd6ba7b5c056b4e28cf65838ef" ++
            "f5a355170a7586290b98a6d2e4a273dadc7d062c",
    );
}

test "DTLS 1.2 AEAD maps WebRTC suites, bounds lengths and validates keys" {
    try std.testing.expectEqual(
        CipherAlgorithm.aes_128_gcm,
        try cipherAlgorithm(handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256),
    );
    try std.testing.expectEqual(
        CipherAlgorithm.aes_128_gcm,
        try cipherAlgorithm(handshake.cipher_suite_ecdhe_rsa_aes_128_gcm_sha256),
    );
    try std.testing.expectEqual(
        CipherAlgorithm.aes_256_gcm,
        try cipherAlgorithm(handshake.cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384),
    );
    try std.testing.expectEqual(
        CipherAlgorithm.chacha20_poly1305,
        try cipherAlgorithm(handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256),
    );
    try std.testing.expectError(error.UnsupportedCipherSuite, cipherAlgorithm(0xFFFF));

    try std.testing.expectEqual(
        @as(usize, 24),
        protectedOverhead(.aes_128_gcm),
    );
    try std.testing.expectEqual(
        @as(usize, 24),
        protectedOverhead(.aes_256_gcm),
    );
    try std.testing.expectEqual(
        @as(usize, 16),
        protectedOverhead(.chacha20_poly1305),
    );
    try std.testing.expectEqual(@as(usize, 16_360), maxPlaintextLength(.aes_128_gcm));
    try std.testing.expectEqual(@as(usize, 16_360), maxPlaintextLength(.aes_256_gcm));
    try std.testing.expectEqual(@as(usize, 16_368), maxPlaintextLength(.chacha20_poly1305));
    try std.testing.expectEqual(@as(usize, 16_384), max_record_fragment_length);
    try std.testing.expectEqual(@as(usize, 16_360), max_aes_gcm_plaintext_length);
    try std.testing.expectEqual(@as(usize, 16_368), max_chacha20_plaintext_length);

    const key = testSequence(0x40, key_schedule.max_key_length);
    const fixed_iv = testSequence(0x60, key_schedule.max_fixed_iv_length);
    try std.testing.expectError(
        error.InvalidKeyMaterial,
        RecordCipher.init(
            handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
            key[0..15],
            fixed_iv[0..4],
        ),
    );
    try std.testing.expectError(
        error.InvalidKeyMaterial,
        RecordCipher.init(
            handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
            key[0..16],
            fixed_iv[0..5],
        ),
    );
    try std.testing.expectError(
        error.InvalidKeyMaterial,
        RecordCipher.init(
            handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256,
            key[0..31],
            fixed_iv[0..12],
        ),
    );
}

fn expectCipherBounds(cipher_suite: u16) !void {
    const allocator = std.testing.allocator;
    const algorithm = try cipherAlgorithm(cipher_suite);
    const key = testSequence(0x40, key_schedule.max_key_length);
    const fixed_iv = testSequence(0x60, key_schedule.max_fixed_iv_length);
    var cipher = try RecordCipher.init(
        cipher_suite,
        key[0..keyLength(algorithm)],
        fixed_iv[0..fixedIvLength(algorithm)],
    );
    defer cipher.deinit();

    const metadata: RecordMetadata = .{
        .content_type = .application_data,
        .version = .dtls_1_2,
        .epoch = 7,
        .sequence_number = 0x0000_0000_002A,
    };
    const maximum = maxPlaintextLength(algorithm);
    const plaintext = try allocator.alloc(u8, maximum + 1);
    defer allocator.free(plaintext);
    for (plaintext, 0..) |*byte, index| byte.* = @truncate(index *% 31 +% 7);

    try std.testing.expectError(
        error.PlaintextTooLarge,
        cipher.protectRecord(allocator, metadata, plaintext),
    );

    const wire = try cipher.protectRecord(allocator, metadata, plaintext[0..maximum]);
    defer allocator.free(wire);
    try std.testing.expectEqual(
        dtls.record_header_length + max_record_fragment_length,
        wire.len,
    );
    const parsed = try dtls.parseExactRecord(wire);
    try std.testing.expectEqual(
        @as(usize, max_record_fragment_length),
        parsed.fragment.len,
    );
    try std.testing.expectEqual(metadata.sequence_number, parsed.sequence_number);
    const opened = try cipher.unprotectRecord(allocator, parsed);
    defer allocator.free(opened);
    try std.testing.expectEqualSlices(u8, plaintext[0..maximum], opened);

    const empty_wire = try cipher.protectRecord(allocator, metadata, &.{});
    defer allocator.free(empty_wire);
    try std.testing.expectEqual(
        dtls.record_header_length + protectedOverhead(algorithm),
        empty_wire.len,
    );
    const empty_record = try dtls.parseExactRecord(empty_wire);
    const empty_opened = try cipher.unprotectRecord(allocator, empty_record);
    defer allocator.free(empty_opened);
    try std.testing.expectEqual(@as(usize, 0), empty_opened.len);

    const short_fragment = try allocator.alloc(u8, protectedOverhead(algorithm) - 1);
    defer allocator.free(short_fragment);
    @memset(short_fragment, 0);
    var short_record = parsed;
    short_record.fragment = short_fragment;
    try std.testing.expectError(
        error.Truncated,
        cipher.unprotectRecord(allocator, short_record),
    );

    const oversized_fragment = try allocator.alloc(u8, max_record_fragment_length + 1);
    defer allocator.free(oversized_fragment);
    @memset(oversized_fragment, 0);
    var oversized_record = parsed;
    oversized_record.fragment = oversized_fragment;
    try std.testing.expectError(
        error.RecordTooLarge,
        cipher.unprotectRecord(allocator, oversized_record),
    );
}

test "DTLS 1.2 AEAD round-trips empty and maximum-sized records at exact limits" {
    try expectCipherBounds(handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256);
    try expectCipherBounds(handshake.cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384);
    try expectCipherBounds(handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256);
}

fn expectTamperRejection(cipher_suite: u16) !void {
    const allocator = std.testing.allocator;
    const algorithm = try cipherAlgorithm(cipher_suite);
    const key = testSequence(0x80, key_schedule.max_key_length);
    const fixed_iv = testSequence(0xA0, key_schedule.max_fixed_iv_length);
    var cipher = try RecordCipher.init(
        cipher_suite,
        key[0..keyLength(algorithm)],
        fixed_iv[0..fixedIvLength(algorithm)],
    );
    defer cipher.deinit();

    const plaintext = "authenticated DTLS payload";
    const metadata: RecordMetadata = .{
        .content_type = .application_data,
        .version = .dtls_1_2,
        .epoch = 9,
        .sequence_number = 0x0000_0000_1234,
    };
    const wire = try cipher.protectRecord(allocator, metadata, plaintext);
    defer allocator.free(wire);
    const record = try dtls.parseExactRecord(wire);

    var wrong_epoch = record;
    wrong_epoch.epoch ^= 1;
    try std.testing.expectError(
        error.AuthenticationFailed,
        cipher.unprotectRecord(allocator, wrong_epoch),
    );

    var wrong_sequence = record;
    wrong_sequence.sequence_number ^= 1;
    try std.testing.expectError(
        error.AuthenticationFailed,
        cipher.unprotectRecord(allocator, wrong_sequence),
    );

    var wrong_content_type = record;
    wrong_content_type.content_type = .handshake;
    try std.testing.expectError(
        error.AuthenticationFailed,
        cipher.unprotectRecord(allocator, wrong_content_type),
    );

    var wrong_version = record;
    wrong_version.version = .dtls_1_0;
    try std.testing.expectError(
        error.UnsupportedVersion,
        cipher.unprotectRecord(allocator, wrong_version),
    );
    var wrong_version_metadata = metadata;
    wrong_version_metadata.version = .dtls_1_0;
    try std.testing.expectError(
        error.UnsupportedVersion,
        cipher.protectRecord(allocator, wrong_version_metadata, plaintext),
    );

    var plaintext_control = record;
    plaintext_control.content_type = .change_cipher_spec;
    try std.testing.expectError(
        error.UnprotectedContentType,
        cipher.unprotectRecord(allocator, plaintext_control),
    );
    var plaintext_metadata = metadata;
    plaintext_metadata.content_type = .change_cipher_spec;
    try std.testing.expectError(
        error.UnprotectedContentType,
        cipher.protectRecord(allocator, plaintext_metadata, plaintext),
    );

    const tampered = try allocator.dupe(u8, record.fragment);
    defer allocator.free(tampered);
    var tampered_record = record;
    tampered_record.fragment = tampered;

    const cipher_start: usize = if (algorithm == .chacha20_poly1305)
        0
    else
        explicit_nonce_length;
    tampered[cipher_start] ^= 1;
    try std.testing.expectError(
        error.AuthenticationFailed,
        cipher.unprotectRecord(allocator, tampered_record),
    );
    tampered[cipher_start] ^= 1;

    tampered[tampered.len - 1] ^= 1;
    try std.testing.expectError(
        error.AuthenticationFailed,
        cipher.unprotectRecord(allocator, tampered_record),
    );
    tampered[tampered.len - 1] ^= 1;

    if (algorithm != .chacha20_poly1305) {
        tampered[0] ^= 1;
        try std.testing.expectError(
            error.AuthenticationFailed,
            cipher.unprotectRecord(allocator, tampered_record),
        );
        tampered[0] ^= 1;
    }

    const prefix_length: usize = cipher_start;
    const original_ciphertext_length =
        record.fragment.len - prefix_length - tag_length;
    const shortened = try allocator.alloc(u8, record.fragment.len - 1);
    defer allocator.free(shortened);
    @memcpy(shortened[0..prefix_length], record.fragment[0..prefix_length]);
    @memcpy(
        shortened[prefix_length..][0 .. original_ciphertext_length - 1],
        record.fragment[prefix_length..][0 .. original_ciphertext_length - 1],
    );
    @memcpy(
        shortened[prefix_length + original_ciphertext_length - 1 ..],
        record.fragment[record.fragment.len - tag_length ..],
    );
    var shortened_record = record;
    shortened_record.fragment = shortened;
    try std.testing.expectError(
        error.AuthenticationFailed,
        cipher.unprotectRecord(allocator, shortened_record),
    );
}

test "DTLS 1.2 AEAD authenticates metadata and rejects ciphertext tampering" {
    try expectTamperRejection(handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256);
    try expectTamperRejection(handshake.cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384);
    try expectTamperRejection(handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256);
}

test "DTLS 1.2 AEAD directional traffic keys isolate peers and free cleanly" {
    var safe_allocator: std.heap.SafeAllocator = .init(std.testing.allocator, .{});
    defer std.debug.assert(safe_allocator.deinit() == 0);
    const allocator = safe_allocator.allocator();

    const master_secret = testSequence(0x30, key_schedule.master_secret_length);
    const client_random = testSequence(0x00, handshake.random_length);
    const server_random = testSequence(0x20, handshake.random_length);
    var traffic_keys: key_schedule.TrafficKeys = undefined;
    try key_schedule.deriveTrafficKeys(
        &master_secret,
        handshake.cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384,
        client_random,
        server_random,
        &traffic_keys,
    );
    defer traffic_keys.deinit();

    var client_cipher = try RecordCipher.fromTrafficKeys(&traffic_keys, .client_write);
    defer client_cipher.deinit();
    var server_cipher = try RecordCipher.fromTrafficKeys(&traffic_keys, .server_write);
    defer server_cipher.deinit();

    const metadata: RecordMetadata = .{
        .content_type = .application_data,
        .version = .dtls_1_2,
        .epoch = 1,
        .sequence_number = 1,
    };
    const client_wire = try client_cipher.protectRecord(allocator, metadata, "client");
    defer allocator.free(client_wire);
    const server_wire = try server_cipher.protectRecord(allocator, metadata, "server");
    defer allocator.free(server_wire);

    const client_record = try dtls.parseExactRecord(client_wire);
    const server_record = try dtls.parseExactRecord(server_wire);
    const opened_client = try client_cipher.unprotectRecord(allocator, client_record);
    defer allocator.free(opened_client);
    try std.testing.expectEqualStrings("client", opened_client);
    const opened_server = try server_cipher.unprotectRecord(allocator, server_record);
    defer allocator.free(opened_server);
    try std.testing.expectEqualStrings("server", opened_server);

    try std.testing.expectError(
        error.AuthenticationFailed,
        server_cipher.unprotectRecord(allocator, client_record),
    );
    try std.testing.expectError(
        error.AuthenticationFailed,
        client_cipher.unprotectRecord(allocator, server_record),
    );
}
