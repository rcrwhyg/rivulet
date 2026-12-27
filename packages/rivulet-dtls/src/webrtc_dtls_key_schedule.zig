const std = @import("std");
const dtls = @import("webrtc_dtls.zig");
const handshake = @import("webrtc_dtls_handshake.zig");

/// DTLS 1.2 SHA-256/SHA-384 transcript hashing, TLS 1.2 PRF and AEAD key
/// schedule. All outputs are bounded stack values; no allocations are needed.
pub const DtlsKeyScheduleError = dtls.DtlsError || error{
    UnsupportedCipherSuite,
    InvalidSecret,
    InvalidLabel,
    InvalidSeed,
    TooMuchPrfOutput,
};

pub const HashAlgorithm = enum(u8) {
    sha256,
    sha384,
};

pub const max_secret_length = 64;
pub const max_label_length = 255;
pub const max_seed_length = 256;
pub const max_prf_output_length = 256;
pub const master_secret_length = 48;
pub const finished_verify_data_length = handshake.finished_verify_data_length;
pub const max_key_length = 32;
pub const max_fixed_iv_length = 12;
pub const max_key_block_length = 2 * max_key_length + 2 * max_fixed_iv_length;

pub const master_secret_label = "master secret";
pub const extended_master_secret_label = "extended master secret";
pub const key_expansion_label = "key expansion";
pub const client_finished_label = "client finished";
pub const server_finished_label = "server finished";

pub const MasterSecret = [master_secret_length]u8;
pub const VerifyData = [finished_verify_data_length]u8;

pub const Digest = union(HashAlgorithm) {
    sha256: [32]u8,
    sha384: [48]u8,

    pub fn algorithm(self: *const Digest) HashAlgorithm {
        return switch (self.*) {
            .sha256 => .sha256,
            .sha384 => .sha384,
        };
    }

    pub fn slice(self: *const Digest) []const u8 {
        return switch (self.*) {
            .sha256 => |*bytes| bytes,
            .sha384 => |*bytes| bytes,
        };
    }

    pub fn eql(self: *const Digest, other: *const Digest) bool {
        return switch (self.*) {
            .sha256 => |a| switch (other.*) {
                .sha256 => |b| std.crypto.timing_safe.eql([32]u8, a, b),
                .sha384 => false,
            },
            .sha384 => |a| switch (other.*) {
                .sha256 => false,
                .sha384 => |b| std.crypto.timing_safe.eql([48]u8, a, b),
            },
        };
    }
};

pub const TranscriptHasher = union(HashAlgorithm) {
    sha256: std.crypto.hash.sha2.Sha256,
    sha384: std.crypto.hash.sha2.Sha384,

    pub fn init(algorithm: HashAlgorithm) TranscriptHasher {
        return switch (algorithm) {
            .sha256 => .{ .sha256 = std.crypto.hash.sha2.Sha256.init(.{}) },
            .sha384 => .{ .sha384 = std.crypto.hash.sha2.Sha384.init(.{}) },
        };
    }

    pub fn update(self: *TranscriptHasher, data: []const u8) void {
        switch (self.*) {
            .sha256 => |*hasher| hasher.update(data),
            .sha384 => |*hasher| hasher.update(data),
        }
    }

    /// Hashes a canonical reassembled DTLS handshake message. Callers choose
    /// transcript membership; DTLS 1.2 excludes HelloVerifyRequest and the
    /// first cookie-less ClientHello from the handshake transcript.
    pub fn updateHandshakeMessage(
        self: *TranscriptHasher,
        message_type: dtls.HandshakeType,
        message_seq: u16,
        body: []const u8,
    ) DtlsKeyScheduleError!void {
        if (body.len > dtls.max_handshake_message) return error.HandshakeTooLarge;
        var header: [dtls.handshake_header_length]u8 = @splat(0);
        header[0] = @backingInt(message_type);
        std.mem.writeInt(u24, header[1..4], @intCast(body.len), .big);
        std.mem.writeInt(u16, header[4..6], message_seq, .big);
        std.mem.writeInt(u24, header[9..12], @intCast(body.len), .big);
        self.update(&header);
        self.update(body);
    }

    pub fn digest(self: TranscriptHasher) Digest {
        var copy = self;
        switch (copy) {
            .sha256 => |*hasher| {
                var out: [32]u8 = undefined;
                hasher.final(&out);
                return .{ .sha256 = out };
            },
            .sha384 => |*hasher| {
                var out: [48]u8 = undefined;
                hasher.final(&out);
                return .{ .sha384 = out };
            },
        }
    }
};

fn pHash(
    comptime Hmac: type,
    secret: []const u8,
    part1: []const u8,
    part2: []const u8,
    output: []u8,
) void {
    var a: [Hmac.mac_length]u8 = undefined;
    {
        var hmac = Hmac.init(secret);
        hmac.update(part1);
        hmac.update(part2);
        hmac.final(&a);
        std.crypto.secureZero(u8, std.mem.asBytes(&hmac));
    }

    var offset: usize = 0;
    while (offset < output.len) {
        var block: [Hmac.mac_length]u8 = undefined;
        {
            var hmac = Hmac.init(secret);
            hmac.update(&a);
            hmac.update(part1);
            hmac.update(part2);
            hmac.final(&block);
            std.crypto.secureZero(u8, std.mem.asBytes(&hmac));
        }
        const take = @min(output.len - offset, block.len);
        @memcpy(output[offset..][0..take], block[0..take]);
        offset += take;
        std.crypto.secureZero(u8, &block);

        if (offset < output.len) {
            var next: [Hmac.mac_length]u8 = undefined;
            var hmac = Hmac.init(secret);
            hmac.update(&a);
            hmac.final(&next);
            std.crypto.secureZero(u8, std.mem.asBytes(&hmac));
            a = next;
            std.crypto.secureZero(u8, &next);
        }
    }
    std.crypto.secureZero(u8, &a);
}

pub fn tls12Prf(
    algorithm: HashAlgorithm,
    secret: []const u8,
    label: []const u8,
    seed: []const u8,
    output: []u8,
) DtlsKeyScheduleError!void {
    if (secret.len == 0 or secret.len > max_secret_length) return error.InvalidSecret;
    if (label.len == 0 or label.len > max_label_length) return error.InvalidLabel;
    if (seed.len > max_seed_length) return error.InvalidSeed;
    if (output.len > max_prf_output_length) return error.TooMuchPrfOutput;
    if (output.len == 0) return;

    switch (algorithm) {
        .sha256 => pHash(
            std.crypto.auth.hmac.sha2.HmacSha256,
            secret,
            label,
            seed,
            output,
        ),
        .sha384 => pHash(
            std.crypto.auth.hmac.sha2.HmacSha384,
            secret,
            label,
            seed,
            output,
        ),
    }
}

pub fn deriveMasterSecret(
    pre_master_secret: []const u8,
    client_random: [handshake.random_length]u8,
    server_random: [handshake.random_length]u8,
    algorithm: HashAlgorithm,
) DtlsKeyScheduleError!MasterSecret {
    var seed: [2 * handshake.random_length]u8 = undefined;
    @memcpy(seed[0..handshake.random_length], &client_random);
    @memcpy(seed[handshake.random_length..], &server_random);
    var secret: MasterSecret = undefined;
    try tls12Prf(algorithm, pre_master_secret, master_secret_label, &seed, &secret);
    return secret;
}

pub fn deriveExtendedMasterSecret(
    pre_master_secret: []const u8,
    session_hash: *const Digest,
) DtlsKeyScheduleError!MasterSecret {
    var secret: MasterSecret = undefined;
    try tls12Prf(
        session_hash.algorithm(),
        pre_master_secret,
        extended_master_secret_label,
        session_hash.slice(),
        &secret,
    );
    return secret;
}

const CipherSuiteParameters = struct {
    hash: HashAlgorithm,
    key_length: usize,
    fixed_iv_length: usize,
};

fn cipherSuiteParameters(cipher_suite: u16) DtlsKeyScheduleError!CipherSuiteParameters {
    return switch (cipher_suite) {
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        handshake.cipher_suite_ecdhe_rsa_aes_128_gcm_sha256,
        => .{ .hash = .sha256, .key_length = 16, .fixed_iv_length = 4 },
        handshake.cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384 => .{
            .hash = .sha384,
            .key_length = 32,
            .fixed_iv_length = 4,
        },
        handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256 => .{
            .hash = .sha256,
            .key_length = 32,
            .fixed_iv_length = 12,
        },
        else => error.UnsupportedCipherSuite,
    };
}

pub fn hashAlgorithmForCipherSuite(cipher_suite: u16) DtlsKeyScheduleError!HashAlgorithm {
    return (try cipherSuiteParameters(cipher_suite)).hash;
}

pub const TrafficKeys = struct {
    cipher_suite: u16,
    hash_algorithm: HashAlgorithm,
    client_write_key: [max_key_length]u8,
    client_write_key_length: usize,
    server_write_key: [max_key_length]u8,
    server_write_key_length: usize,
    client_write_iv: [max_fixed_iv_length]u8,
    client_write_iv_length: usize,
    server_write_iv: [max_fixed_iv_length]u8,
    server_write_iv_length: usize,

    pub fn deinit(self: *TrafficKeys) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        self.* = undefined;
    }

    pub fn clientKey(self: *const TrafficKeys) []const u8 {
        return self.client_write_key[0..self.client_write_key_length];
    }

    pub fn serverKey(self: *const TrafficKeys) []const u8 {
        return self.server_write_key[0..self.server_write_key_length];
    }

    pub fn clientIv(self: *const TrafficKeys) []const u8 {
        return self.client_write_iv[0..self.client_write_iv_length];
    }

    pub fn serverIv(self: *const TrafficKeys) []const u8 {
        return self.server_write_iv[0..self.server_write_iv_length];
    }
};

pub fn deriveTrafficKeys(
    master_secret: *const MasterSecret,
    cipher_suite: u16,
    client_random: [handshake.random_length]u8,
    server_random: [handshake.random_length]u8,
    output: *TrafficKeys,
) DtlsKeyScheduleError!void {
    const params = try cipherSuiteParameters(cipher_suite);
    const key_block_length = 2 * params.key_length + 2 * params.fixed_iv_length;
    if (key_block_length > max_key_block_length) return error.UnsupportedCipherSuite;

    var seed: [2 * handshake.random_length]u8 = undefined;
    @memcpy(seed[0..handshake.random_length], &server_random);
    @memcpy(seed[handshake.random_length..], &client_random);
    var key_block: [max_key_block_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_block);
    try tls12Prf(
        params.hash,
        master_secret[0..],
        key_expansion_label,
        &seed,
        key_block[0..key_block_length],
    );

    var cursor: usize = 0;
    var keys: TrafficKeys = .{
        .cipher_suite = cipher_suite,
        .hash_algorithm = params.hash,
        .client_write_key = @splat(0),
        .client_write_key_length = params.key_length,
        .server_write_key = @splat(0),
        .server_write_key_length = params.key_length,
        .client_write_iv = @splat(0),
        .client_write_iv_length = params.fixed_iv_length,
        .server_write_iv = @splat(0),
        .server_write_iv_length = params.fixed_iv_length,
    };
    @memcpy(
        keys.client_write_key[0..params.key_length],
        key_block[cursor..][0..params.key_length],
    );
    cursor += params.key_length;
    @memcpy(
        keys.server_write_key[0..params.key_length],
        key_block[cursor..][0..params.key_length],
    );
    cursor += params.key_length;
    @memcpy(
        keys.client_write_iv[0..params.fixed_iv_length],
        key_block[cursor..][0..params.fixed_iv_length],
    );
    cursor += params.fixed_iv_length;
    @memcpy(
        keys.server_write_iv[0..params.fixed_iv_length],
        key_block[cursor..][0..params.fixed_iv_length],
    );
    cursor += params.fixed_iv_length;
    std.debug.assert(cursor == key_block_length);

    output.* = keys;
    std.crypto.secureZero(u8, std.mem.asBytes(&keys));
}

pub fn finishedVerifyData(
    master_secret: *const MasterSecret,
    label: []const u8,
    transcript: *const Digest,
) DtlsKeyScheduleError!VerifyData {
    var verify_data: VerifyData = undefined;
    try tls12Prf(
        transcript.algorithm(),
        master_secret[0..],
        label,
        transcript.slice(),
        &verify_data,
    );
    return verify_data;
}

pub fn clientFinishedVerifyData(
    master_secret: *const MasterSecret,
    transcript: *const Digest,
) DtlsKeyScheduleError!VerifyData {
    return finishedVerifyData(master_secret, client_finished_label, transcript);
}

pub fn serverFinishedVerifyData(
    master_secret: *const MasterSecret,
    transcript: *const Digest,
) DtlsKeyScheduleError!VerifyData {
    return finishedVerifyData(master_secret, server_finished_label, transcript);
}

pub fn verifyFinished(
    master_secret: *const MasterSecret,
    label: []const u8,
    transcript: *const Digest,
    received: []const u8,
) DtlsKeyScheduleError!bool {
    if (received.len != finished_verify_data_length) return false;
    var expected = try finishedVerifyData(master_secret, label, transcript);
    defer std.crypto.secureZero(u8, &expected);
    return std.crypto.timing_safe.eql(
        [finished_verify_data_length]u8,
        expected,
        received[0..finished_verify_data_length].*,
    );
}

pub fn verifyClientFinished(
    master_secret: *const MasterSecret,
    transcript: *const Digest,
    received: []const u8,
) DtlsKeyScheduleError!bool {
    return verifyFinished(master_secret, client_finished_label, transcript, received);
}

pub fn verifyServerFinished(
    master_secret: *const MasterSecret,
    transcript: *const Digest,
    received: []const u8,
) DtlsKeyScheduleError!bool {
    return verifyFinished(master_secret, server_finished_label, transcript, received);
}

fn testSequence(start: u8, comptime length: usize) [length]u8 {
    var output: [length]u8 = undefined;
    for (&output, 0..) |*byte, index| byte.* = start +% @as(u8, @intCast(index));
    return output;
}

fn expectHex(actual: []const u8, hex: []const u8) !void {
    var buffer: [max_prf_output_length]u8 = undefined;
    const expected = std.fmt.hexToBytes(&buffer, hex) catch return error.InvalidTestVector;
    try std.testing.expectEqualSlices(u8, expected, actual);
}

test "DTLS 1.2 PRF matches SHA-256 and SHA-384 vectors" {
    const secret = testSequence(0x00, 32);
    const seed = testSequence(0x00, 64);
    var output_256: [48]u8 = undefined;
    try tls12Prf(.sha256, &secret, master_secret_label, &seed, &output_256);
    try expectHex(
        &output_256,
        "2f759d1b14d26737622ba106d6321958f3913a545a502a34" ++
            "073d305f2c90fe73d184bf43c4352b4b83e1b58072a47eb8",
    );
    var output_384: [48]u8 = undefined;
    try tls12Prf(.sha384, &secret, master_secret_label, &seed, &output_384);
    try expectHex(
        &output_384,
        "21975a01bfd0f7b63cafba31ff1eba146c31e12c1ed7a68d" ++
            "156084f97198a5e5ce3c630f65e4ae09c7f5fa82e8d8439d",
    );
}

test "DTLS 1.2 transcript hashing includes canonical handshake headers" {
    var hasher_256 = TranscriptHasher.init(.sha256);
    try hasher_256.updateHandshakeMessage(.client_hello, 1, "hello");
    try hasher_256.updateHandshakeMessage(.server_hello, 0, "world");
    const digest_256 = hasher_256.digest();
    try expectHex(
        digest_256.slice(),
        "28f7bd1da5ae8708921fc475827a3cb3be8f0cbe7abb069f39c1a28ca5ed12f3",
    );
    const digest_256_copy = hasher_256.digest();
    try std.testing.expect(digest_256.eql(&digest_256_copy));
    try std.testing.expectEqual(HashAlgorithm.sha256, digest_256.algorithm());

    var hasher_384 = TranscriptHasher.init(.sha384);
    try hasher_384.updateHandshakeMessage(.client_hello, 1, "hello");
    try hasher_384.updateHandshakeMessage(.server_hello, 0, "world");
    const digest_384 = hasher_384.digest();
    try expectHex(
        digest_384.slice(),
        "abee65388d29f61b3aa32c645e819c2c52f0f2a1f9375dad" ++
            "a1b3cd97f3d0e02ceada0c8127c5d128004d5475c7d16d02",
    );
    try std.testing.expect(!digest_256.eql(&digest_384));

    hasher_256.update("!");
    try std.testing.expect(!digest_256.eql(&hasher_256.digest()));
}

test "DTLS 1.2 master secret, extended master secret and key blocks match vectors" {
    const pre_master_secret = testSequence(0xA0, 32);
    const client_random = testSequence(0x00, 32);
    const server_random = testSequence(0x20, 32);
    const master_256 = try deriveMasterSecret(
        &pre_master_secret,
        client_random,
        server_random,
        .sha256,
    );
    try expectHex(
        &master_256,
        "ce56f5f44f5819d347ba57d856306262c42f5cb380bfa5cd" ++
            "9f7efbbf821b95bbf296e17520c9979845da5f70a6c9adfb",
    );
    const master_384 = try deriveMasterSecret(
        &pre_master_secret,
        client_random,
        server_random,
        .sha384,
    );
    try expectHex(
        &master_384,
        "364ee6dfebc88c8dde35b37878fa988243317dcb32c95566" ++
            "b3f52bc96462f099681562f8b62f0b5f15dc2b25be0e0b7a",
    );

    var session_hash_bytes: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(
        "dtls session transcript",
        &session_hash_bytes,
        .{},
    );
    const session_hash = Digest{ .sha256 = session_hash_bytes };
    try expectHex(
        session_hash.slice(),
        "8e78c3f88abd9b7449acbff6e9d74d56e7aaabc92bcae21c10c1e49e0073b715",
    );
    const extended_master = try deriveExtendedMasterSecret(
        &pre_master_secret,
        &session_hash,
    );
    try expectHex(
        &extended_master,
        "685f9cbe694c9fa77b9d8d2e48b1283443cb1653a632b774" ++
            "8d6b492dcc4da69f5570cf9701e43606e51ce375bd0689d6",
    );

    const master_secret = testSequence(0x30, master_secret_length);
    var aes128_keys: TrafficKeys = undefined;
    try deriveTrafficKeys(
        &master_secret,
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        client_random,
        server_random,
        &aes128_keys,
    );
    defer aes128_keys.deinit();
    try expectHex(
        aes128_keys.clientKey(),
        "2c6cf4f2f026d6b09f77095117124eb7",
    );
    try expectHex(
        aes128_keys.serverKey(),
        "d2bdead8fcdbcf7383772c3f3998cc4e",
    );
    try expectHex(aes128_keys.clientIv(), "a64dd1c9");
    try expectHex(aes128_keys.serverIv(), "3802a8f3");
    try std.testing.expectEqual(HashAlgorithm.sha256, aes128_keys.hash_algorithm);

    var aes256_keys: TrafficKeys = undefined;
    try deriveTrafficKeys(
        &master_secret,
        handshake.cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384,
        client_random,
        server_random,
        &aes256_keys,
    );
    defer aes256_keys.deinit();
    try expectHex(
        aes256_keys.clientKey(),
        "61ec3fdd15e257642e586229e49c9f81bf5ebe95b1fdea1a6b276f50329e304f",
    );
    try expectHex(
        aes256_keys.serverKey(),
        "c7bd4c9fd0a5f66d2eb2e798945572e8ebc8715a26d527194da3bc3cf5928ad5",
    );
    try expectHex(aes256_keys.clientIv(), "cab95db1");
    try expectHex(aes256_keys.serverIv(), "ab4a1ec1");
    try std.testing.expectEqual(HashAlgorithm.sha384, aes256_keys.hash_algorithm);

    var chacha_keys: TrafficKeys = undefined;
    try deriveTrafficKeys(
        &master_secret,
        handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256,
        client_random,
        server_random,
        &chacha_keys,
    );
    defer chacha_keys.deinit();
    try expectHex(
        chacha_keys.clientKey(),
        "2c6cf4f2f026d6b09f77095117124eb7d2bdead8fcdbcf7383772c3f3998cc4e",
    );
    try expectHex(
        chacha_keys.serverKey(),
        "a64dd1c93802a8f3312fbd9265eb50a97ea208fbc44607725e10fb3cef1a301d",
    );
    try expectHex(chacha_keys.clientIv(), "d4bfe99d5c53a3be8d350422");
    try expectHex(chacha_keys.serverIv(), "79ed9711be326b2cb44fde81");
}

test "DTLS 1.2 Finished verify data and verification match vectors" {
    const master_secret = testSequence(0x30, master_secret_length);
    var digest_256_bytes: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("dtls transcript", &digest_256_bytes, .{});
    const transcript_256 = Digest{ .sha256 = digest_256_bytes };
    try expectHex(
        transcript_256.slice(),
        "441e3020d9da0bd008abbaac9f714e2e76e29dcd17c395ac0ce5fbd3197b04d6",
    );
    const client_256 = try clientFinishedVerifyData(&master_secret, &transcript_256);
    const server_256 = try serverFinishedVerifyData(&master_secret, &transcript_256);
    try expectHex(&client_256, "ed2dcfc5c58050ba230df12c");
    try expectHex(&server_256, "912ed54ea969651cc5d8aacd");
    try std.testing.expect(try verifyClientFinished(&master_secret, &transcript_256, &client_256));
    try std.testing.expect(try verifyServerFinished(&master_secret, &transcript_256, &server_256));
    try std.testing.expect(!try verifyClientFinished(&master_secret, &transcript_256, &server_256));
    var tampered = client_256;
    tampered[0] ^= 1;
    try std.testing.expect(!try verifyClientFinished(&master_secret, &transcript_256, &tampered));
    try std.testing.expect(!try verifyClientFinished(&master_secret, &transcript_256, &.{1}));

    var digest_384_bytes: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash("dtls transcript", &digest_384_bytes, .{});
    const transcript_384 = Digest{ .sha384 = digest_384_bytes };
    try expectHex(
        transcript_384.slice(),
        "70c55eeaf29ad4e108f892e8c8b6fbe8fd6ba16f96988a10" ++
            "43911ef3b811c1f1e4c05faeb011d22aa489e6a31a5e632b",
    );
    const client_384 = try clientFinishedVerifyData(&master_secret, &transcript_384);
    const server_384 = try serverFinishedVerifyData(&master_secret, &transcript_384);
    try expectHex(&client_384, "d1841e684d1a6769a637ab05");
    try expectHex(&server_384, "98ca50513115dd9eb7a76f67");
    try std.testing.expect(try verifyClientFinished(&master_secret, &transcript_384, &client_384));
    try std.testing.expect(try verifyServerFinished(&master_secret, &transcript_384, &server_384));
    try std.testing.expect(!try verifyClientFinished(&master_secret, &transcript_256, &client_384));
}

test "DTLS 1.2 key schedule rejects invalid bounds and unsupported suites" {
    var output: [8]u8 = undefined;
    try std.testing.expectError(
        error.InvalidSecret,
        tls12Prf(.sha256, &.{}, "label", "seed", &output),
    );
    try std.testing.expectError(
        error.InvalidLabel,
        tls12Prf(.sha256, "secret", &.{}, "seed", &output),
    );
    const long_seed: [max_seed_length + 1]u8 = @splat(0);
    try std.testing.expectError(
        error.InvalidSeed,
        tls12Prf(.sha256, "secret", "label", &long_seed, &output),
    );
    var oversized_output: [max_prf_output_length + 1]u8 = undefined;
    try std.testing.expectError(
        error.TooMuchPrfOutput,
        tls12Prf(.sha256, "secret", "label", "seed", &oversized_output),
    );

    var hasher = TranscriptHasher.init(.sha256);
    const oversized_body: [dtls.max_handshake_message + 1]u8 = @splat(0);
    try std.testing.expectError(
        error.HandshakeTooLarge,
        hasher.updateHandshakeMessage(.client_hello, 0, &oversized_body),
    );

    const master_secret = testSequence(0x11, master_secret_length);
    const client_random = testSequence(0x00, 32);
    const server_random = testSequence(0x20, 32);
    var keys: TrafficKeys = undefined;
    try std.testing.expectError(
        error.UnsupportedCipherSuite,
        deriveTrafficKeys(&master_secret, 0xFFFF, client_random, server_random, &keys),
    );
}
