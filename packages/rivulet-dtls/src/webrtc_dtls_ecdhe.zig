const std = @import("std");
const handshake = @import("webrtc_dtls_handshake.zig");

/// DTLS 1.2 P-256 ECDHE key agreement and ECDSA authentication helpers.
pub const DtlsEcdheError = handshake.DtlsHandshakeError || error{
    InvalidPrivateKey,
    InvalidPublicKey,
    InvalidKeyExchange,
    InvalidCertificatePublicKey,
    InvalidSignatureAlgorithm,
    InvalidSignature,
    SignatureVerificationFailed,
    SigningFailed,
};

pub const p256_secret_key_length = 32;
pub const p256_public_key_length = 65;
pub const p256_shared_secret_length = 32;
pub const p256_uncompressed_point_prefix = 0x04;

const EcdsaP256Sha256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const P256 = std.crypto.ecc.P256;

pub const EcdheKeyPair = struct {
    secret_key: [p256_secret_key_length]u8,
    public_key: [p256_public_key_length]u8,

    pub fn deinit(self: *EcdheKeyPair) void {
        std.crypto.secureZero(u8, &self.secret_key);
        self.* = undefined;
    }
};

/// Derives a deterministic P-256 ECDHE key pair from a caller-supplied secret
/// seed. Callers must provide cryptographically secure random seed material.
pub fn keyPairFromSeed(seed: [p256_secret_key_length]u8) DtlsEcdheError!EcdheKeyPair {
    var signing_key = EcdsaP256Sha256.KeyPair.generateDeterministic(seed) catch
        return error.InvalidPrivateKey;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&signing_key));
    return keyPairFromSecret(signing_key.secret_key.toBytes());
}

pub fn keyPairFromSecret(secret_key: [p256_secret_key_length]u8) DtlsEcdheError!EcdheKeyPair {
    var scalar = P256.scalar.Scalar.fromBytes(secret_key, .big) catch
        return error.InvalidPrivateKey;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&scalar));
    if (scalar.isZero()) return error.InvalidPrivateKey;
    const public_point = P256.basePoint.mul(secret_key, .big) catch
        return error.InvalidPrivateKey;
    return .{
        .secret_key = secret_key,
        .public_key = public_point.toUncompressedSec1(),
    };
}

/// Computes the TLS 1.2 ECDHE pre-master secret: the big-endian x-coordinate
/// of the shared P-256 point.
pub fn computeSharedSecret(
    secret_key: *const [p256_secret_key_length]u8,
    peer_public_key: []const u8,
) DtlsEcdheError![p256_shared_secret_length]u8 {
    var scalar = P256.scalar.Scalar.fromBytes(secret_key.*, .big) catch
        return error.InvalidPrivateKey;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&scalar));
    if (scalar.isZero()) return error.InvalidPrivateKey;
    const peer_point = try parseUncompressedPoint(peer_public_key);
    var shared = peer_point.mul(secret_key.*, .big) catch
        return error.InvalidKeyExchange;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&shared));
    return shared.affineCoordinates().x.toBytes(.big);
}

/// Signs `client_random || server_random || ServerECDHParams` and returns an
/// encoded DTLS ServerKeyExchange body.
pub fn signServerKeyExchange(
    allocator: std.mem.Allocator,
    signing_key: *const EcdsaP256Sha256.KeyPair,
    client_random: [handshake.random_length]u8,
    server_random: [handshake.random_length]u8,
    ephemeral_public_key: []const u8,
    noise: ?[EcdsaP256Sha256.noise_length]u8,
) DtlsEcdheError![]u8 {
    _ = try parseUncompressedPoint(ephemeral_public_key);
    var params: [1 + 2 + 1 + p256_public_key_length]u8 = undefined;
    params[0] = handshake.curve_type_named_curve;
    std.mem.writeInt(u16, params[1..3], handshake.named_curve_secp256r1, .big);
    params[3] = p256_public_key_length;
    @memcpy(params[4..], ephemeral_public_key);

    var signer = signing_key.*.signer(noise) catch return error.SigningFailed;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&signer));
    signer.update(&client_random);
    signer.update(&server_random);
    signer.update(&params);
    const signature = signer.finalize() catch return error.SigningFailed;
    var der_buffer: [EcdsaP256Sha256.Signature.der_encoded_length_max]u8 = undefined;
    const der = signature.toDer(&der_buffer);

    return handshake.encodeServerKeyExchange(allocator, .{
        .named_curve = handshake.named_curve_secp256r1,
        .public_key = ephemeral_public_key,
        .signature_algorithm = handshake.signature_hash_ecdsa_secp256r1_sha256,
        .signature = der,
    });
}

pub fn verifyServerKeyExchange(
    client_random: [handshake.random_length]u8,
    server_random: [handshake.random_length]u8,
    body: []const u8,
    certificate_public_key: []const u8,
) DtlsEcdheError!void {
    const exchange = try handshake.parseServerKeyExchange(body);
    if (exchange.curve_type != handshake.curve_type_named_curve or
        exchange.named_curve != handshake.named_curve_secp256r1)
    {
        return error.InvalidKeyExchange;
    }
    if (exchange.signature_algorithm != handshake.signature_hash_ecdsa_secp256r1_sha256) {
        return error.InvalidSignatureAlgorithm;
    }
    _ = try parseUncompressedPoint(exchange.public_key);
    const public_key = EcdsaP256Sha256.PublicKey.fromSec1(certificate_public_key) catch
        return error.InvalidCertificatePublicKey;
    const signature = EcdsaP256Sha256.Signature.fromDer(exchange.signature) catch
        return error.InvalidSignature;
    var verifier = signature.verifier(public_key) catch
        return error.SignatureVerificationFailed;
    verifier.update(&client_random);
    verifier.update(&server_random);
    verifier.update(exchange.params);
    verifier.verify() catch return error.SignatureVerificationFailed;
}

/// Signs a precomputed SHA-256 handshake transcript hash and returns an encoded
/// DTLS CertificateVerify body.
pub fn signCertificateVerify(
    allocator: std.mem.Allocator,
    signing_key: *const EcdsaP256Sha256.KeyPair,
    transcript_hash: [32]u8,
    noise: ?[EcdsaP256Sha256.noise_length]u8,
) DtlsEcdheError![]u8 {
    const signature = signing_key.*.signPrehashed(transcript_hash, noise) catch
        return error.SigningFailed;
    var der_buffer: [EcdsaP256Sha256.Signature.der_encoded_length_max]u8 = undefined;
    const der = signature.toDer(&der_buffer);
    return handshake.encodeCertificateVerify(allocator, .{
        .signature_algorithm = handshake.signature_hash_ecdsa_secp256r1_sha256,
        .signature = der,
    });
}

pub fn verifyCertificateVerify(
    transcript_hash: [32]u8,
    body: []const u8,
    certificate_public_key: []const u8,
) DtlsEcdheError!void {
    const verify = try handshake.parseCertificateVerify(body);
    if (verify.signature_algorithm != handshake.signature_hash_ecdsa_secp256r1_sha256) {
        return error.InvalidSignatureAlgorithm;
    }
    const public_key = EcdsaP256Sha256.PublicKey.fromSec1(certificate_public_key) catch
        return error.InvalidCertificatePublicKey;
    const signature = EcdsaP256Sha256.Signature.fromDer(verify.signature) catch
        return error.InvalidSignature;
    signature.verifyPrehashed(transcript_hash, public_key) catch
        return error.SignatureVerificationFailed;
}

fn parseUncompressedPoint(encoded: []const u8) DtlsEcdheError!P256 {
    if (encoded.len != p256_public_key_length or
        encoded[0] != p256_uncompressed_point_prefix)
    {
        return error.InvalidPublicKey;
    }
    const point = P256.fromSec1(encoded) catch return error.InvalidPublicKey;
    point.rejectIdentity() catch return error.InvalidPublicKey;
    return point;
}

test "DTLS P-256 ECDHE key agreement matches peer and known vector" {
    const secret_a: [p256_secret_key_length]u8 = .{
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    };
    const secret_b: [p256_secret_key_length]u8 = .{
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    };
    var pair_a = try keyPairFromSecret(secret_a);
    defer pair_a.deinit();
    var pair_b = try keyPairFromSecret(secret_b);
    defer pair_b.deinit();
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0x04, 0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5,
            0x63, 0xA4, 0x40, 0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4,
            0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96, 0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A,
            0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16, 0x2B, 0xCE, 0x33,
            0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5,
        },
        &pair_a.public_key,
    );
    const shared_ab = try computeSharedSecret(&pair_a.secret_key, &pair_b.public_key);
    const shared_ba = try computeSharedSecret(&pair_b.secret_key, &pair_a.public_key);
    try std.testing.expectEqualSlices(u8, &shared_ab, &shared_ba);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0x7C, 0xF2, 0x7B, 0x18, 0x8D, 0x03, 0x4F, 0x7E, 0x8A, 0x52, 0x38, 0x03, 0x04,
            0xB5, 0x1A, 0xC3, 0xC0, 0x89, 0x69, 0xE2, 0x77, 0xF2, 0x1B, 0x35, 0xA6, 0x0B,
            0x48, 0xFC, 0x47, 0x66, 0x99, 0x78,
        },
        &shared_ab,
    );
}

test "DTLS ECDHE rejects invalid keys and public points" {
    var zero_secret: [p256_secret_key_length]u8 = @splat(0);
    try std.testing.expectError(error.InvalidPrivateKey, keyPairFromSecret(zero_secret));
    const valid = try keyPairFromSecret(@as([p256_secret_key_length]u8, @splat(1)));
    var pair = valid;
    defer pair.deinit();
    try std.testing.expectError(
        error.InvalidPublicKey,
        computeSharedSecret(&pair.secret_key, &.{}),
    );
    var wrong_prefix = pair.public_key;
    wrong_prefix[0] = 0x02;
    try std.testing.expectError(
        error.InvalidPublicKey,
        computeSharedSecret(&pair.secret_key, &wrong_prefix),
    );
    var invalid_point = pair.public_key;
    invalid_point[64] ^= 1;
    try std.testing.expectError(
        error.InvalidPublicKey,
        computeSharedSecret(&pair.secret_key, &invalid_point),
    );
    zero_secret = @splat(0);
    try std.testing.expectError(
        error.InvalidPrivateKey,
        computeSharedSecret(&zero_secret, &pair.public_key),
    );
}

test "DTLS ServerKeyExchange signs and verifies P-256 ECDSA" {
    const allocator = std.testing.allocator;
    const signing_key = try EcdsaP256Sha256.KeyPair.generateDeterministic(@splat(0x33));
    var ephemeral = try keyPairFromSecret(@as([p256_secret_key_length]u8, @splat(0x44)));
    defer ephemeral.deinit();
    const client_random: [handshake.random_length]u8 = @splat(0x11);
    const server_random: [handshake.random_length]u8 = @splat(0x22);
    const certificate_public_key = signing_key.public_key.toUncompressedSec1();

    const body = try signServerKeyExchange(
        allocator,
        &signing_key,
        client_random,
        server_random,
        &ephemeral.public_key,
        null,
    );
    defer allocator.free(body);
    try verifyServerKeyExchange(
        client_random,
        server_random,
        body,
        &certificate_public_key,
    );

    var tampered_random = client_random;
    tampered_random[0] ^= 1;
    try std.testing.expectError(
        error.SignatureVerificationFailed,
        verifyServerKeyExchange(tampered_random, server_random, body, &certificate_public_key),
    );
    try std.testing.expectError(
        error.SignatureVerificationFailed,
        verifyServerKeyExchange(client_random, server_random, body, &ephemeral.public_key),
    );

    var bad_curve = try allocator.dupe(u8, body);
    defer allocator.free(bad_curve);
    bad_curve[0] = 1;
    try std.testing.expectError(
        error.InvalidServerKeyExchange,
        verifyServerKeyExchange(client_random, server_random, bad_curve, &certificate_public_key),
    );
    var bad_named_curve = try allocator.dupe(u8, body);
    defer allocator.free(bad_named_curve);
    std.mem.writeInt(
        u16,
        bad_named_curve[1..3],
        handshake.named_curve_secp384r1,
        .big,
    );
    try std.testing.expectError(
        error.InvalidKeyExchange,
        verifyServerKeyExchange(
            client_random,
            server_random,
            bad_named_curve,
            &certificate_public_key,
        ),
    );

    var bad_algorithm = try allocator.dupe(u8, body);
    defer allocator.free(bad_algorithm);
    const params_length = 1 + 2 + 1 + p256_public_key_length;
    std.mem.writeInt(
        u16,
        bad_algorithm[params_length..][0..2],
        handshake.signature_hash_rsa_pkcs1_sha256,
        .big,
    );
    try std.testing.expectError(
        error.InvalidSignatureAlgorithm,
        verifyServerKeyExchange(
            client_random,
            server_random,
            bad_algorithm,
            &certificate_public_key,
        ),
    );

    var invalid_ephemeral = ephemeral.public_key;
    invalid_ephemeral[64] ^= 1;
    try std.testing.expectError(
        error.InvalidPublicKey,
        signServerKeyExchange(
            allocator,
            &signing_key,
            client_random,
            server_random,
            &invalid_ephemeral,
            null,
        ),
    );
}

test "DTLS CertificateVerify signs and verifies prehashed transcript" {
    const allocator = std.testing.allocator;
    const signing_key = try EcdsaP256Sha256.KeyPair.generateDeterministic(@splat(0x55));
    const certificate_public_key = signing_key.public_key.toUncompressedSec1();
    var transcript_hash: [32]u8 = undefined;
    for (&transcript_hash, 0..) |*byte, index| byte.* = @intCast(index);
    const body = try signCertificateVerify(
        allocator,
        &signing_key,
        transcript_hash,
        null,
    );
    defer allocator.free(body);
    try verifyCertificateVerify(transcript_hash, body, &certificate_public_key);

    var other_hash = transcript_hash;
    other_hash[0] ^= 1;
    try std.testing.expectError(
        error.SignatureVerificationFailed,
        verifyCertificateVerify(other_hash, body, &certificate_public_key),
    );
    const other_key = try EcdsaP256Sha256.KeyPair.generateDeterministic(@splat(0x66));
    const other_public = other_key.public_key.toUncompressedSec1();
    try std.testing.expectError(
        error.SignatureVerificationFailed,
        verifyCertificateVerify(transcript_hash, body, &other_public),
    );
    try std.testing.expectError(
        error.InvalidCertificatePublicKey,
        verifyCertificateVerify(transcript_hash, body, &.{}),
    );
}
