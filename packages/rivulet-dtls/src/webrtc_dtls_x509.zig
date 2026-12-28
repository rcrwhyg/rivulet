const std = @import("std");
const dtls = @import("webrtc_dtls.zig");
const fingerprint_mod = @import("fingerprint.zig");
const Fingerprint = fingerprint_mod.Fingerprint;

/// Bounded, allocation-free DER parsing and self-signed certificate validation
/// for the WebRTC DTLS 1.2 P-256 ECDSA/SHA-256 certificate profile.
///
/// This module intentionally validates the certificate structure, P-256 public
/// key, self-signature, optional validity window and SDP SHA-256 fingerprint.
/// It does not implement a general-purpose X.509 trust-store or revocation
/// engine.
pub const DtlsX509Error = error{
    InvalidCertificate,
    InvalidDer,
    UnsupportedVersion,
    UnsupportedAlgorithm,
    InvalidPublicKey,
    InvalidSignature,
    InvalidValidity,
    TooManyExtensions,
    CertificateNotSelfSigned,
    CertificateNotYetValid,
    CertificateExpired,
    FingerprintMismatch,
    SignatureVerificationFailed,
};

pub const max_certificate_length = dtls.max_handshake_message;
pub const max_extensions = 32;
pub const public_key_length = 65;
pub const fingerprint_length = fingerprint_mod.length;

const uncompressed_point_prefix: u8 = 0x04;
const oid_ec_public_key = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
const oid_prime256v1 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
const oid_ecdsa_with_sha256 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };

const EcdsaP256Sha256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const P256 = std.crypto.ecc.P256;

pub const CertificateVersion = enum(u8) {
    v1 = 0,
    v2 = 1,
    v3 = 2,
};

pub const Validity = struct {
    not_before_unix: i64,
    not_after_unix: i64,
};

pub const ParsedCertificate = struct {
    version: CertificateVersion,
    serial_number: []const u8,
    tbs_der: []const u8,
    issuer_der: []const u8,
    subject_der: []const u8,
    validity: Validity,
    public_key: [public_key_length]u8,
    signature_der: []const u8,
    fingerprint: Fingerprint,

    pub fn verifySelfSigned(self: *const ParsedCertificate) DtlsX509Error!void {
        if (!std.mem.eql(u8, self.issuer_der, self.subject_der)) {
            return error.CertificateNotSelfSigned;
        }
        const public_key = EcdsaP256Sha256.PublicKey.fromSec1(self.public_key[0..]) catch
            return error.InvalidPublicKey;
        const signature = EcdsaP256Sha256.Signature.fromDer(self.signature_der) catch
            return error.InvalidSignature;
        var verifier = signature.verifier(public_key) catch
            return error.SignatureVerificationFailed;
        verifier.update(self.tbs_der);
        verifier.verify() catch return error.SignatureVerificationFailed;
    }

    pub fn verifyFingerprint(
        self: *const ParsedCertificate,
        expected: Fingerprint,
    ) DtlsX509Error!void {
        if (!std.crypto.timing_safe.eql(
            [fingerprint_length]u8,
            self.fingerprint.bytes,
            expected.bytes,
        )) {
            return error.FingerprintMismatch;
        }
    }

    pub fn isValidAt(
        self: *const ParsedCertificate,
        now_unix_seconds: i64,
    ) DtlsX509Error!void {
        if (now_unix_seconds < self.validity.not_before_unix) {
            return error.CertificateNotYetValid;
        }
        if (now_unix_seconds > self.validity.not_after_unix) {
            return error.CertificateExpired;
        }
    }
};

pub const ValidationOptions = struct {
    expected_fingerprint: ?Fingerprint = null,
    now_unix_seconds: ?i64 = null,
};

pub fn certificateFingerprint(der: []const u8) Fingerprint {
    var fingerprint: Fingerprint = .{ .bytes = undefined };
    std.crypto.hash.sha2.Sha256.hash(der, &fingerprint.bytes, .{});
    return fingerprint;
}

/// Parses a bounded WebRTC P-256 ECDSA/SHA-256 certificate without verifying
/// its signature. The returned slices borrow `der`.
pub fn parseCertificate(der: []const u8) DtlsX509Error!ParsedCertificate {
    if (der.len == 0 or der.len > max_certificate_length) {
        return error.InvalidCertificate;
    }

    var cursor: usize = 0;
    const certificate = try expectTlv(der, &cursor, 0x30);
    if (cursor != der.len) return error.InvalidDer;

    var certificate_cursor: usize = 0;
    const tbs = try expectTlv(certificate.value, &certificate_cursor, 0x30);
    const outer_algorithm = try expectTlv(certificate.value, &certificate_cursor, 0x30);
    const signature_bits = try expectTlv(certificate.value, &certificate_cursor, 0x03);
    if (certificate_cursor != certificate.value.len) return error.InvalidDer;

    try validateEcdsaWithSha256(outer_algorithm);
    if (signature_bits.value.len < 2 or signature_bits.value[0] != 0) {
        return error.InvalidSignature;
    }
    const signature_der = signature_bits.value[1..];
    _ = EcdsaP256Sha256.Signature.fromDer(signature_der) catch
        return error.InvalidSignature;

    var tbs_cursor: usize = 0;
    var version: CertificateVersion = .v1;
    if (tbs.value.len > 0 and tbs.value[0] == 0xA0) {
        const version_explicit = try expectTlv(tbs.value, &tbs_cursor, 0xA0);
        var version_cursor: usize = 0;
        const version_integer = try expectTlv(version_explicit.value, &version_cursor, 0x02);
        if (version_cursor != version_explicit.value.len or
            version_integer.value.len != 1)
        {
            return error.InvalidDer;
        }
        version = std.enums.fromInt(CertificateVersion, version_integer.value[0]) orelse
            return error.UnsupportedVersion;
    }

    const serial_number = try expectTlv(tbs.value, &tbs_cursor, 0x02);
    if (!isCanonicalPositiveInteger(serial_number.value)) return error.InvalidDer;

    const inner_algorithm = try expectTlv(tbs.value, &tbs_cursor, 0x30);
    try validateEcdsaWithSha256(inner_algorithm);
    if (!std.mem.eql(u8, inner_algorithm.raw, outer_algorithm.raw)) {
        return error.InvalidCertificate;
    }

    const issuer = try expectTlv(tbs.value, &tbs_cursor, 0x30);
    const validity_tlv = try expectTlv(tbs.value, &tbs_cursor, 0x30);
    const validity = try parseValidity(validity_tlv.value);
    const subject = try expectTlv(tbs.value, &tbs_cursor, 0x30);
    const spki = try expectTlv(tbs.value, &tbs_cursor, 0x30);
    const public_key = try parseP256SubjectPublicKeyInfo(spki);

    var optional_stage: u8 = 0;
    while (tbs_cursor < tbs.value.len) {
        const optional = try readTlv(tbs.value, &tbs_cursor);
        switch (optional.tag) {
            0x81 => {
                if (version == .v1 or optional_stage >= 1) return error.InvalidDer;
                optional_stage = 1;
            },
            0x82 => {
                if (version == .v1 or optional_stage >= 2) return error.InvalidDer;
                optional_stage = 2;
            },
            0xA3 => {
                if (version != .v3 or optional_stage >= 3) return error.InvalidDer;
                try validateExtensions(optional);
                optional_stage = 3;
            },
            else => return error.InvalidDer,
        }
    }

    return .{
        .version = version,
        .serial_number = serial_number.value,
        .tbs_der = tbs.raw,
        .issuer_der = issuer.raw,
        .subject_der = subject.raw,
        .validity = validity,
        .public_key = public_key,
        .signature_der = signature_der,
        .fingerprint = certificateFingerprint(der),
    };
}

/// Parses and validates a self-signed WebRTC P-256 certificate, optionally
/// binding it to an SDP fingerprint and checking its validity at `now`.
pub fn validateSelfSignedP256Certificate(
    der: []const u8,
    options: ValidationOptions,
) DtlsX509Error!ParsedCertificate {
    const parsed = try parseCertificate(der);
    try parsed.verifySelfSigned();
    if (options.expected_fingerprint) |expected| {
        try parsed.verifyFingerprint(expected);
    }
    if (options.now_unix_seconds) |now| {
        try parsed.isValidAt(now);
    }
    return parsed;
}

const Tlv = struct {
    tag: u8,
    value: []const u8,
    raw: []const u8,
};

fn readTlv(input: []const u8, cursor: *usize) DtlsX509Error!Tlv {
    const start = cursor.*;
    if (start >= input.len) return error.InvalidDer;
    const tag = input[start];
    if ((tag & 0x1f) == 0x1f) return error.InvalidDer;
    var position = start + 1;
    if (position >= input.len) return error.InvalidDer;

    const first_length = input[position];
    position += 1;
    var length: usize = 0;
    if ((first_length & 0x80) == 0) {
        length = first_length;
    } else {
        const length_bytes = first_length & 0x7f;
        if (length_bytes == 0 or length_bytes > 4 or
            input.len - position < length_bytes)
        {
            return error.InvalidDer;
        }
        if (input[position] == 0) return error.InvalidDer;
        for (input[position..][0..length_bytes]) |byte| {
            length = (length << 8) | byte;
        }
        position += length_bytes;
        if (length < 0x80) return error.InvalidDer;
    }
    if (length > input.len - position) return error.InvalidDer;
    cursor.* = position + length;
    return .{
        .tag = tag,
        .value = input[position..][0..length],
        .raw = input[start..][0 .. position - start + length],
    };
}

fn expectTlv(input: []const u8, cursor: *usize, tag: u8) DtlsX509Error!Tlv {
    const tlv = try readTlv(input, cursor);
    if (tlv.tag != tag) return error.InvalidDer;
    return tlv;
}

fn validateEcdsaWithSha256(algorithm: Tlv) DtlsX509Error!void {
    if (algorithm.tag != 0x30) return error.InvalidDer;
    var cursor: usize = 0;
    const oid = try expectTlv(algorithm.value, &cursor, 0x06);
    if (!std.mem.eql(u8, oid.value, &oid_ecdsa_with_sha256)) {
        return error.UnsupportedAlgorithm;
    }
    if (cursor < algorithm.value.len) {
        const parameters = try readTlv(algorithm.value, &cursor);
        if (parameters.tag != 0x05 or parameters.value.len != 0) {
            return error.UnsupportedAlgorithm;
        }
    }
    if (cursor != algorithm.value.len) return error.InvalidDer;
}

fn parseP256SubjectPublicKeyInfo(spki: Tlv) DtlsX509Error![public_key_length]u8 {
    if (spki.tag != 0x30) return error.InvalidDer;
    var cursor: usize = 0;
    const algorithm = try expectTlv(spki.value, &cursor, 0x30);
    const subject_public_key = try expectTlv(spki.value, &cursor, 0x03);
    if (cursor != spki.value.len) return error.InvalidDer;

    var algorithm_cursor: usize = 0;
    const algorithm_oid = try expectTlv(algorithm.value, &algorithm_cursor, 0x06);
    if (!std.mem.eql(u8, algorithm_oid.value, &oid_ec_public_key)) {
        return error.UnsupportedAlgorithm;
    }
    const curve_oid = try expectTlv(algorithm.value, &algorithm_cursor, 0x06);
    if (!std.mem.eql(u8, curve_oid.value, &oid_prime256v1)) {
        return error.UnsupportedAlgorithm;
    }
    if (algorithm_cursor != algorithm.value.len) return error.InvalidDer;

    if (subject_public_key.value.len != 1 + public_key_length or
        subject_public_key.value[0] != 0)
    {
        return error.InvalidPublicKey;
    }
    const encoded_point = subject_public_key.value[1..];
    if (encoded_point[0] != uncompressed_point_prefix) return error.InvalidPublicKey;
    const point = P256.fromSec1(encoded_point) catch return error.InvalidPublicKey;
    point.rejectIdentity() catch return error.InvalidPublicKey;

    var public_key: [public_key_length]u8 = undefined;
    @memcpy(&public_key, encoded_point);
    return public_key;
}

fn isCanonicalPositiveInteger(bytes: []const u8) bool {
    if (bytes.len == 0 or (bytes[0] & 0x80) != 0) return false;
    if (bytes.len > 1 and bytes[0] == 0 and (bytes[1] & 0x80) == 0) return false;
    for (bytes) |byte| {
        if (byte != 0) return true;
    }
    return false;
}

fn parseValidity(input: []const u8) DtlsX509Error!Validity {
    var cursor: usize = 0;
    const not_before_tlv = try readTlv(input, &cursor);
    const not_after_tlv = try readTlv(input, &cursor);
    if (cursor != input.len) return error.InvalidDer;
    const not_before = try parseTime(not_before_tlv);
    const not_after = try parseTime(not_after_tlv);
    if (not_before > not_after) return error.InvalidValidity;
    return .{
        .not_before_unix = not_before,
        .not_after_unix = not_after,
    };
}

fn parseTime(tlv: Tlv) DtlsX509Error!i64 {
    var year: i64 = undefined;
    var offset: usize = undefined;
    switch (tlv.tag) {
        0x17 => {
            if (tlv.value.len != 13 or tlv.value[12] != 'Z') {
                return error.InvalidValidity;
            }
            const short_year = try parseTwoDigits(tlv.value, 0);
            year = if (short_year >= 50) 1900 + short_year else 2000 + short_year;
            offset = 2;
        },
        0x18 => {
            if (tlv.value.len != 15 or tlv.value[14] != 'Z') {
                return error.InvalidValidity;
            }
            year = try parseFourDigits(tlv.value, 0);
            if (year < 1) return error.InvalidValidity;
            offset = 4;
        },
        else => return error.InvalidValidity,
    }

    const month = try parseTwoDigits(tlv.value, offset);
    const day = try parseTwoDigits(tlv.value, offset + 2);
    const hour = try parseTwoDigits(tlv.value, offset + 4);
    const minute = try parseTwoDigits(tlv.value, offset + 6);
    const second = try parseTwoDigits(tlv.value, offset + 8);
    if (month < 1 or month > 12) return error.InvalidValidity;
    if (day < 1 or day > daysInMonth(year, month)) return error.InvalidValidity;
    if (hour > 23 or minute > 59 or second > 59) return error.InvalidValidity;

    return daysFromCivil(year, month, day) * 86_400 +
        hour * 3_600 + minute * 60 + second;
}

fn parseTwoDigits(input: []const u8, start: usize) DtlsX509Error!i64 {
    return (try parseDigit(input[start])) * 10 + try parseDigit(input[start + 1]);
}

fn parseFourDigits(input: []const u8, start: usize) DtlsX509Error!i64 {
    return (try parseDigit(input[start])) * 1000 +
        (try parseDigit(input[start + 1])) * 100 +
        (try parseDigit(input[start + 2])) * 10 +
        try parseDigit(input[start + 3]);
}

fn parseDigit(byte: u8) DtlsX509Error!i64 {
    if (byte < '0' or byte > '9') return error.InvalidValidity;
    return byte - '0';
}

fn daysInMonth(year: i64, month: i64) i64 {
    return switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if (isLeapYear(year)) 29 else 28,
        else => 0,
    };
}

fn isLeapYear(year: i64) bool {
    return (@mod(year, 4) == 0 and @mod(year, 100) != 0) or @mod(year, 400) == 0;
}

fn daysFromCivil(year: i64, month: i64, day: i64) i64 {
    const adjusted_year = if (month <= 2) year - 1 else year;
    const era = @divFloor(adjusted_year, 400);
    const year_of_era = adjusted_year - era * 400;
    const adjusted_month = if (month > 2) month - 3 else month + 9;
    const day_of_year = @divTrunc(153 * adjusted_month + 2, 5) + day - 1;
    const day_of_era = year_of_era * 365 +
        @divTrunc(year_of_era, 4) - @divTrunc(year_of_era, 100) +
        day_of_year;
    return era * 146_097 + day_of_era - 719_468;
}

fn validateExtensions(explicit_extensions: Tlv) DtlsX509Error!void {
    var cursor: usize = 0;
    const extension_list = try expectTlv(explicit_extensions.value, &cursor, 0x30);
    if (cursor != explicit_extensions.value.len) return error.InvalidDer;

    var seen: [max_extensions][]const u8 = undefined;
    var count: usize = 0;
    var list_cursor: usize = 0;
    while (list_cursor < extension_list.value.len) {
        const extension = try expectTlv(extension_list.value, &list_cursor, 0x30);
        if (count >= max_extensions) return error.TooManyExtensions;
        var extension_cursor: usize = 0;
        const oid = try expectTlv(extension.value, &extension_cursor, 0x06);
        if (oid.value.len == 0) return error.InvalidDer;
        for (seen[0..count]) |existing| {
            if (std.mem.eql(u8, existing, oid.value)) return error.InvalidCertificate;
        }
        seen[count] = oid.value;
        count += 1;

        if (extension_cursor < extension.value.len and
            extension.value[extension_cursor] == 0x01)
        {
            const critical = try expectTlv(extension.value, &extension_cursor, 0x01);
            if (critical.value.len != 1 or critical.value[0] != 0xFF) {
                return error.InvalidDer;
            }
        }
        _ = try expectTlv(extension.value, &extension_cursor, 0x04);
        if (extension_cursor != extension.value.len) return error.InvalidDer;
    }
    if (count == 0) return error.InvalidCertificate;
}

const test_certificate_hex =
    "3082018a30820130a0030201020210010203040506070809" ++
    "0a0b0c0d0e0f10300a06082a8648ce3d040302301e311c30" ++
    "1a06035504030c13526976756c6574205765625254432054" ++
    "6573743020170d3236313232303033333334315a180f3230" ++
    "3534303530373033333334315a301e311c301a0603550403" ++
    "0c13526976756c6574205765625254432054657374305930" ++
    "1306072a8648ce3d020106082a8648ce3d03010703420004" ++
    "1a35a4c9567eda757b2ba43af1b3a3df86c5e24c69b73831" ++
    "9d54d9db62da4338d9f486d2fd79a3926af9a5183bc82524" ++
    "530a92a05de514acb885a1b6502a0d65a34e304c301d0603" ++
    "551d0e041604142e2cdea810ac6dc07ab677e9d40dad4c92" ++
    "ac54c5300f0603551d130101ff040530030101ff301a0603" ++
    "551d1104133011820f726976756c65742e696e76616c6964" ++
    "300a06082a8648ce3d0403020348003045022005238013b2" ++
    "d825cdb1df5382f15415ee7d3b4140be8f75350184202a9f" ++
    "9de7f4022100c4856809717b8835f02b91f821dcadc812b2" ++
    "cf80d000fa3ef6db82aa5f73886e";

const test_public_key_hex =
    "041a35a4c9567eda757b2ba43af1b3a3df86c5e24c69b738319d54d9db62da4338" ++
    "d9f486d2fd79a3926af9a5183bc82524530a92a05de514acb885a1b6502a0d65";
const test_fingerprint_hex =
    "b1b0db1928afca88462f99274b3acf6279b5af2316cc1193d05063f41e669bf7";
const test_serial_hex = "0102030405060708090a0b0c0d0e0f10";
const test_signature_hex =
    "3045022005238013b2d825cdb1df5382f15415ee7d3b4140be8f75350184202a9f9de7f4" ++
    "022100c4856809717b8835f02b91f821dcadc812b2cf80d000fa3ef6db82aa5f73886e";

fn decodeHex(buffer: []u8, hex: []const u8) ![]u8 {
    return std.fmt.hexToBytes(buffer, hex) catch error.InvalidTestVector;
}

fn expectHex(actual: []const u8, hex: []const u8) !void {
    var buffer: [256]u8 = undefined;
    const expected = try decodeHex(&buffer, hex);
    try std.testing.expectEqualSlices(u8, expected, actual);
}

fn sliceOffset(base: []const u8, slice: []const u8) usize {
    return @intFromPtr(slice.ptr) - @intFromPtr(base.ptr);
}

test "DTLS 1.2 X.509 parses and validates WebRTC P-256 certificate" {
    var certificate_buffer: [512]u8 = undefined;
    const certificate = try decodeHex(&certificate_buffer, test_certificate_hex);
    const parsed = try parseCertificate(certificate);

    try std.testing.expectEqual(CertificateVersion.v3, parsed.version);
    try expectHex(parsed.serial_number, test_serial_hex);
    try expectHex(&parsed.public_key, test_public_key_hex);
    try expectHex(parsed.signature_der, test_signature_hex);
    try expectHex(&parsed.fingerprint.bytes, test_fingerprint_hex);
    try std.testing.expectEqualSlices(u8, parsed.issuer_der, parsed.subject_der);
    try std.testing.expectEqual(@as(i64, 1_797_737_621), parsed.validity.not_before_unix);
    try std.testing.expectEqual(@as(i64, 2_661_737_621), parsed.validity.not_after_unix);

    const direct_fingerprint = certificateFingerprint(certificate);
    try std.testing.expectEqualSlices(
        u8,
        &parsed.fingerprint.bytes,
        &direct_fingerprint.bytes,
    );

    try parsed.verifySelfSigned();
    const validated = try validateSelfSignedP256Certificate(certificate, .{
        .expected_fingerprint = parsed.fingerprint,
        .now_unix_seconds = parsed.validity.not_before_unix,
    });
    try std.testing.expectEqualSlices(u8, &parsed.public_key, &validated.public_key);
    try validated.isValidAt(parsed.validity.not_after_unix);
    try std.testing.expectError(
        error.CertificateNotYetValid,
        validated.isValidAt(parsed.validity.not_before_unix - 1),
    );
    try std.testing.expectError(
        error.CertificateExpired,
        validated.isValidAt(parsed.validity.not_after_unix + 1),
    );

    var wrong_fingerprint = parsed.fingerprint;
    wrong_fingerprint.bytes[0] ^= 1;
    try std.testing.expectError(
        error.FingerprintMismatch,
        validateSelfSignedP256Certificate(certificate, .{
            .expected_fingerprint = wrong_fingerprint,
        }),
    );
}

test "DTLS 1.2 X.509 rejects self-signature and certificate field tampering" {
    var certificate_buffer: [512]u8 = undefined;
    const certificate = try decodeHex(&certificate_buffer, test_certificate_hex);
    const parsed = try parseCertificate(certificate);
    var mutated: [512]u8 = undefined;

    @memcpy(mutated[0..certificate.len], certificate);
    const issuer_position = sliceOffset(certificate, parsed.issuer_der) +
        (std.mem.indexOf(u8, parsed.issuer_der, "Rivulet WebRTC Test") orelse
            return error.InvalidTestVector);
    mutated[issuer_position] = 'S';
    try std.testing.expectError(
        error.CertificateNotSelfSigned,
        validateSelfSignedP256Certificate(mutated[0..certificate.len], .{}),
    );

    @memcpy(mutated[0..certificate.len], certificate);
    const serial_position = sliceOffset(certificate, parsed.serial_number);
    mutated[serial_position + parsed.serial_number.len - 1] ^= 1;
    try std.testing.expectError(
        error.SignatureVerificationFailed,
        validateSelfSignedP256Certificate(mutated[0..certificate.len], .{}),
    );

    @memcpy(mutated[0..certificate.len], certificate);
    mutated[serial_position] = 0;
    try std.testing.expectError(
        error.InvalidDer,
        parseCertificate(mutated[0..certificate.len]),
    );

    @memcpy(mutated[0..certificate.len], certificate);
    const signature_position = sliceOffset(certificate, parsed.signature_der);
    mutated[signature_position] = 0x31;
    try std.testing.expectError(
        error.InvalidSignature,
        parseCertificate(mutated[0..certificate.len]),
    );

    @memcpy(mutated[0..certificate.len], certificate);
    const public_key_position = std.mem.indexOf(
        u8,
        certificate,
        &parsed.public_key,
    ) orelse return error.InvalidTestVector;
    mutated[public_key_position + public_key_length - 1] ^= 1;
    try std.testing.expectError(
        error.InvalidPublicKey,
        parseCertificate(mutated[0..certificate.len]),
    );

    @memcpy(mutated[0..certificate.len], certificate);
    const algorithm_oid = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    const algorithm_position = std.mem.indexOf(
        u8,
        certificate,
        &algorithm_oid,
    ) orelse return error.InvalidTestVector;
    mutated[algorithm_position + algorithm_oid.len - 1] = 0x01;
    try std.testing.expectError(
        error.UnsupportedAlgorithm,
        parseCertificate(mutated[0..certificate.len]),
    );

    @memcpy(mutated[0..certificate.len], certificate);
    const version = [_]u8{ 0xA0, 0x03, 0x02, 0x01, 0x02 };
    const version_position = std.mem.indexOf(
        u8,
        certificate,
        &version,
    ) orelse return error.InvalidTestVector;
    mutated[version_position + version.len - 1] = 0x03;
    try std.testing.expectError(
        error.UnsupportedVersion,
        parseCertificate(mutated[0..certificate.len]),
    );

    @memcpy(mutated[0..certificate.len], certificate);
    const validity_time = "261220033341Z";
    const validity_position = std.mem.indexOf(
        u8,
        certificate,
        validity_time,
    ) orelse return error.InvalidTestVector;
    mutated[validity_position + 3] = '3';
    try std.testing.expectError(
        error.InvalidValidity,
        parseCertificate(mutated[0..certificate.len]),
    );

    @memcpy(mutated[0..certificate.len], certificate);
    const critical_boolean = [_]u8{ 0x01, 0x01, 0xFF };
    const critical_position = std.mem.indexOf(
        u8,
        certificate,
        &critical_boolean,
    ) orelse return error.InvalidTestVector;
    mutated[critical_position + critical_boolean.len - 1] = 0x00;
    try std.testing.expectError(
        error.InvalidDer,
        parseCertificate(mutated[0..certificate.len]),
    );
}

test "DTLS 1.2 X.509 rejects malformed DER and input bounds" {
    try std.testing.expectError(error.InvalidCertificate, parseCertificate(&.{}));
    const oversized: [max_certificate_length + 1]u8 = @splat(0);
    try std.testing.expectError(error.InvalidCertificate, parseCertificate(&oversized));

    try std.testing.expectError(
        error.InvalidDer,
        parseCertificate(&.{ 0x30, 0x81, 0x03, 0x30, 0x00, 0x00 }),
    );
    try std.testing.expectError(
        error.InvalidDer,
        parseCertificate(&.{ 0x30, 0x80, 0x30, 0x00, 0x00, 0x00 }),
    );
    try std.testing.expectError(error.InvalidDer, parseCertificate(&.{ 0x31, 0x00 }));
    try std.testing.expectError(error.InvalidDer, parseCertificate(&.{ 0x3F, 0x00 }));

    var certificate_buffer: [512]u8 = undefined;
    const certificate = try decodeHex(&certificate_buffer, test_certificate_hex);
    try std.testing.expectError(
        error.InvalidDer,
        parseCertificate(certificate[0 .. certificate.len - 1]),
    );

    var trailing: [513]u8 = undefined;
    @memcpy(trailing[0..certificate.len], certificate);
    trailing[certificate.len] = 0;
    try std.testing.expectError(
        error.InvalidDer,
        parseCertificate(trailing[0 .. certificate.len + 1]),
    );
}
