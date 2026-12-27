const std = @import("std");
const dtls = @import("webrtc_dtls.zig");

/// Bounded DTLS 1.2 handshake-message body codecs and WebRTC extension
/// helpers. All parsed fields borrow the caller's handshake body.
pub const DtlsHandshakeError = dtls.DtlsError || error{
    InvalidSessionId,
    InvalidCookie,
    InvalidCipherSuites,
    InvalidCompressionMethods,
    InvalidExtension,
    DuplicateExtension,
    TooManyExtensions,
    InvalidUseSrtp,
    InvalidCertificate,
    TooManyCertificates,
    InvalidCertificateRequest,
    InvalidServerKeyExchange,
    InvalidClientKeyExchange,
    InvalidCertificateVerify,
    InvalidFinished,
    InvalidAlert,
    InvalidChangeCipherSpec,
};

pub const ProtocolVersion = dtls.ProtocolVersion;
pub const random_length = 32;
pub const max_session_id = 32;
pub const max_cookie = 255;
pub const max_mki_length = 255;
pub const max_extensions = 64;
pub const max_certificates = 8;
pub const client_certificate_type_rsa_sign: u8 = 1;
pub const client_certificate_type_ecdsa_sign: u8 = 64;

pub const extension_use_srtp: u16 = 0x000E;
pub const extension_extended_master_secret: u16 = 0x0017;
pub const extension_signature_algorithms: u16 = 0x000D;
pub const extension_supported_groups: u16 = 0x000A;
pub const extension_ec_point_formats: u16 = 0x000B;
pub const extension_renegotiation_info: u16 = 0xFF01;

pub const cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256: u16 = 0xC02B;
pub const cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384: u16 = 0xC02C;
pub const cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256: u16 = 0xCCA9;
pub const cipher_suite_ecdhe_rsa_aes_128_gcm_sha256: u16 = 0xC02F;

pub const srtp_profile_aes_128_gcm: u16 = 0x0007;
pub const srtp_profile_aes_256_gcm: u16 = 0x0008;

pub const curve_type_named_curve: u8 = 3;
pub const named_curve_secp256r1: u16 = 0x0017;
pub const named_curve_secp384r1: u16 = 0x0018;
pub const named_curve_x25519: u16 = 0x001D;

pub const signature_hash_ecdsa_secp256r1_sha256: u16 = 0x0403;
pub const signature_hash_ecdsa_secp384r1_sha384: u16 = 0x0503;
pub const signature_hash_rsa_pkcs1_sha256: u16 = 0x0401;
pub const signature_hash_rsa_pss_rsae_sha256: u16 = 0x0804;

pub const finished_verify_data_length = 12;
pub const change_cipher_spec_value: u8 = 1;
pub const change_cipher_spec_body: []const u8 = &.{change_cipher_spec_value};

pub const Extension = struct {
    type: u16,
    data: []const u8,
};

pub const ExtensionIterator = struct {
    bytes: []const u8,
    cursor: usize = 0,

    pub fn init(bytes: []const u8) ExtensionIterator {
        return .{ .bytes = bytes };
    }

    pub fn next(self: *ExtensionIterator) DtlsHandshakeError!?Extension {
        if (self.cursor == self.bytes.len) return null;
        if (self.bytes.len - self.cursor < 4) return error.Truncated;
        const extension_type = std.mem.readInt(u16, self.bytes[self.cursor..][0..2], .big);
        const length = std.mem.readInt(u16, self.bytes[self.cursor + 2 ..][0..2], .big);
        const data_start = self.cursor + 4;
        if (self.bytes.len - data_start < length) return error.Truncated;
        const data = self.bytes[data_start..][0..length];
        self.cursor = data_start + length;
        return .{ .type = extension_type, .data = data };
    }
};

pub const CipherSuiteIterator = struct {
    bytes: []const u8,
    cursor: usize = 0,

    pub fn init(bytes: []const u8) CipherSuiteIterator {
        return .{ .bytes = bytes };
    }

    pub fn next(self: *CipherSuiteIterator) ?u16 {
        if (self.bytes.len - self.cursor < 2) return null;
        const suite = std.mem.readInt(u16, self.bytes[self.cursor..][0..2], .big);
        self.cursor += 2;
        return suite;
    }
};

pub const ClientHello = struct {
    client_version: ProtocolVersion,
    random: [random_length]u8,
    session_id: []const u8,
    cookie: []const u8,
    cipher_suites: []const u8,
    compression_methods: []const u8,
    extensions: []const u8,

    pub fn cipherSuiteIterator(self: ClientHello) CipherSuiteIterator {
        return CipherSuiteIterator.init(self.cipher_suites);
    }

    pub fn extensionIterator(self: ClientHello) ExtensionIterator {
        return ExtensionIterator.init(self.extensions);
    }

    pub fn hasCipherSuite(self: ClientHello, suite: u16) bool {
        var iterator = self.cipherSuiteIterator();
        while (iterator.next()) |candidate| {
            if (candidate == suite) return true;
        }
        return false;
    }
};

pub const HelloVerifyRequest = struct {
    server_version: ProtocolVersion,
    cookie: []const u8,
};

pub const ServerHello = struct {
    server_version: ProtocolVersion,
    random: [random_length]u8,
    session_id: []const u8,
    cipher_suite: u16,
    compression_method: u8,
    extensions: []const u8,

    pub fn extensionIterator(self: ServerHello) ExtensionIterator {
        return ExtensionIterator.init(self.extensions);
    }
};

pub const UseSrtpData = struct {
    profiles: []const u8,
    mki: []const u8,

    pub fn containsProfile(self: UseSrtpData, profile: u16) bool {
        var cursor: usize = 0;
        while (cursor + 2 <= self.profiles.len) : (cursor += 2) {
            if (std.mem.readInt(u16, self.profiles[cursor..][0..2], .big) == profile) return true;
        }
        return false;
    }
};

pub const ClientHelloOutbound = struct {
    client_version: ProtocolVersion = .dtls_1_2,
    random: [random_length]u8,
    session_id: []const u8 = &.{},
    cookie: []const u8 = &.{},
    cipher_suites: []const u16,
    compression_methods: []const u8 = &.{0},
    extensions: []const Extension = &.{},
};

pub const ServerHelloOutbound = struct {
    server_version: ProtocolVersion = .dtls_1_2,
    random: [random_length]u8,
    session_id: []const u8 = &.{},
    cipher_suite: u16,
    compression_method: u8 = 0,
    extensions: []const Extension = &.{},
};

pub const server_hello_done_body: []const u8 = &.{};

fn readU8(input: []const u8, cursor: *usize) DtlsHandshakeError!u8 {
    if (cursor.* == input.len) return error.Truncated;
    const value = input[cursor.*];
    cursor.* += 1;
    return value;
}

fn readU16(input: []const u8, cursor: *usize) DtlsHandshakeError!u16 {
    if (input.len - cursor.* < 2) return error.Truncated;
    const value = std.mem.readInt(u16, input[cursor.*..][0..2], .big);
    cursor.* += 2;
    return value;
}

fn readBytes(input: []const u8, cursor: *usize, length: usize) DtlsHandshakeError![]const u8 {
    if (input.len - cursor.* < length) return error.Truncated;
    const bytes = input[cursor.*..][0..length];
    cursor.* += length;
    return bytes;
}

fn readArray(
    comptime length: usize,
    input: []const u8,
    cursor: *usize,
) DtlsHandshakeError![length]u8 {
    if (input.len - cursor.* < length) return error.Truncated;
    const bytes = input[cursor.*..][0..length].*;
    cursor.* += length;
    return bytes;
}

fn writeU8(output: []u8, cursor: *usize, value: u8) void {
    output[cursor.*] = value;
    cursor.* += 1;
}

fn writeU16(output: []u8, cursor: *usize, value: u16) void {
    std.mem.writeInt(u16, output[cursor.*..][0..2], value, .big);
    cursor.* += 2;
}

fn writeBytes(output: []u8, cursor: *usize, bytes: []const u8) void {
    @memcpy(output[cursor.*..][0..bytes.len], bytes);
    cursor.* += bytes.len;
}

fn parseVersion(input: []const u8, cursor: *usize) DtlsHandshakeError!ProtocolVersion {
    const raw = try readU16(input, cursor);
    return std.enums.fromInt(ProtocolVersion, raw) orelse error.UnsupportedVersion;
}

fn validateExtensions(extensions: []const u8) DtlsHandshakeError!void {
    var seen: [max_extensions]u16 = undefined;
    var count: usize = 0;
    var iterator = ExtensionIterator.init(extensions);
    while (try iterator.next()) |extension| {
        if (count >= max_extensions) return error.TooManyExtensions;
        for (seen[0..count]) |existing| {
            if (existing == extension.type) return error.DuplicateExtension;
        }
        seen[count] = extension.type;
        count += 1;
    }
}

fn parseExtensionsField(input: []const u8, cursor: *usize) DtlsHandshakeError![]const u8 {
    if (cursor.* == input.len) return &.{};
    if (input.len - cursor.* < 2) return error.Truncated;
    const length = try readU16(input, cursor);
    const remaining = input.len - cursor.*;
    if (length > remaining) return error.Truncated;
    if (length < remaining) return error.TrailingData;
    const extensions = try readBytes(input, cursor, length);
    try validateExtensions(extensions);
    return extensions;
}

fn validateExtensionList(extensions: []const Extension) DtlsHandshakeError!usize {
    if (extensions.len > max_extensions) return error.TooManyExtensions;
    var seen: [max_extensions]u16 = undefined;
    var total: usize = 0;
    for (extensions, 0..) |extension, index| {
        for (seen[0..index]) |existing| {
            if (existing == extension.type) return error.DuplicateExtension;
        }
        seen[index] = extension.type;
        if (extension.data.len > std.math.maxInt(u16)) return error.InvalidExtension;
        total += 4 + extension.data.len;
    }
    if (total > std.math.maxInt(u16)) return error.HandshakeTooLarge;
    return total;
}

pub fn parseClientHello(body: []const u8) DtlsHandshakeError!ClientHello {
    if (body.len > dtls.max_handshake_message) return error.HandshakeTooLarge;
    var cursor: usize = 0;
    const client_version = try parseVersion(body, &cursor);
    const random = try readArray(random_length, body, &cursor);
    const session_id_length = try readU8(body, &cursor);
    if (session_id_length > max_session_id) return error.InvalidSessionId;
    const session_id = try readBytes(body, &cursor, session_id_length);
    const cookie_length = try readU8(body, &cursor);
    const cookie = try readBytes(body, &cursor, cookie_length);
    const suites_length = try readU16(body, &cursor);
    if (suites_length < 2 or suites_length % 2 != 0) return error.InvalidCipherSuites;
    const cipher_suites = try readBytes(body, &cursor, suites_length);
    const compression_length = try readU8(body, &cursor);
    if (compression_length == 0) return error.InvalidCompressionMethods;
    const compression_methods = try readBytes(body, &cursor, compression_length);
    if (std.mem.indexOfScalar(u8, compression_methods, 0) == null) {
        return error.InvalidCompressionMethods;
    }
    const extensions = try parseExtensionsField(body, &cursor);
    if (cursor != body.len) return error.TrailingData;
    return .{
        .client_version = client_version,
        .random = random,
        .session_id = session_id,
        .cookie = cookie,
        .cipher_suites = cipher_suites,
        .compression_methods = compression_methods,
        .extensions = extensions,
    };
}

pub fn parseHelloVerifyRequest(body: []const u8) DtlsHandshakeError!HelloVerifyRequest {
    if (body.len > dtls.max_handshake_message) return error.HandshakeTooLarge;
    var cursor: usize = 0;
    const server_version = try parseVersion(body, &cursor);
    const cookie_length = try readU8(body, &cursor);
    const cookie = try readBytes(body, &cursor, cookie_length);
    if (cursor != body.len) return error.TrailingData;
    return .{ .server_version = server_version, .cookie = cookie };
}

pub fn parseServerHello(body: []const u8) DtlsHandshakeError!ServerHello {
    if (body.len > dtls.max_handshake_message) return error.HandshakeTooLarge;
    var cursor: usize = 0;
    const server_version = try parseVersion(body, &cursor);
    const random = try readArray(random_length, body, &cursor);
    const session_id_length = try readU8(body, &cursor);
    if (session_id_length > max_session_id) return error.InvalidSessionId;
    const session_id = try readBytes(body, &cursor, session_id_length);
    const cipher_suite = try readU16(body, &cursor);
    const compression_method = try readU8(body, &cursor);
    if (compression_method != 0) return error.InvalidCompressionMethods;
    const extensions = try parseExtensionsField(body, &cursor);
    if (cursor != body.len) return error.TrailingData;
    return .{
        .server_version = server_version,
        .random = random,
        .session_id = session_id,
        .cipher_suite = cipher_suite,
        .compression_method = compression_method,
        .extensions = extensions,
    };
}

pub fn parseServerHelloDone(body: []const u8) DtlsHandshakeError!void {
    if (body.len != 0) return error.TrailingData;
}

pub fn parseUseSrtpData(data: []const u8) DtlsHandshakeError!UseSrtpData {
    if (data.len > dtls.max_handshake_message) return error.HandshakeTooLarge;
    var cursor: usize = 0;
    const profiles_length = try readU16(data, &cursor);
    if (profiles_length < 2 or profiles_length % 2 != 0) return error.InvalidUseSrtp;
    const profiles = try readBytes(data, &cursor, profiles_length);
    const mki_length = try readU8(data, &cursor);
    const mki = try readBytes(data, &cursor, mki_length);
    if (cursor != data.len) return error.TrailingData;
    return .{ .profiles = profiles, .mki = mki };
}

pub fn parseExtendedMasterSecret(data: []const u8) DtlsHandshakeError!void {
    if (data.len != 0) return error.InvalidExtension;
}

pub fn encodeClientHello(
    allocator: std.mem.Allocator,
    hello: ClientHelloOutbound,
) DtlsHandshakeError![]u8 {
    if (hello.session_id.len > max_session_id) return error.InvalidSessionId;
    if (hello.cookie.len > max_cookie) return error.InvalidCookie;
    if (hello.cipher_suites.len == 0 or hello.cipher_suites.len > std.math.maxInt(u16) / 2) {
        return error.InvalidCipherSuites;
    }
    if (hello.compression_methods.len == 0 or
        std.mem.indexOfScalar(u8, hello.compression_methods, 0) == null)
    {
        return error.InvalidCompressionMethods;
    }
    const extensions_length = try validateExtensionList(hello.extensions);
    const suites_length = hello.cipher_suites.len * 2;
    const extension_field_length: usize = if (hello.extensions.len == 0)
        0
    else
        2 + extensions_length;
    const total = 2 + random_length + 1 + hello.session_id.len + 1 + hello.cookie.len +
        2 + suites_length + 1 + hello.compression_methods.len + extension_field_length;
    if (total > dtls.max_handshake_message) return error.HandshakeTooLarge;

    const output = try allocator.alloc(u8, total);
    errdefer allocator.free(output);
    var cursor: usize = 0;
    writeU16(output, &cursor, @backingInt(hello.client_version));
    writeBytes(output, &cursor, &hello.random);
    writeU8(output, &cursor, @intCast(hello.session_id.len));
    writeBytes(output, &cursor, hello.session_id);
    writeU8(output, &cursor, @intCast(hello.cookie.len));
    writeBytes(output, &cursor, hello.cookie);
    writeU16(output, &cursor, @intCast(suites_length));
    for (hello.cipher_suites) |suite| writeU16(output, &cursor, suite);
    writeU8(output, &cursor, @intCast(hello.compression_methods.len));
    writeBytes(output, &cursor, hello.compression_methods);
    if (hello.extensions.len != 0) {
        writeU16(output, &cursor, @intCast(extensions_length));
        for (hello.extensions) |extension| {
            writeU16(output, &cursor, extension.type);
            writeU16(output, &cursor, @intCast(extension.data.len));
            writeBytes(output, &cursor, extension.data);
        }
    }
    std.debug.assert(cursor == output.len);
    return output;
}

pub fn encodeHelloVerifyRequest(
    allocator: std.mem.Allocator,
    request: HelloVerifyRequest,
) DtlsHandshakeError![]u8 {
    if (request.cookie.len > max_cookie) return error.InvalidCookie;
    const total = 2 + 1 + request.cookie.len;
    if (total > dtls.max_handshake_message) return error.HandshakeTooLarge;
    const output = try allocator.alloc(u8, total);
    errdefer allocator.free(output);
    var cursor: usize = 0;
    writeU16(output, &cursor, @backingInt(request.server_version));
    writeU8(output, &cursor, @intCast(request.cookie.len));
    writeBytes(output, &cursor, request.cookie);
    std.debug.assert(cursor == output.len);
    return output;
}

pub fn encodeServerHello(
    allocator: std.mem.Allocator,
    hello: ServerHelloOutbound,
) DtlsHandshakeError![]u8 {
    if (hello.session_id.len > max_session_id) return error.InvalidSessionId;
    if (hello.compression_method != 0) return error.InvalidCompressionMethods;
    const extensions_length = try validateExtensionList(hello.extensions);
    const extension_field_length: usize = if (hello.extensions.len == 0)
        0
    else
        2 + extensions_length;
    const total = 2 + random_length + 1 + hello.session_id.len + 2 + 1 + extension_field_length;
    if (total > dtls.max_handshake_message) return error.HandshakeTooLarge;

    const output = try allocator.alloc(u8, total);
    errdefer allocator.free(output);
    var cursor: usize = 0;
    writeU16(output, &cursor, @backingInt(hello.server_version));
    writeBytes(output, &cursor, &hello.random);
    writeU8(output, &cursor, @intCast(hello.session_id.len));
    writeBytes(output, &cursor, hello.session_id);
    writeU16(output, &cursor, hello.cipher_suite);
    writeU8(output, &cursor, hello.compression_method);
    if (hello.extensions.len != 0) {
        writeU16(output, &cursor, @intCast(extensions_length));
        for (hello.extensions) |extension| {
            writeU16(output, &cursor, extension.type);
            writeU16(output, &cursor, @intCast(extension.data.len));
            writeBytes(output, &cursor, extension.data);
        }
    }
    std.debug.assert(cursor == output.len);
    return output;
}

pub fn encodeUseSrtpData(
    allocator: std.mem.Allocator,
    profiles: []const u16,
    mki: []const u8,
) DtlsHandshakeError![]u8 {
    if (profiles.len == 0 or profiles.len > std.math.maxInt(u16) / 2) return error.InvalidUseSrtp;
    if (mki.len > max_mki_length) return error.InvalidUseSrtp;
    const profiles_length = profiles.len * 2;
    const total = 2 + profiles_length + 1 + mki.len;
    if (total > dtls.max_handshake_message) return error.HandshakeTooLarge;
    const output = try allocator.alloc(u8, total);
    errdefer allocator.free(output);
    var cursor: usize = 0;
    writeU16(output, &cursor, @intCast(profiles_length));
    for (profiles) |profile| writeU16(output, &cursor, profile);
    writeU8(output, &cursor, @intCast(mki.len));
    writeBytes(output, &cursor, mki);
    std.debug.assert(cursor == output.len);
    return output;
}

fn readU24(input: []const u8, cursor: *usize) DtlsHandshakeError!u24 {
    if (input.len - cursor.* < 3) return error.Truncated;
    const value = std.mem.readInt(u24, input[cursor.*..][0..3], .big);
    cursor.* += 3;
    return value;
}

fn writeU24(output: []u8, cursor: *usize, value: u24) void {
    std.mem.writeInt(u24, output[cursor.*..][0..3], value, .big);
    cursor.* += 3;
}

pub const CertificateMessage = struct {
    certificate_list: []const u8,

    pub fn iterator(self: CertificateMessage) CertificateIterator {
        return CertificateIterator.init(self.certificate_list);
    }

    pub fn count(self: CertificateMessage) DtlsHandshakeError!usize {
        var cert_iterator = self.iterator();
        var result: usize = 0;
        while (try cert_iterator.next() != null) result += 1;
        return result;
    }
};

pub const CertificateIterator = struct {
    bytes: []const u8,
    cursor: usize = 0,

    pub fn init(bytes: []const u8) CertificateIterator {
        return .{ .bytes = bytes };
    }

    pub fn next(self: *CertificateIterator) DtlsHandshakeError!?[]const u8 {
        if (self.cursor == self.bytes.len) return null;
        const length: usize = try readU24(self.bytes, &self.cursor);
        if (length == 0) return error.InvalidCertificate;
        if (self.bytes.len - self.cursor < length) return error.Truncated;
        const certificate = self.bytes[self.cursor..][0..length];
        self.cursor += length;
        return certificate;
    }
};

fn validateCertificateList(certificate_list: []const u8) DtlsHandshakeError!void {
    var iterator = CertificateIterator.init(certificate_list);
    var count: usize = 0;
    while (try iterator.next()) |_| {
        if (count >= max_certificates) return error.TooManyCertificates;
        count += 1;
    }
}

pub fn parseCertificateMessage(body: []const u8) DtlsHandshakeError!CertificateMessage {
    if (body.len > dtls.max_handshake_message) return error.HandshakeTooLarge;
    var cursor: usize = 0;
    const list_length: usize = try readU24(body, &cursor);
    const remaining = body.len - cursor;
    if (list_length > remaining) return error.Truncated;
    if (list_length < remaining) return error.TrailingData;
    const certificate_list = try readBytes(body, &cursor, list_length);
    try validateCertificateList(certificate_list);
    return .{ .certificate_list = certificate_list };
}

pub fn encodeCertificateMessage(
    allocator: std.mem.Allocator,
    certificates: []const []const u8,
) DtlsHandshakeError![]u8 {
    if (certificates.len > max_certificates) return error.TooManyCertificates;
    var list_length: usize = 0;
    for (certificates) |certificate| {
        if (certificate.len == 0) return error.InvalidCertificate;
        if (certificate.len > std.math.maxInt(u24)) return error.HandshakeTooLarge;
        list_length += 3 + certificate.len;
    }
    if (list_length > std.math.maxInt(u24)) return error.HandshakeTooLarge;
    const total = 3 + list_length;
    if (total > dtls.max_handshake_message) return error.HandshakeTooLarge;

    const output = try allocator.alloc(u8, total);
    errdefer allocator.free(output);
    var cursor: usize = 0;
    writeU24(output, &cursor, @intCast(list_length));
    for (certificates) |certificate| {
        writeU24(output, &cursor, @intCast(certificate.len));
        writeBytes(output, &cursor, certificate);
    }
    std.debug.assert(cursor == output.len);
    return output;
}

pub const CertificateRequest = struct {
    certificate_types: []const u8,
    supported_signature_algorithms: []const u8,
    certificate_authorities: []const u8,

    pub fn containsCertificateType(self: CertificateRequest, certificate_type: u8) bool {
        return std.mem.indexOfScalar(u8, self.certificate_types, certificate_type) != null;
    }

    pub fn containsSignatureAlgorithm(self: CertificateRequest, scheme: u16) bool {
        var cursor: usize = 0;
        while (cursor + 2 <= self.supported_signature_algorithms.len) : (cursor += 2) {
            if (std.mem.readInt(
                u16,
                self.supported_signature_algorithms[cursor..][0..2],
                .big,
            ) == scheme) return true;
        }
        return false;
    }
};

pub const CertificateRequestOutbound = struct {
    certificate_types: []const u8,
    supported_signature_algorithms: []const u16,
    certificate_authorities: []const u8 = &.{},
};

pub fn parseCertificateRequest(body: []const u8) DtlsHandshakeError!CertificateRequest {
    if (body.len > dtls.max_handshake_message) return error.HandshakeTooLarge;
    var cursor: usize = 0;
    const certificate_types_length = try readU8(body, &cursor);
    if (certificate_types_length == 0) return error.InvalidCertificateRequest;
    const certificate_types = try readBytes(body, &cursor, certificate_types_length);
    const algorithms_length = try readU16(body, &cursor);
    if (algorithms_length < 2 or algorithms_length % 2 != 0) {
        return error.InvalidCertificateRequest;
    }
    const supported_signature_algorithms = try readBytes(body, &cursor, algorithms_length);
    const authorities_length = try readU16(body, &cursor);
    const certificate_authorities = try readBytes(body, &cursor, authorities_length);
    if (cursor != body.len) return error.TrailingData;
    return .{
        .certificate_types = certificate_types,
        .supported_signature_algorithms = supported_signature_algorithms,
        .certificate_authorities = certificate_authorities,
    };
}

pub fn encodeCertificateRequest(
    allocator: std.mem.Allocator,
    request: CertificateRequestOutbound,
) DtlsHandshakeError![]u8 {
    if (request.certificate_types.len == 0 or
        request.certificate_types.len > std.math.maxInt(u8))
    {
        return error.InvalidCertificateRequest;
    }
    if (request.supported_signature_algorithms.len == 0 or
        request.supported_signature_algorithms.len > std.math.maxInt(u16) / 2)
    {
        return error.InvalidCertificateRequest;
    }
    if (request.certificate_authorities.len > std.math.maxInt(u16)) {
        return error.InvalidCertificateRequest;
    }
    const algorithms_length = request.supported_signature_algorithms.len * 2;
    const total = 1 + request.certificate_types.len +
        2 + algorithms_length +
        2 + request.certificate_authorities.len;
    if (total > dtls.max_handshake_message) return error.HandshakeTooLarge;

    const output = try allocator.alloc(u8, total);
    errdefer allocator.free(output);
    var cursor: usize = 0;
    writeU8(output, &cursor, @intCast(request.certificate_types.len));
    writeBytes(output, &cursor, request.certificate_types);
    writeU16(output, &cursor, @intCast(algorithms_length));
    for (request.supported_signature_algorithms) |scheme| writeU16(output, &cursor, scheme);
    writeU16(output, &cursor, @intCast(request.certificate_authorities.len));
    writeBytes(output, &cursor, request.certificate_authorities);
    std.debug.assert(cursor == output.len);
    return output;
}

pub const ServerKeyExchange = struct {
    curve_type: u8,
    named_curve: u16,
    public_key: []const u8,
    params: []const u8,
    signature_algorithm: u16,
    signature: []const u8,
};

pub const ServerKeyExchangeOutbound = struct {
    named_curve: u16 = named_curve_secp256r1,
    public_key: []const u8,
    signature_algorithm: u16 = signature_hash_ecdsa_secp256r1_sha256,
    signature: []const u8,
};

pub fn parseServerKeyExchange(body: []const u8) DtlsHandshakeError!ServerKeyExchange {
    if (body.len > dtls.max_handshake_message) return error.HandshakeTooLarge;
    var cursor: usize = 0;
    const curve_type = try readU8(body, &cursor);
    if (curve_type != curve_type_named_curve) return error.InvalidServerKeyExchange;
    const named_curve = try readU16(body, &cursor);
    const public_key_length = try readU8(body, &cursor);
    if (public_key_length == 0) return error.InvalidServerKeyExchange;
    const public_key = try readBytes(body, &cursor, public_key_length);
    const params_end = cursor;
    const signature_algorithm = try readU16(body, &cursor);
    const signature_length = try readU16(body, &cursor);
    if (signature_length == 0) return error.InvalidServerKeyExchange;
    const signature = try readBytes(body, &cursor, signature_length);
    if (cursor != body.len) return error.TrailingData;
    return .{
        .curve_type = curve_type,
        .named_curve = named_curve,
        .public_key = public_key,
        .params = body[0..params_end],
        .signature_algorithm = signature_algorithm,
        .signature = signature,
    };
}

pub fn encodeServerKeyExchange(
    allocator: std.mem.Allocator,
    exchange: ServerKeyExchangeOutbound,
) DtlsHandshakeError![]u8 {
    if (exchange.public_key.len == 0 or exchange.public_key.len > std.math.maxInt(u8)) {
        return error.InvalidServerKeyExchange;
    }
    if (exchange.signature.len == 0 or exchange.signature.len > std.math.maxInt(u16)) {
        return error.InvalidServerKeyExchange;
    }
    const total = 1 + 2 + 1 + exchange.public_key.len + 2 + 2 + exchange.signature.len;
    if (total > dtls.max_handshake_message) return error.HandshakeTooLarge;

    const output = try allocator.alloc(u8, total);
    errdefer allocator.free(output);
    var cursor: usize = 0;
    writeU8(output, &cursor, curve_type_named_curve);
    writeU16(output, &cursor, exchange.named_curve);
    writeU8(output, &cursor, @intCast(exchange.public_key.len));
    writeBytes(output, &cursor, exchange.public_key);
    writeU16(output, &cursor, exchange.signature_algorithm);
    writeU16(output, &cursor, @intCast(exchange.signature.len));
    writeBytes(output, &cursor, exchange.signature);
    std.debug.assert(cursor == output.len);
    return output;
}

pub const ClientKeyExchange = struct {
    public_key: []const u8,
};

pub fn parseClientKeyExchange(body: []const u8) DtlsHandshakeError!ClientKeyExchange {
    if (body.len > dtls.max_handshake_message) return error.HandshakeTooLarge;
    var cursor: usize = 0;
    const public_key_length = try readU8(body, &cursor);
    if (public_key_length == 0) return error.InvalidClientKeyExchange;
    const public_key = try readBytes(body, &cursor, public_key_length);
    if (cursor != body.len) return error.TrailingData;
    return .{ .public_key = public_key };
}

pub fn encodeClientKeyExchange(
    allocator: std.mem.Allocator,
    public_key: []const u8,
) DtlsHandshakeError![]u8 {
    if (public_key.len == 0 or public_key.len > std.math.maxInt(u8)) {
        return error.InvalidClientKeyExchange;
    }
    const output = try allocator.alloc(u8, 1 + public_key.len);
    errdefer allocator.free(output);
    output[0] = @intCast(public_key.len);
    @memcpy(output[1..], public_key);
    return output;
}

pub const CertificateVerify = struct {
    signature_algorithm: u16,
    signature: []const u8,
};

pub fn parseCertificateVerify(body: []const u8) DtlsHandshakeError!CertificateVerify {
    if (body.len > dtls.max_handshake_message) return error.HandshakeTooLarge;
    var cursor: usize = 0;
    const signature_algorithm = try readU16(body, &cursor);
    const signature_length = try readU16(body, &cursor);
    if (signature_length == 0) return error.InvalidCertificateVerify;
    const signature = try readBytes(body, &cursor, signature_length);
    if (cursor != body.len) return error.TrailingData;
    return .{
        .signature_algorithm = signature_algorithm,
        .signature = signature,
    };
}

pub fn encodeCertificateVerify(
    allocator: std.mem.Allocator,
    verify: CertificateVerify,
) DtlsHandshakeError![]u8 {
    if (verify.signature.len == 0 or verify.signature.len > std.math.maxInt(u16)) {
        return error.InvalidCertificateVerify;
    }
    const total = 2 + 2 + verify.signature.len;
    if (total > dtls.max_handshake_message) return error.HandshakeTooLarge;
    const output = try allocator.alloc(u8, total);
    errdefer allocator.free(output);
    var cursor: usize = 0;
    writeU16(output, &cursor, verify.signature_algorithm);
    writeU16(output, &cursor, @intCast(verify.signature.len));
    writeBytes(output, &cursor, verify.signature);
    std.debug.assert(cursor == output.len);
    return output;
}

pub const Finished = struct {
    verify_data: []const u8,
};

pub fn parseFinished(body: []const u8) DtlsHandshakeError!Finished {
    if (body.len != finished_verify_data_length) return error.InvalidFinished;
    return .{ .verify_data = body };
}

pub fn encodeFinished(
    allocator: std.mem.Allocator,
    verify_data: []const u8,
) DtlsHandshakeError![]u8 {
    if (verify_data.len != finished_verify_data_length) return error.InvalidFinished;
    const output = try allocator.alloc(u8, finished_verify_data_length);
    errdefer allocator.free(output);
    @memcpy(output, verify_data);
    return output;
}

pub const AlertLevel = enum(u8) {
    warning = 1,
    fatal = 2,
};

pub const AlertDescription = enum(u8) {
    close_notify = 0,
    unexpected_message = 10,
    bad_record_mac = 20,
    handshake_failure = 40,
    no_certificate = 41,
    bad_certificate = 42,
    unsupported_certificate = 43,
    certificate_revoked = 44,
    certificate_expired = 45,
    certificate_unknown = 46,
    illegal_parameter = 47,
    unknown_ca = 48,
    access_denied = 49,
    decode_error = 50,
    decrypt_error = 51,
    protocol_version = 70,
    insufficient_security = 71,
    internal_error = 80,
    user_canceled = 90,
    no_renegotiation = 100,
    unsupported_extension = 110,
    _,
};

pub const Alert = struct {
    level: AlertLevel,
    description: AlertDescription,
};

pub fn parseAlert(body: []const u8) DtlsHandshakeError!Alert {
    if (body.len != 2) return error.InvalidAlert;
    const level = std.enums.fromInt(AlertLevel, body[0]) orelse return error.InvalidAlert;
    const description: AlertDescription = @fromBackingInt(body[1]);
    return .{ .level = level, .description = description };
}

pub fn encodeAlert(allocator: std.mem.Allocator, alert: Alert) DtlsHandshakeError![]u8 {
    const output = try allocator.alloc(u8, 2);
    errdefer allocator.free(output);
    output[0] = @backingInt(alert.level);
    output[1] = @backingInt(alert.description);
    return output;
}

pub fn parseChangeCipherSpec(body: []const u8) DtlsHandshakeError!void {
    if (body.len != 1 or body[0] != change_cipher_spec_value) {
        return error.InvalidChangeCipherSpec;
    }
}

fn rawClientHello(
    allocator: std.mem.Allocator,
    session_id: []const u8,
    cookie: []const u8,
    cipher_suites: []const u8,
    compression_methods: []const u8,
    extensions: []const u8,
) ![]u8 {
    var output: std.ArrayListUnmanaged(u8) = .empty;
    errdefer output.deinit(allocator);
    var version: [2]u8 = undefined;
    std.mem.writeInt(u16, &version, @backingInt(ProtocolVersion.dtls_1_2), .big);
    try output.appendSlice(allocator, &version);
    try output.appendNTimes(allocator, 0, random_length);
    try output.append(allocator, @intCast(session_id.len));
    try output.appendSlice(allocator, session_id);
    try output.append(allocator, @intCast(cookie.len));
    try output.appendSlice(allocator, cookie);
    var suites_length: [2]u8 = undefined;
    std.mem.writeInt(u16, &suites_length, @intCast(cipher_suites.len), .big);
    try output.appendSlice(allocator, &suites_length);
    try output.appendSlice(allocator, cipher_suites);
    try output.append(allocator, @intCast(compression_methods.len));
    try output.appendSlice(allocator, compression_methods);
    if (extensions.len != 0) {
        var extensions_length: [2]u8 = undefined;
        std.mem.writeInt(u16, &extensions_length, @intCast(extensions.len), .big);
        try output.appendSlice(allocator, &extensions_length);
        try output.appendSlice(allocator, extensions);
    }
    return output.toOwnedSlice(allocator);
}

test "DTLS ClientHello encodes and parses WebRTC extensions" {
    const allocator = std.testing.allocator;
    const use_srtp = try encodeUseSrtpData(
        allocator,
        &.{ srtp_profile_aes_128_gcm, srtp_profile_aes_256_gcm },
        &.{ 0xDE, 0xAD },
    );
    defer allocator.free(use_srtp);
    const extensions = [_]Extension{
        .{ .type = extension_use_srtp, .data = use_srtp },
        .{ .type = extension_extended_master_secret, .data = &.{} },
        .{ .type = extension_signature_algorithms, .data = &.{
            0x00, 0x04, 0x04, 0x03, 0x08, 0x04,
        } },
    };
    var random: [random_length]u8 = undefined;
    for (&random, 0..) |*byte, index| byte.* = @intCast(index);
    const hello = ClientHelloOutbound{
        .random = random,
        .session_id = &.{ 1, 2, 3, 4 },
        .cookie = &.{ 0xAA, 0xBB, 0xCC, 0xDD },
        .cipher_suites = &.{
            cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
            cipher_suite_ecdhe_ecdsa_aes_256_gcm_sha384,
            cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256,
        },
        .extensions = &extensions,
    };
    const body = try encodeClientHello(allocator, hello);
    defer allocator.free(body);
    const parsed = try parseClientHello(body);
    try std.testing.expectEqual(ProtocolVersion.dtls_1_2, parsed.client_version);
    try std.testing.expectEqualSlices(u8, &random, &parsed.random);
    try std.testing.expectEqualSlices(u8, hello.session_id, parsed.session_id);
    try std.testing.expectEqualSlices(u8, hello.cookie, parsed.cookie);
    try std.testing.expect(parsed.hasCipherSuite(
        cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256,
    ));
    try std.testing.expect(!parsed.hasCipherSuite(0x0001));
    try std.testing.expectEqualSlices(u8, hello.compression_methods, parsed.compression_methods);

    var extension_iterator = parsed.extensionIterator();
    const parsed_srtp = (try extension_iterator.next()).?;
    try std.testing.expectEqual(extension_use_srtp, parsed_srtp.type);
    const srtp_data = try parseUseSrtpData(parsed_srtp.data);
    try std.testing.expect(srtp_data.containsProfile(srtp_profile_aes_128_gcm));
    try std.testing.expect(srtp_data.containsProfile(srtp_profile_aes_256_gcm));
    try std.testing.expect(!srtp_data.containsProfile(0x0001));
    try std.testing.expectEqualSlices(u8, &.{ 0xDE, 0xAD }, srtp_data.mki);
    const parsed_ems = (try extension_iterator.next()).?;
    try std.testing.expectEqual(extension_extended_master_secret, parsed_ems.type);
    try parseExtendedMasterSecret(parsed_ems.data);
    const parsed_signatures = (try extension_iterator.next()).?;
    try std.testing.expectEqual(extension_signature_algorithms, parsed_signatures.type);
    try std.testing.expect((try extension_iterator.next()) == null);

    const message = try dtls.encodeHandshakeMessage(allocator, .client_hello, 0, body);
    defer allocator.free(message);
    var fragment_iterator = dtls.HandshakeFragmentIterator.init(message);
    const fragment = (try fragment_iterator.next()).?;
    try std.testing.expectEqual(dtls.HandshakeType.client_hello, fragment.message_type);
    const round_trip = try parseClientHello(fragment.body);
    try std.testing.expectEqualSlices(u8, &random, &round_trip.random);

    const minimal_body = try encodeClientHello(allocator, .{
        .random = @splat(0),
        .cipher_suites = &.{cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
    });
    defer allocator.free(minimal_body);
    const minimal = try parseClientHello(minimal_body);
    try std.testing.expectEqual(@as(usize, 0), minimal.extensions.len);
}

test "DTLS ClientHello rejects malformed fields and extensions" {
    const allocator = std.testing.allocator;
    const valid_suites = [_]u8{ 0xC0, 0x2B };
    const valid_methods = [_]u8{0};
    const duplicate_extensions = [_]u8{
        0x00, 0x0A, 0x00, 0x00,
        0x00, 0x0A, 0x00, 0x00,
    };
    const truncated_extension = [_]u8{ 0x00, 0x0A, 0x00 };

    const oversized_session: [33]u8 = @splat(0);
    const oversized_body = try rawClientHello(
        allocator,
        &oversized_session,
        &.{},
        &valid_suites,
        &valid_methods,
        &.{},
    );
    defer allocator.free(oversized_body);
    try std.testing.expectError(error.InvalidSessionId, parseClientHello(oversized_body));

    const odd_suites = [_]u8{ 0xC0, 0x2B, 0x00 };
    const odd_suites_body = try rawClientHello(
        allocator,
        &.{},
        &.{},
        &odd_suites,
        &valid_methods,
        &.{},
    );
    defer allocator.free(odd_suites_body);
    try std.testing.expectError(error.InvalidCipherSuites, parseClientHello(odd_suites_body));

    const invalid_methods = [_]u8{1};
    const invalid_methods_body = try rawClientHello(
        allocator,
        &.{},
        &.{},
        &valid_suites,
        &invalid_methods,
        &.{},
    );
    defer allocator.free(invalid_methods_body);
    try std.testing.expectError(
        error.InvalidCompressionMethods,
        parseClientHello(invalid_methods_body),
    );

    const duplicate_body = try rawClientHello(
        allocator,
        &.{},
        &.{},
        &valid_suites,
        &valid_methods,
        &duplicate_extensions,
    );
    defer allocator.free(duplicate_body);
    try std.testing.expectError(error.DuplicateExtension, parseClientHello(duplicate_body));

    const truncated_extension_body = try rawClientHello(
        allocator,
        &.{},
        &.{},
        &valid_suites,
        &valid_methods,
        &truncated_extension,
    );
    defer allocator.free(truncated_extension_body);
    try std.testing.expectError(error.Truncated, parseClientHello(truncated_extension_body));

    try std.testing.expectError(error.InvalidSessionId, encodeClientHello(allocator, .{
        .random = @splat(0),
        .session_id = &oversized_session,
        .cipher_suites = &.{cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
    }));
    const oversized_cookie: [256]u8 = @splat(0);
    try std.testing.expectError(error.InvalidCookie, encodeClientHello(allocator, .{
        .random = @splat(0),
        .cookie = &oversized_cookie,
        .cipher_suites = &.{cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
    }));
    try std.testing.expectError(error.InvalidCompressionMethods, encodeClientHello(allocator, .{
        .random = @splat(0),
        .cipher_suites = &.{cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        .compression_methods = &invalid_methods,
    }));
    const duplicate_extension_list = [_]Extension{
        .{ .type = extension_supported_groups, .data = &.{} },
        .{ .type = extension_supported_groups, .data = &.{} },
    };
    try std.testing.expectError(error.DuplicateExtension, encodeClientHello(allocator, .{
        .random = @splat(0),
        .cipher_suites = &.{cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        .extensions = &duplicate_extension_list,
    }));
}

test "DTLS HelloVerifyRequest and ServerHello round trip" {
    const allocator = std.testing.allocator;
    const hvr_body = try encodeHelloVerifyRequest(allocator, .{
        .server_version = .dtls_1_2,
        .cookie = &.{ 0x01, 0x02, 0x03, 0x04 },
    });
    defer allocator.free(hvr_body);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0xFE, 0xFD, 0x04, 0x01, 0x02, 0x03, 0x04 },
        hvr_body,
    );
    const hvr = try parseHelloVerifyRequest(hvr_body);
    try std.testing.expectEqual(ProtocolVersion.dtls_1_2, hvr.server_version);
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x02, 0x03, 0x04 }, hvr.cookie);
    try std.testing.expectError(
        error.Truncated,
        parseHelloVerifyRequest(hvr_body[0 .. hvr_body.len - 1]),
    );
    const oversized_cookie: [256]u8 = @splat(0);
    try std.testing.expectError(error.InvalidCookie, encodeHelloVerifyRequest(allocator, .{
        .server_version = .dtls_1_2,
        .cookie = &oversized_cookie,
    }));

    var random: [random_length]u8 = undefined;
    for (&random, 0..) |*byte, index| byte.* = @intCast(index + 1);
    const extensions = [_]Extension{
        .{ .type = extension_use_srtp, .data = &.{ 0x00, 0x02, 0x00, 0x07, 0x00 } },
        .{ .type = extension_extended_master_secret, .data = &.{} },
    };
    const server_hello_body = try encodeServerHello(allocator, .{
        .random = random,
        .session_id = &.{ 0xAA, 0xBB },
        .cipher_suite = cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        .extensions = &extensions,
    });
    defer allocator.free(server_hello_body);
    const server_hello = try parseServerHello(server_hello_body);
    try std.testing.expectEqual(ProtocolVersion.dtls_1_2, server_hello.server_version);
    try std.testing.expectEqualSlices(u8, &random, &server_hello.random);
    try std.testing.expectEqualSlices(u8, &.{ 0xAA, 0xBB }, server_hello.session_id);
    try std.testing.expectEqual(
        cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        server_hello.cipher_suite,
    );
    try std.testing.expectEqual(@as(u8, 0), server_hello.compression_method);
    var extension_iterator = server_hello.extensionIterator();
    try std.testing.expectEqual(extension_use_srtp, (try extension_iterator.next()).?.type);
    try std.testing.expectEqual(
        extension_extended_master_secret,
        (try extension_iterator.next()).?.type,
    );
    try std.testing.expect((try extension_iterator.next()) == null);

    var bad_compression = try allocator.dupe(u8, server_hello_body);
    defer allocator.free(bad_compression);
    bad_compression[2 + random_length + 1 + 2 + 2] = 1;
    try std.testing.expectError(error.InvalidCompressionMethods, parseServerHello(bad_compression));
    try std.testing.expectError(error.InvalidCompressionMethods, encodeServerHello(allocator, .{
        .random = random,
        .cipher_suite = cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        .compression_method = 1,
    }));

    try parseServerHelloDone(server_hello_done_body);
    try std.testing.expectError(error.TrailingData, parseServerHelloDone(&.{1}));
}

test "DTLS UseSRTP extension encodes and parses profiles and MKI" {
    const allocator = std.testing.allocator;
    const wire = try encodeUseSrtpData(
        allocator,
        &.{ srtp_profile_aes_128_gcm, srtp_profile_aes_256_gcm },
        &.{ 0xDE, 0xAD },
    );
    defer allocator.free(wire);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x00, 0x04, 0x00, 0x07, 0x00, 0x08, 0x02, 0xDE, 0xAD },
        wire,
    );
    const parsed = try parseUseSrtpData(wire);
    try std.testing.expect(parsed.containsProfile(srtp_profile_aes_128_gcm));
    try std.testing.expect(parsed.containsProfile(srtp_profile_aes_256_gcm));
    try std.testing.expectEqualSlices(u8, &.{ 0xDE, 0xAD }, parsed.mki);

    try std.testing.expectError(
        error.InvalidUseSrtp,
        parseUseSrtpData(&.{ 0x00, 0x00, 0x00 }),
    );
    try std.testing.expectError(
        error.InvalidUseSrtp,
        parseUseSrtpData(&.{ 0x00, 0x03, 0x00, 0x07, 0x00 }),
    );
    try std.testing.expectError(error.Truncated, parseUseSrtpData(&.{ 0x00, 0x02, 0x00, 0x07 }));
    try std.testing.expectError(
        error.TrailingData,
        parseUseSrtpData(&.{ 0x00, 0x02, 0x00, 0x07, 0x00, 0x00 }),
    );
    try parseExtendedMasterSecret(&.{});
    try std.testing.expectError(error.InvalidExtension, parseExtendedMasterSecret(&.{0}));
}

test "DTLS extension and cipher suite iterators bound malformed input" {
    const extensions = [_]u8{
        0x00, 0x0A, 0x00, 0x02, 0xAA, 0xBB,
        0x00, 0x0D, 0x00, 0x00,
    };
    var extension_iterator = ExtensionIterator.init(&extensions);
    const first = (try extension_iterator.next()).?;
    try std.testing.expectEqual(@as(u16, 0x000A), first.type);
    try std.testing.expectEqualSlices(u8, &.{ 0xAA, 0xBB }, first.data);
    const second = (try extension_iterator.next()).?;
    try std.testing.expectEqual(@as(u16, 0x000D), second.type);
    try std.testing.expect((try extension_iterator.next()) == null);

    var truncated_extension_iterator = ExtensionIterator.init(&.{ 0x00, 0x0A, 0x00 });
    try std.testing.expectError(error.Truncated, truncated_extension_iterator.next());

    const suites = [_]u8{ 0xC0, 0x2B, 0xCC, 0xA9 };
    var suite_iterator = CipherSuiteIterator.init(&suites);
    try std.testing.expectEqual(
        @as(?u16, cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256),
        suite_iterator.next(),
    );
    try std.testing.expectEqual(
        @as(?u16, cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256),
        suite_iterator.next(),
    );
    try std.testing.expectEqual(@as(?u16, null), suite_iterator.next());
}

test "DTLS Certificate message encodes and parses certificate lists" {
    const allocator = std.testing.allocator;
    const certificates = [_][]const u8{
        &.{ 0x30, 0x82, 0x01, 0x00 },
        &.{ 0x30, 0x82, 0x02, 0x00 },
    };
    const body = try encodeCertificateMessage(allocator, &certificates);
    defer allocator.free(body);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0x00, 0x00, 0x0E,
            0x00, 0x00, 0x04,
            0x30, 0x82, 0x01,
            0x00, 0x00, 0x00,
            0x04, 0x30, 0x82,
            0x02, 0x00,
        },
        body,
    );
    const parsed = try parseCertificateMessage(body);
    try std.testing.expectEqual(@as(usize, 2), try parsed.count());
    var iterator = parsed.iterator();
    try std.testing.expectEqualSlices(u8, certificates[0], (try iterator.next()).?);
    try std.testing.expectEqualSlices(u8, certificates[1], (try iterator.next()).?);
    try std.testing.expect((try iterator.next()) == null);

    const empty_body = try encodeCertificateMessage(allocator, &.{});
    defer allocator.free(empty_body);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0 }, empty_body);
    try std.testing.expectEqual(
        @as(usize, 0),
        try (try parseCertificateMessage(empty_body)).count(),
    );

    const empty_certificate = [_]u8{};
    try std.testing.expectError(
        error.InvalidCertificate,
        encodeCertificateMessage(allocator, &.{&empty_certificate}),
    );
    const one = [_]u8{1};
    const too_many = [_][]const u8{ &one, &one, &one, &one, &one, &one, &one, &one, &one };
    try std.testing.expectError(
        error.TooManyCertificates,
        encodeCertificateMessage(allocator, &too_many),
    );
    try std.testing.expectError(error.Truncated, parseCertificateMessage(body[0 .. body.len - 1]));
    try std.testing.expectError(
        error.InvalidCertificate,
        parseCertificateMessage(&.{ 0, 0, 3, 0, 0, 0 }),
    );
}

test "DTLS CertificateRequest encodes and parses ECDSA authentication constraints" {
    const allocator = std.testing.allocator;
    const body = try encodeCertificateRequest(allocator, .{
        .certificate_types = &.{client_certificate_type_ecdsa_sign},
        .supported_signature_algorithms = &.{
            signature_hash_ecdsa_secp256r1_sha256,
        },
        .certificate_authorities = &.{ 0x30, 0x00 },
    });
    defer allocator.free(body);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0x01, client_certificate_type_ecdsa_sign,
            0x00, 0x02,
            0x04, 0x03,
            0x00, 0x02,
            0x30, 0x00,
        },
        body,
    );

    const parsed = try parseCertificateRequest(body);
    try std.testing.expect(parsed.containsCertificateType(client_certificate_type_ecdsa_sign));
    try std.testing.expect(!parsed.containsCertificateType(client_certificate_type_rsa_sign));
    try std.testing.expect(parsed.containsSignatureAlgorithm(
        signature_hash_ecdsa_secp256r1_sha256,
    ));
    try std.testing.expect(!parsed.containsSignatureAlgorithm(signature_hash_rsa_pkcs1_sha256));
    try std.testing.expectEqualSlices(u8, &.{ 0x30, 0x00 }, parsed.certificate_authorities);

    try std.testing.expectError(
        error.InvalidCertificateRequest,
        encodeCertificateRequest(allocator, .{
            .certificate_types = &.{},
            .supported_signature_algorithms = &.{signature_hash_ecdsa_secp256r1_sha256},
        }),
    );
    try std.testing.expectError(
        error.InvalidCertificateRequest,
        encodeCertificateRequest(allocator, .{
            .certificate_types = &.{client_certificate_type_ecdsa_sign},
            .supported_signature_algorithms = &.{},
        }),
    );
    try std.testing.expectError(
        error.InvalidCertificateRequest,
        parseCertificateRequest(&.{ 0x00, 0x00, 0x02, 0x04, 0x03, 0x00, 0x00 }),
    );
    try std.testing.expectError(
        error.InvalidCertificateRequest,
        parseCertificateRequest(&.{ 0x01, 0x40, 0x00, 0x01, 0x04, 0x00, 0x00 }),
    );
    try std.testing.expectError(error.Truncated, parseCertificateRequest(body[0 .. body.len - 1]));
    var trailing: [64]u8 = undefined;
    @memcpy(trailing[0..body.len], body);
    trailing[body.len] = 0;
    try std.testing.expectError(
        error.TrailingData,
        parseCertificateRequest(trailing[0 .. body.len + 1]),
    );
}

test "DTLS ECDHE key exchange messages encode and parse" {
    const allocator = std.testing.allocator;
    var public_key: [65]u8 = undefined;
    public_key[0] = 0x04;
    for (public_key[1..], 0..) |*byte, index| byte.* = @intCast(index);
    const signature = [_]u8{ 0x30, 0x44, 0x02, 0x20, 0xAA };

    const server_body = try encodeServerKeyExchange(allocator, .{
        .named_curve = named_curve_secp256r1,
        .public_key = &public_key,
        .signature = &signature,
    });
    defer allocator.free(server_body);
    try std.testing.expectEqual(@as(u8, curve_type_named_curve), server_body[0]);
    try std.testing.expectEqual(
        @as(u16, named_curve_secp256r1),
        std.mem.readInt(u16, server_body[1..3], .big),
    );
    try std.testing.expectEqual(@as(u8, 65), server_body[3]);
    try std.testing.expectEqualSlices(u8, &public_key, server_body[4..69]);
    try std.testing.expectEqual(
        signature_hash_ecdsa_secp256r1_sha256,
        std.mem.readInt(u16, server_body[69..71], .big),
    );
    try std.testing.expectEqual(
        @as(u16, signature.len),
        std.mem.readInt(u16, server_body[71..73], .big),
    );
    try std.testing.expectEqualSlices(u8, &signature, server_body[73..]);

    const parsed_server = try parseServerKeyExchange(server_body);
    try std.testing.expectEqual(@as(u8, curve_type_named_curve), parsed_server.curve_type);
    try std.testing.expectEqual(named_curve_secp256r1, parsed_server.named_curve);
    try std.testing.expectEqualSlices(u8, &public_key, parsed_server.public_key);
    try std.testing.expectEqual(@as(usize, 69), parsed_server.params.len);
    try std.testing.expectEqualSlices(u8, server_body[0..69], parsed_server.params);
    try std.testing.expectEqual(
        signature_hash_ecdsa_secp256r1_sha256,
        parsed_server.signature_algorithm,
    );
    try std.testing.expectEqualSlices(u8, &signature, parsed_server.signature);

    var bad_curve = try allocator.dupe(u8, server_body);
    defer allocator.free(bad_curve);
    bad_curve[0] = 1;
    try std.testing.expectError(error.InvalidServerKeyExchange, parseServerKeyExchange(bad_curve));
    try std.testing.expectError(
        error.Truncated,
        parseServerKeyExchange(server_body[0 .. server_body.len - 1]),
    );

    const client_body = try encodeClientKeyExchange(allocator, &public_key);
    defer allocator.free(client_body);
    try std.testing.expectEqual(@as(usize, 66), client_body.len);
    try std.testing.expectEqual(@as(u8, 65), client_body[0]);
    const parsed_client = try parseClientKeyExchange(client_body);
    try std.testing.expectEqualSlices(u8, &public_key, parsed_client.public_key);
    try std.testing.expectError(
        error.InvalidClientKeyExchange,
        encodeClientKeyExchange(allocator, &.{}),
    );
    try std.testing.expectError(
        error.Truncated,
        parseClientKeyExchange(client_body[0 .. client_body.len - 1]),
    );
}

test "DTLS CertificateVerify, Finished, Alert and ChangeCipherSpec codecs" {
    const allocator = std.testing.allocator;
    const signature = [_]u8{ 0x30, 0x44, 0x02, 0x20, 0xAA };
    const verify_body = try encodeCertificateVerify(allocator, .{
        .signature_algorithm = signature_hash_ecdsa_secp256r1_sha256,
        .signature = &signature,
    });
    defer allocator.free(verify_body);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x04, 0x03, 0x00, 0x05, 0x30, 0x44, 0x02, 0x20, 0xAA },
        verify_body,
    );
    const parsed_verify = try parseCertificateVerify(verify_body);
    try std.testing.expectEqual(
        signature_hash_ecdsa_secp256r1_sha256,
        parsed_verify.signature_algorithm,
    );
    try std.testing.expectEqualSlices(u8, &signature, parsed_verify.signature);
    try std.testing.expectError(
        error.InvalidCertificateVerify,
        encodeCertificateVerify(allocator, .{
            .signature_algorithm = signature_hash_ecdsa_secp256r1_sha256,
            .signature = &.{},
        }),
    );

    var verify_data: [finished_verify_data_length]u8 = undefined;
    for (&verify_data, 0..) |*byte, index| byte.* = @intCast(index);
    const finished_body = try encodeFinished(allocator, &verify_data);
    defer allocator.free(finished_body);
    const parsed_finished = try parseFinished(finished_body);
    try std.testing.expectEqualSlices(u8, &verify_data, parsed_finished.verify_data);
    try std.testing.expectError(
        error.InvalidFinished,
        parseFinished(finished_body[0 .. finished_body.len - 1]),
    );
    try std.testing.expectError(error.InvalidFinished, encodeFinished(allocator, &.{0}));

    const warning = try encodeAlert(allocator, .{
        .level = .warning,
        .description = .close_notify,
    });
    defer allocator.free(warning);
    try std.testing.expectEqualSlices(u8, &.{ 1, 0 }, warning);
    const parsed_warning = try parseAlert(warning);
    try std.testing.expectEqual(AlertLevel.warning, parsed_warning.level);
    try std.testing.expectEqual(AlertDescription.close_notify, parsed_warning.description);

    const fatal = try encodeAlert(allocator, .{
        .level = .fatal,
        .description = .handshake_failure,
    });
    defer allocator.free(fatal);
    try std.testing.expectEqualSlices(u8, &.{ 2, 40 }, fatal);
    try std.testing.expectError(error.InvalidAlert, parseAlert(&.{ 0, 0 }));
    try std.testing.expectError(error.InvalidAlert, parseAlert(&.{1}));

    try parseChangeCipherSpec(change_cipher_spec_body);
    try std.testing.expectError(error.InvalidChangeCipherSpec, parseChangeCipherSpec(&.{0}));
    try std.testing.expectError(error.InvalidChangeCipherSpec, parseChangeCipherSpec(&.{ 1, 1 }));
    try std.testing.expectError(error.InvalidChangeCipherSpec, parseChangeCipherSpec(&.{}));
}
