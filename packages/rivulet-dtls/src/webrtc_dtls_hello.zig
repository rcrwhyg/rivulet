const std = @import("std");
const dtls = @import("webrtc_dtls.zig");
const handshake = @import("webrtc_dtls_handshake.zig");

/// Stateless DTLS 1.2 server hello negotiation with HMAC-SHA256
/// HelloVerifyRequest cookies and WebRTC extension policy.
pub const DtlsHelloError = handshake.DtlsHandshakeError || error{
    InvalidConfig,
    InvalidPeerContext,
    NoSharedCipherSuite,
    MissingUseSrtp,
    NoSharedSrtpProfile,
    NoSharedCurve,
    NoSharedPointFormat,
    NoSharedSignatureAlgorithm,
    ExtendedMasterSecretRequired,
};

pub const cookie_length = 32;
pub const max_cipher_suites = 32;
pub const max_srtp_profiles = 16;
pub const max_peer_context_length = 64;
const cookie_label = "Rivulet DTLS 1.2 cookie\x00";
const initial_renegotiation_info = [_]u8{0};
const supported_groups_p256 = [_]u8{ 0x00, 0x02, 0x00, 0x17 };
const point_formats_uncompressed = [_]u8{ 0x01, 0x00 };

pub const Config = struct {
    cookie_secret: [cookie_length]u8,
    server_random: [handshake.random_length]u8,
    cipher_suites: []const u16,
    srtp_profiles: []const u16,
    require_extended_master_secret: bool = false,
    require_use_srtp: bool = true,
    renegotiation_client_verify_data: ?[handshake.finished_verify_data_length]u8 = null,
    renegotiation_server_verify_data: ?[handshake.finished_verify_data_length]u8 = null,

    pub fn validate(self: *const Config) DtlsHelloError!void {
        if (allZero(&self.cookie_secret)) return error.InvalidConfig;
        if (self.cipher_suites.len == 0 or self.cipher_suites.len > max_cipher_suites) {
            return error.InvalidConfig;
        }
        if (self.srtp_profiles.len == 0 or self.srtp_profiles.len > max_srtp_profiles) {
            return error.InvalidConfig;
        }
        if ((self.renegotiation_client_verify_data == null) !=
            (self.renegotiation_server_verify_data == null))
        {
            return error.InvalidConfig;
        }
    }
};

pub const HelloOutcome = union(enum) {
    hello_verify_request: struct {
        body: []u8,
        cookie: [cookie_length]u8,
    },
    server_hello: struct {
        body: []u8,
        cipher_suite: u16,
        srtp_profile: ?u16,
        extended_master_secret: bool,
        secure_renegotiation: bool,
    },

    pub fn deinit(self: *HelloOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .hello_verify_request => |*value| allocator.free(value.body),
            .server_hello => |*value| allocator.free(value.body),
        }
        self.* = undefined;
    }
};

pub const DtlsHelloNegotiator = struct {
    allocator: std.mem.Allocator,
    config: Config,

    pub fn init(allocator: std.mem.Allocator, config: Config) DtlsHelloError!DtlsHelloNegotiator {
        try config.validate();
        return .{ .allocator = allocator, .config = config };
    }

    pub fn deinit(self: *DtlsHelloNegotiator) void {
        std.crypto.secureZero(u8, &self.config.cookie_secret);
        self.* = undefined;
    }

    pub fn handleClientHello(
        self: *const DtlsHelloNegotiator,
        body: []const u8,
        peer_context: []const u8,
    ) DtlsHelloError!HelloOutcome {
        if (peer_context.len > max_peer_context_length) return error.InvalidPeerContext;
        const client = try handshake.parseClientHello(body);
        if (client.client_version != .dtls_1_2) return error.UnsupportedVersion;

        if (!verifyCookie(
            &self.config.cookie_secret,
            peer_context,
            &client.random,
            client.cookie,
        )) {
            var cookie: [cookie_length]u8 = undefined;
            createCookie(&self.config.cookie_secret, peer_context, &client.random, &cookie);
            const hvr_body = try handshake.encodeHelloVerifyRequest(self.allocator, .{
                .server_version = .dtls_1_2,
                .cookie = &cookie,
            });
            return .{ .hello_verify_request = .{ .body = hvr_body, .cookie = cookie } };
        }

        var use_srtp: ?handshake.UseSrtpData = null;
        var extended_master_secret = false;
        var secure_renegotiation = false;
        var supported_groups = false;
        var uncompressed_point_format = false;
        var extension_iterator = client.extensionIterator();
        while (try extension_iterator.next()) |extension| {
            switch (extension.type) {
                handshake.extension_use_srtp => {
                    use_srtp = try handshake.parseUseSrtpData(extension.data);
                },
                handshake.extension_extended_master_secret => {
                    try handshake.parseExtendedMasterSecret(extension.data);
                    extended_master_secret = true;
                },
                handshake.extension_renegotiation_info => {
                    if (self.config.renegotiation_client_verify_data) |expected| {
                        if (extension.data.len != 13 or
                            extension.data[0] != 12 or
                            !std.mem.eql(u8, extension.data[1..13], &expected))
                        {
                            return error.InvalidExtension;
                        }
                    } else if (extension.data.len != 1 or extension.data[0] != 0) {
                        return error.InvalidExtension;
                    }
                    secure_renegotiation = true;
                },
                handshake.extension_supported_groups => {
                    if (!try containsU16Vector(
                        extension.data,
                        handshake.named_curve_secp256r1,
                    )) {
                        return error.NoSharedCurve;
                    }
                    supported_groups = true;
                },
                handshake.extension_ec_point_formats => {
                    if (!try containsPointFormat(extension.data, 0)) {
                        return error.NoSharedPointFormat;
                    }
                    uncompressed_point_format = true;
                },
                handshake.extension_signature_algorithms => {
                    if (!try containsU16Vector(
                        extension.data,
                        handshake.signature_hash_ecdsa_secp256r1_sha256,
                    )) {
                        return error.NoSharedSignatureAlgorithm;
                    }
                },
                else => {},
            }
        }
        if (self.config.require_extended_master_secret and !extended_master_secret) {
            return error.ExtendedMasterSecretRequired;
        }
        if (self.config.renegotiation_client_verify_data != null and
            !secure_renegotiation)
        {
            return error.InvalidExtension;
        }

        const cipher_suite = try selectCipherSuite(self.config.cipher_suites, client);
        var selected_srtp_profile: ?u16 = null;
        if (use_srtp) |srtp| {
            selected_srtp_profile = try selectSrtpProfile(self.config.srtp_profiles, srtp);
        } else if (self.config.require_use_srtp) {
            return error.MissingUseSrtp;
        }

        var extensions: [5]handshake.Extension = undefined;
        var extension_count: usize = 0;
        var use_srtp_data: ?[]u8 = null;
        defer {
            if (use_srtp_data) |data| self.allocator.free(data);
        }
        if (selected_srtp_profile) |profile| {
            use_srtp_data = try handshake.encodeUseSrtpData(
                self.allocator,
                &.{profile},
                &.{},
            );
            extensions[extension_count] = .{
                .type = handshake.extension_use_srtp,
                .data = use_srtp_data.?,
            };
            extension_count += 1;
        }
        if (extended_master_secret) {
            extensions[extension_count] = .{
                .type = handshake.extension_extended_master_secret,
                .data = &.{},
            };
            extension_count += 1;
        }
        if (secure_renegotiation) {
            var renegotiation_buffer: [25]u8 = undefined;
            var renegotiation_data: []const u8 = &initial_renegotiation_info;
            if (self.config.renegotiation_client_verify_data) |client_verify| {
                const server_verify = self.config.renegotiation_server_verify_data.?;
                renegotiation_buffer[0] = 24;
                @memcpy(renegotiation_buffer[1..13], &client_verify);
                @memcpy(renegotiation_buffer[13..25], &server_verify);
                renegotiation_data = &renegotiation_buffer;
            }
            extensions[extension_count] = .{
                .type = handshake.extension_renegotiation_info,
                .data = renegotiation_data,
            };
            extension_count += 1;
        }
        if (supported_groups) {
            extensions[extension_count] = .{
                .type = handshake.extension_supported_groups,
                .data = &supported_groups_p256,
            };
            extension_count += 1;
        }
        if (uncompressed_point_format) {
            extensions[extension_count] = .{
                .type = handshake.extension_ec_point_formats,
                .data = &point_formats_uncompressed,
            };
            extension_count += 1;
        }

        const server_hello_body = try handshake.encodeServerHello(self.allocator, .{
            .server_version = .dtls_1_2,
            .random = self.config.server_random,
            .session_id = &.{},
            .cipher_suite = cipher_suite,
            .extensions = extensions[0..extension_count],
        });
        return .{ .server_hello = .{
            .body = server_hello_body,
            .cipher_suite = cipher_suite,
            .srtp_profile = selected_srtp_profile,
            .extended_master_secret = extended_master_secret,
            .secure_renegotiation = secure_renegotiation,
        } };
    }
};

pub fn createCookie(
    secret: *const [cookie_length]u8,
    peer_context: []const u8,
    client_random: *const [handshake.random_length]u8,
    output: *[cookie_length]u8,
) void {
    var hmac = std.crypto.auth.hmac.sha2.HmacSha256.init(secret);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&hmac));
    hmac.update(cookie_label);
    hmac.update(peer_context);
    hmac.update(client_random[0..]);
    hmac.final(output);
}

pub fn verifyCookie(
    secret: *const [cookie_length]u8,
    peer_context: []const u8,
    client_random: *const [handshake.random_length]u8,
    cookie: []const u8,
) bool {
    if (cookie.len != cookie_length) return false;
    var expected: [cookie_length]u8 = undefined;
    createCookie(secret, peer_context, client_random, &expected);
    return std.crypto.timing_safe.eql(
        [cookie_length]u8,
        expected,
        cookie[0..cookie_length].*,
    );
}

fn selectCipherSuite(
    server_cipher_suites: []const u16,
    client: handshake.ClientHello,
) DtlsHelloError!u16 {
    for (server_cipher_suites) |suite| {
        if (client.hasCipherSuite(suite)) return suite;
    }
    return error.NoSharedCipherSuite;
}

fn selectSrtpProfile(
    server_profiles: []const u16,
    client: handshake.UseSrtpData,
) DtlsHelloError!u16 {
    for (server_profiles) |profile| {
        if (client.containsProfile(profile)) return profile;
    }
    return error.NoSharedSrtpProfile;
}

fn allZero(bytes: []const u8) bool {
    for (bytes) |byte| {
        if (byte != 0) return false;
    }
    return true;
}

fn containsU16Vector(data: []const u8, needle: u16) DtlsHelloError!bool {
    if (data.len < 2) return error.InvalidExtension;
    const length = std.mem.readInt(u16, data[0..2], .big);
    if (length < 2 or length % 2 != 0 or length != data.len - 2) {
        return error.InvalidExtension;
    }
    var cursor: usize = 2;
    while (cursor < data.len) : (cursor += 2) {
        if (std.mem.readInt(u16, data[cursor..][0..2], .big) == needle) return true;
    }
    return false;
}

fn containsPointFormat(data: []const u8, needle: u8) DtlsHelloError!bool {
    if (data.len < 2 or data[0] != data.len - 1) return error.InvalidExtension;
    for (data[1..]) |format| {
        if (format == needle) return true;
    }
    return false;
}

fn buildClientHello(
    allocator: std.mem.Allocator,
    client_random: [handshake.random_length]u8,
    cookie: []const u8,
    cipher_suites: []const u16,
    extensions: []const handshake.Extension,
) ![]u8 {
    return handshake.encodeClientHello(allocator, .{
        .random = client_random,
        .cookie = cookie,
        .cipher_suites = cipher_suites,
        .extensions = extensions,
    });
}

test "DTLS hello negotiator issues cookies and negotiates ServerHello" {
    const allocator = std.testing.allocator;
    const cookie_secret: [cookie_length]u8 = @splat(0x5A);
    var server_random: [handshake.random_length]u8 = undefined;
    for (&server_random, 0..) |*byte, index| byte.* = @intCast(index + 1);
    const config = Config{
        .cookie_secret = cookie_secret,
        .server_random = server_random,
        .cipher_suites = &.{
            handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
            handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256,
        },
        .srtp_profiles = &.{
            handshake.srtp_profile_aes_128_gcm,
            handshake.srtp_profile_aes_256_gcm,
        },
    };
    var negotiator = try DtlsHelloNegotiator.init(allocator, config);
    defer negotiator.deinit();
    var client_random: [handshake.random_length]u8 = undefined;
    for (&client_random, 0..) |*byte, index| byte.* = @intCast(0xA0 + index);
    const use_srtp = try handshake.encodeUseSrtpData(
        allocator,
        &.{ handshake.srtp_profile_aes_256_gcm, handshake.srtp_profile_aes_128_gcm },
        &.{},
    );
    defer allocator.free(use_srtp);
    const extensions = [_]handshake.Extension{
        .{ .type = handshake.extension_use_srtp, .data = use_srtp },
        .{ .type = handshake.extension_extended_master_secret, .data = &.{} },
        .{ .type = handshake.extension_renegotiation_info, .data = &initial_renegotiation_info },
    };
    const first_hello = try buildClientHello(
        allocator,
        client_random,
        &.{},
        &.{
            handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256,
            handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        },
        &extensions,
    );
    defer allocator.free(first_hello);

    var challenge = try negotiator.handleClientHello(first_hello, "peer-a");
    defer challenge.deinit(allocator);
    try std.testing.expect(challenge == .hello_verify_request);
    const hvr = try handshake.parseHelloVerifyRequest(challenge.hello_verify_request.body);
    try std.testing.expectEqual(dtls.ProtocolVersion.dtls_1_2, hvr.server_version);
    try std.testing.expectEqualSlices(u8, &challenge.hello_verify_request.cookie, hvr.cookie);
    try std.testing.expect(verifyCookie(&cookie_secret, "peer-a", &client_random, hvr.cookie));
    try std.testing.expect(!verifyCookie(&cookie_secret, "peer-b", &client_random, hvr.cookie));

    const second_hello = try buildClientHello(
        allocator,
        client_random,
        hvr.cookie,
        &.{
            handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256,
            handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        },
        &extensions,
    );
    defer allocator.free(second_hello);

    var accepted = try negotiator.handleClientHello(second_hello, "peer-a");
    defer accepted.deinit(allocator);
    try std.testing.expect(accepted == .server_hello);
    const selected = accepted.server_hello;
    try std.testing.expectEqual(
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        selected.cipher_suite,
    );
    try std.testing.expectEqual(
        @as(?u16, handshake.srtp_profile_aes_128_gcm),
        selected.srtp_profile,
    );
    try std.testing.expect(selected.extended_master_secret);
    try std.testing.expect(selected.secure_renegotiation);

    const server_hello = try handshake.parseServerHello(selected.body);
    try std.testing.expectEqual(dtls.ProtocolVersion.dtls_1_2, server_hello.server_version);
    try std.testing.expectEqualSlices(u8, &server_random, &server_hello.random);
    try std.testing.expectEqual(
        handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256,
        server_hello.cipher_suite,
    );
    var server_extensions = server_hello.extensionIterator();
    const srtp_extension = (try server_extensions.next()).?;
    try std.testing.expectEqual(handshake.extension_use_srtp, srtp_extension.type);
    const server_srtp = try handshake.parseUseSrtpData(srtp_extension.data);
    try std.testing.expect(server_srtp.containsProfile(handshake.srtp_profile_aes_128_gcm));
    try std.testing.expect(!server_srtp.containsProfile(handshake.srtp_profile_aes_256_gcm));
    try std.testing.expectEqual(@as(usize, 0), server_srtp.mki.len);
    try std.testing.expectEqual(
        handshake.extension_extended_master_secret,
        (try server_extensions.next()).?.type,
    );
    try std.testing.expectEqual(
        handshake.extension_renegotiation_info,
        (try server_extensions.next()).?.type,
    );
    try std.testing.expect((try server_extensions.next()) == null);

    var wrong_peer = try negotiator.handleClientHello(second_hello, "peer-b");
    defer wrong_peer.deinit(allocator);
    try std.testing.expect(wrong_peer == .hello_verify_request);
}

test "DTLS hello negotiator rejects invalid policy and missing extensions" {
    const allocator = std.testing.allocator;
    var invalid_config = Config{
        .cookie_secret = @splat(0),
        .server_random = @splat(1),
        .cipher_suites = &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        .srtp_profiles = &.{handshake.srtp_profile_aes_128_gcm},
    };
    try std.testing.expectError(
        error.InvalidConfig,
        DtlsHelloNegotiator.init(allocator, invalid_config),
    );
    invalid_config.cookie_secret = @splat(0x42);
    invalid_config.cipher_suites = &.{};
    try std.testing.expectError(
        error.InvalidConfig,
        DtlsHelloNegotiator.init(allocator, invalid_config),
    );
    invalid_config.cipher_suites = &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256};
    invalid_config.srtp_profiles = &.{};
    try std.testing.expectError(
        error.InvalidConfig,
        DtlsHelloNegotiator.init(allocator, invalid_config),
    );

    const config = Config{
        .cookie_secret = @splat(0x42),
        .server_random = @splat(2),
        .cipher_suites = &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        .srtp_profiles = &.{handshake.srtp_profile_aes_128_gcm},
        .require_extended_master_secret = true,
    };
    var negotiator = try DtlsHelloNegotiator.init(allocator, config);
    defer negotiator.deinit();
    const client_random: [handshake.random_length]u8 = @splat(7);
    const use_srtp = try handshake.encodeUseSrtpData(
        allocator,
        &.{handshake.srtp_profile_aes_128_gcm},
        &.{},
    );
    defer allocator.free(use_srtp);

    const no_ems_extensions = [_]handshake.Extension{
        .{ .type = handshake.extension_use_srtp, .data = use_srtp },
    };
    const no_ems = try buildClientHello(
        allocator,
        client_random,
        &.{},
        &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        &no_ems_extensions,
    );
    defer allocator.free(no_ems);
    var challenge = try negotiator.handleClientHello(no_ems, "peer");
    defer challenge.deinit(allocator);
    try std.testing.expect(challenge == .hello_verify_request);

    const with_cookie = try buildClientHello(
        allocator,
        client_random,
        &challenge.hello_verify_request.cookie,
        &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        &no_ems_extensions,
    );
    defer allocator.free(with_cookie);
    try std.testing.expectError(
        error.ExtendedMasterSecretRequired,
        negotiator.handleClientHello(with_cookie, "peer"),
    );

    const no_srtp_extensions = [_]handshake.Extension{
        .{ .type = handshake.extension_extended_master_secret, .data = &.{} },
    };
    const no_srtp = try buildClientHello(
        allocator,
        client_random,
        &challenge.hello_verify_request.cookie,
        &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        &no_srtp_extensions,
    );
    defer allocator.free(no_srtp);
    try std.testing.expectError(
        error.MissingUseSrtp,
        negotiator.handleClientHello(no_srtp, "peer"),
    );

    const with_ems_extensions = [_]handshake.Extension{
        .{ .type = handshake.extension_use_srtp, .data = use_srtp },
        .{ .type = handshake.extension_extended_master_secret, .data = &.{} },
    };
    const wrong_suite = try buildClientHello(
        allocator,
        client_random,
        &challenge.hello_verify_request.cookie,
        &.{handshake.cipher_suite_ecdhe_ecdsa_chacha20_poly1305_sha256},
        &with_ems_extensions,
    );
    defer allocator.free(wrong_suite);
    try std.testing.expectError(
        error.NoSharedCipherSuite,
        negotiator.handleClientHello(wrong_suite, "peer"),
    );

    const wrong_srtp = try handshake.encodeUseSrtpData(
        allocator,
        &.{handshake.srtp_profile_aes_256_gcm},
        &.{},
    );
    defer allocator.free(wrong_srtp);
    const wrong_srtp_extensions = [_]handshake.Extension{
        .{ .type = handshake.extension_use_srtp, .data = wrong_srtp },
        .{ .type = handshake.extension_extended_master_secret, .data = &.{} },
    };
    const wrong_srtp_hello = try buildClientHello(
        allocator,
        client_random,
        &challenge.hello_verify_request.cookie,
        &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        &wrong_srtp_extensions,
    );
    defer allocator.free(wrong_srtp_hello);
    try std.testing.expectError(
        error.NoSharedSrtpProfile,
        negotiator.handleClientHello(wrong_srtp_hello, "peer"),
    );

    const legacy_hello = try handshake.encodeClientHello(allocator, .{
        .client_version = .dtls_1_0,
        .random = client_random,
        .cookie = &challenge.hello_verify_request.cookie,
        .cipher_suites = &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        .extensions = &with_ems_extensions,
    });
    defer allocator.free(legacy_hello);
    try std.testing.expectError(
        error.UnsupportedVersion,
        negotiator.handleClientHello(legacy_hello, "peer"),
    );

    const bad_renegotiation_extensions = [_]handshake.Extension{
        .{ .type = handshake.extension_use_srtp, .data = use_srtp },
        .{ .type = handshake.extension_extended_master_secret, .data = &.{} },
        .{ .type = handshake.extension_renegotiation_info, .data = &.{1} },
    };
    const bad_renegotiation_hello = try buildClientHello(
        allocator,
        client_random,
        &challenge.hello_verify_request.cookie,
        &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        &bad_renegotiation_extensions,
    );
    defer allocator.free(bad_renegotiation_hello);
    try std.testing.expectError(
        error.InvalidExtension,
        negotiator.handleClientHello(bad_renegotiation_hello, "peer"),
    );

    const long_peer: [max_peer_context_length + 1]u8 = @splat(0);
    try std.testing.expectError(
        error.InvalidPeerContext,
        negotiator.handleClientHello(no_ems, &long_peer),
    );
}

test "DTLS hello negotiator validates and echoes renegotiation verify data" {
    const allocator = std.testing.allocator;
    const cookie_secret: [cookie_length]u8 = @splat(0x5A);
    var client_verify: [handshake.finished_verify_data_length]u8 = undefined;
    var server_verify: [handshake.finished_verify_data_length]u8 = undefined;
    for (&client_verify, 0..) |*byte, index| byte.* = @intCast(0x20 + index);
    for (&server_verify, 0..) |*byte, index| byte.* = @intCast(0x80 + index);
    const config = Config{
        .cookie_secret = cookie_secret,
        .server_random = @splat(0x22),
        .cipher_suites = &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        .srtp_profiles = &.{handshake.srtp_profile_aes_128_gcm},
        .renegotiation_client_verify_data = client_verify,
        .renegotiation_server_verify_data = server_verify,
    };
    var invalid_config = config;
    invalid_config.renegotiation_server_verify_data = null;
    try std.testing.expectError(
        error.InvalidConfig,
        DtlsHelloNegotiator.init(allocator, invalid_config),
    );

    var negotiator = try DtlsHelloNegotiator.init(allocator, config);
    defer negotiator.deinit();
    const client_random: [handshake.random_length]u8 = @splat(0x33);
    var cookie: [cookie_length]u8 = undefined;
    createCookie(&cookie_secret, "peer", &client_random, &cookie);
    const use_srtp = try handshake.encodeUseSrtpData(
        allocator,
        &.{handshake.srtp_profile_aes_128_gcm},
        &.{},
    );
    defer allocator.free(use_srtp);

    var renegotiation_data: [1 + handshake.finished_verify_data_length]u8 = undefined;
    renegotiation_data[0] = handshake.finished_verify_data_length;
    @memcpy(renegotiation_data[1..13], &client_verify);
    const extensions = [_]handshake.Extension{
        .{ .type = handshake.extension_use_srtp, .data = use_srtp },
        .{ .type = handshake.extension_renegotiation_info, .data = &renegotiation_data },
    };
    const hello = try buildClientHello(
        allocator,
        client_random,
        &cookie,
        &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        &extensions,
    );
    defer allocator.free(hello);
    var accepted = try negotiator.handleClientHello(hello, "peer");
    defer accepted.deinit(allocator);
    try std.testing.expect(accepted == .server_hello);
    try std.testing.expect(accepted.server_hello.secure_renegotiation);

    const server_hello = try handshake.parseServerHello(accepted.server_hello.body);
    var server_extensions = server_hello.extensionIterator();
    var echoed: ?[]const u8 = null;
    while (try server_extensions.next()) |extension| {
        if (extension.type == handshake.extension_renegotiation_info) {
            echoed = extension.data;
        }
    }
    var expected_echo: [1 + 2 * handshake.finished_verify_data_length]u8 = undefined;
    expected_echo[0] = 2 * handshake.finished_verify_data_length;
    @memcpy(expected_echo[1..13], &client_verify);
    @memcpy(expected_echo[13..25], &server_verify);
    try std.testing.expectEqualSlices(u8, &expected_echo, echoed.?);

    var wrong_renegotiation_data = renegotiation_data;
    wrong_renegotiation_data[5] ^= 1;
    const wrong_extensions = [_]handshake.Extension{
        .{ .type = handshake.extension_use_srtp, .data = use_srtp },
        .{ .type = handshake.extension_renegotiation_info, .data = &wrong_renegotiation_data },
    };
    const wrong_hello = try buildClientHello(
        allocator,
        client_random,
        &cookie,
        &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        &wrong_extensions,
    );
    defer allocator.free(wrong_hello);
    try std.testing.expectError(
        error.InvalidExtension,
        negotiator.handleClientHello(wrong_hello, "peer"),
    );

    const missing_extensions = [_]handshake.Extension{
        .{ .type = handshake.extension_use_srtp, .data = use_srtp },
    };
    const missing_hello = try buildClientHello(
        allocator,
        client_random,
        &cookie,
        &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        &missing_extensions,
    );
    defer allocator.free(missing_hello);
    try std.testing.expectError(
        error.InvalidExtension,
        negotiator.handleClientHello(missing_hello, "peer"),
    );
}

test "DTLS hello negotiator validates and echoes P-256 group and point-format extensions" {
    const allocator = std.testing.allocator;
    const cookie_secret: [cookie_length]u8 = @splat(0x5A);
    const config = Config{
        .cookie_secret = cookie_secret,
        .server_random = @splat(0x22),
        .cipher_suites = &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        .srtp_profiles = &.{handshake.srtp_profile_aes_128_gcm},
        .require_extended_master_secret = false,
    };
    var negotiator = try DtlsHelloNegotiator.init(allocator, config);
    defer negotiator.deinit();
    const client_random: [handshake.random_length]u8 = @splat(0x33);
    var cookie: [cookie_length]u8 = undefined;
    createCookie(&cookie_secret, "peer", &client_random, &cookie);
    const use_srtp = try handshake.encodeUseSrtpData(
        allocator,
        &.{handshake.srtp_profile_aes_128_gcm},
        &.{},
    );
    defer allocator.free(use_srtp);
    const renegotiation = [_]u8{0};
    const groups_p256 = [_]u8{ 0x00, 0x02, 0x00, 0x17 };
    const point_formats = [_]u8{ 0x01, 0x00 };
    const signature_algorithms = [_]u8{ 0x00, 0x02, 0x04, 0x03 };
    const extensions = [_]handshake.Extension{
        .{ .type = handshake.extension_use_srtp, .data = use_srtp },
        .{ .type = handshake.extension_renegotiation_info, .data = &renegotiation },
        .{ .type = handshake.extension_supported_groups, .data = &groups_p256 },
        .{ .type = handshake.extension_ec_point_formats, .data = &point_formats },
        .{ .type = handshake.extension_signature_algorithms, .data = &signature_algorithms },
    };
    const hello = try buildClientHello(
        allocator,
        client_random,
        &cookie,
        &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        &extensions,
    );
    defer allocator.free(hello);
    var accepted = try negotiator.handleClientHello(hello, "peer");
    defer accepted.deinit(allocator);
    try std.testing.expect(accepted == .server_hello);

    const server_hello = try handshake.parseServerHello(accepted.server_hello.body);
    var server_extensions = server_hello.extensionIterator();
    var saw_groups = false;
    var saw_point_formats = false;
    while (try server_extensions.next()) |extension| {
        switch (extension.type) {
            handshake.extension_supported_groups => {
                try std.testing.expectEqualSlices(u8, &groups_p256, extension.data);
                saw_groups = true;
            },
            handshake.extension_ec_point_formats => {
                try std.testing.expectEqualSlices(u8, &point_formats, extension.data);
                saw_point_formats = true;
            },
            else => {},
        }
    }
    try std.testing.expect(saw_groups);
    try std.testing.expect(saw_point_formats);

    const p384_only = [_]u8{ 0x00, 0x02, 0x00, 0x18 };
    const bad_group_extensions = [_]handshake.Extension{
        .{ .type = handshake.extension_use_srtp, .data = use_srtp },
        .{ .type = handshake.extension_supported_groups, .data = &p384_only },
    };
    const bad_group_hello = try buildClientHello(
        allocator,
        client_random,
        &cookie,
        &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        &bad_group_extensions,
    );
    defer allocator.free(bad_group_hello);
    try std.testing.expectError(
        error.NoSharedCurve,
        negotiator.handleClientHello(bad_group_hello, "peer"),
    );

    const compressed_only = [_]u8{ 0x01, 0x01 };
    const bad_point_extensions = [_]handshake.Extension{
        .{ .type = handshake.extension_use_srtp, .data = use_srtp },
        .{ .type = handshake.extension_ec_point_formats, .data = &compressed_only },
    };
    const bad_point_hello = try buildClientHello(
        allocator,
        client_random,
        &cookie,
        &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        &bad_point_extensions,
    );
    defer allocator.free(bad_point_hello);
    try std.testing.expectError(
        error.NoSharedPointFormat,
        negotiator.handleClientHello(bad_point_hello, "peer"),
    );

    const rsa_only = [_]u8{ 0x00, 0x02, 0x04, 0x01 };
    const bad_signature_extensions = [_]handshake.Extension{
        .{ .type = handshake.extension_use_srtp, .data = use_srtp },
        .{ .type = handshake.extension_signature_algorithms, .data = &rsa_only },
    };
    const bad_signature_hello = try buildClientHello(
        allocator,
        client_random,
        &cookie,
        &.{handshake.cipher_suite_ecdhe_ecdsa_aes_128_gcm_sha256},
        &bad_signature_extensions,
    );
    defer allocator.free(bad_signature_hello);
    try std.testing.expectError(
        error.NoSharedSignatureAlgorithm,
        negotiator.handleClientHello(bad_signature_hello, "peer"),
    );
}
