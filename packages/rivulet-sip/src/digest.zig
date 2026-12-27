const std = @import("std");
const errors = @import("errors.zig");
const method = @import("method.zig");
const uri_mod = @import("uri.zig");

pub const SipError = errors.SipError;

pub const Algorithm = enum {
    md5,
    md5_sess,
    sha256,
    sha256_sess,

    pub fn wireName(self: Algorithm) []const u8 {
        return switch (self) {
            .md5 => "MD5",
            .md5_sess => "MD5-sess",
            .sha256 => "SHA-256",
            .sha256_sess => "SHA-256-sess",
        };
    }

    pub fn isSession(self: Algorithm) bool {
        return self == .md5_sess or self == .sha256_sess;
    }

    pub fn isSha256(self: Algorithm) bool {
        return self == .sha256 or self == .sha256_sess;
    }
};

pub const Qop = enum {
    auth,
    auth_int,

    pub fn wireName(self: Qop) []const u8 {
        return switch (self) {
            .auth => "auth",
            .auth_int => "auth-int",
        };
    }
};

pub const QopOffer = struct {
    offered: bool = false,
    auth: bool = false,
    auth_int: bool = false,

    pub fn allows(self: QopOffer, qop: Qop) bool {
        return switch (qop) {
            .auth => self.auth,
            .auth_int => self.auth_int,
        };
    }

    pub fn preferred(self: QopOffer) ?Qop {
        if (self.auth) return .auth;
        if (self.auth_int) return .auth_int;
        return null;
    }
};

pub const Challenge = struct {
    realm: []const u8,
    nonce: []const u8,
    opaque_value: ?[]const u8 = null,
    domain: ?[]const u8 = null,
    algorithm: Algorithm = .md5,
    qop: QopOffer = .{},
    stale: bool = false,
    charset_utf8: bool = false,
    userhash: bool = false,
};

pub const ParsedChallenge = struct {
    arena: std.heap.ArenaAllocator,
    challenge: Challenge,

    pub fn deinit(self: *ParsedChallenge) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub const Credentials = struct {
    username: []const u8,
    realm: []const u8,
    nonce: []const u8,
    uri: []const u8,
    response: []const u8,
    algorithm: Algorithm = .md5,
    qop: ?Qop = null,
    nonce_count: ?u32 = null,
    cnonce: ?[]const u8 = null,
    opaque_value: ?[]const u8 = null,
    userhash: bool = false,
};

pub const ParsedCredentials = struct {
    arena: std.heap.ArenaAllocator,
    credentials: Credentials,

    pub fn deinit(self: *ParsedCredentials) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub const DigestHex = struct {
    bytes: [64]u8 = undefined,
    len: usize = 0,

    pub fn slice(self: *const DigestHex) []const u8 {
        return self.bytes[0..self.len];
    }
};

pub const ComputeInput = struct {
    username: []const u8,
    password: []const u8,
    realm: []const u8,
    nonce: []const u8,
    uri: []const u8,
    method: []const u8,
    body: []const u8 = "",
    algorithm: Algorithm = .md5,
    qop: ?Qop = null,
    cnonce: []const u8 = "",
    nonce_count: u32 = 1,
};

pub const ChallengeSpec = struct {
    realm: []const u8,
    nonce: []const u8,
    opaque_value: ?[]const u8 = null,
    domain: ?[]const u8 = null,
    algorithm: Algorithm = .md5,
    qop: QopOffer = .{ .offered = true, .auth = true },
    stale: bool = false,
    charset_utf8: bool = false,
    userhash: bool = false,
};

pub const AuthorizationOptions = struct {
    username: []const u8,
    password: []const u8,
    method: []const u8,
    uri: []const u8,
    body: []const u8 = "",
    qop: ?Qop = null,
    nonce_count: u32 = 1,
    cnonce: ?[]const u8 = null,
    random: ?std.Random = null,
    userhash: ?bool = null,
};

pub fn parseChallenge(
    allocator: std.mem.Allocator,
    header_value: []const u8,
) (SipError || std.mem.Allocator.Error)!ParsedChallenge {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const arena_allocator = arena.allocator();
    const trimmed = std.mem.trim(u8, header_value, " \t");
    try validateAuthText(trimmed);
    var cursor = try authSchemeEnd(trimmed);

    var realm: ?[]const u8 = null;
    var nonce: ?[]const u8 = null;
    var opaque_value: ?[]const u8 = null;
    var domain: ?[]const u8 = null;
    var algorithm: Algorithm = .md5;
    var qop: QopOffer = .{};
    var stale = false;
    var charset_utf8 = false;
    var userhash = false;
    var seen_realm = false;
    var seen_nonce = false;
    var seen_opaque = false;
    var seen_domain = false;
    var seen_algorithm = false;
    var seen_qop = false;
    var seen_stale = false;
    var seen_charset = false;
    var seen_userhash = false;

    while (try nextAuthParam(arena_allocator, trimmed, &cursor)) |param| {
        if (std.ascii.eqlIgnoreCase(param.name, "realm")) {
            if (seen_realm or !param.quoted) return error.InvalidDigest;
            seen_realm = true;
            realm = param.value;
        } else if (std.ascii.eqlIgnoreCase(param.name, "nonce")) {
            if (seen_nonce or !param.quoted) return error.InvalidDigest;
            seen_nonce = true;
            nonce = param.value;
        } else if (std.ascii.eqlIgnoreCase(param.name, "opaque")) {
            if (seen_opaque or !param.quoted) return error.InvalidDigest;
            seen_opaque = true;
            opaque_value = param.value;
        } else if (std.ascii.eqlIgnoreCase(param.name, "domain")) {
            if (seen_domain or !param.quoted) return error.InvalidDigest;
            seen_domain = true;
            domain = param.value;
        } else if (std.ascii.eqlIgnoreCase(param.name, "algorithm")) {
            if (seen_algorithm or param.quoted) return error.InvalidDigest;
            seen_algorithm = true;
            algorithm = parseAlgorithm(param.value) orelse
                return error.UnsupportedDigestAlgorithm;
        } else if (std.ascii.eqlIgnoreCase(param.name, "qop")) {
            if (seen_qop or !param.quoted) return error.InvalidDigest;
            seen_qop = true;
            qop = try parseQopOffer(param.value);
        } else if (std.ascii.eqlIgnoreCase(param.name, "stale")) {
            if (seen_stale or param.quoted) return error.InvalidDigest;
            seen_stale = true;
            stale = try parseBoolean(param.value);
        } else if (std.ascii.eqlIgnoreCase(param.name, "charset")) {
            if (seen_charset or param.quoted) return error.InvalidDigest;
            seen_charset = true;
            if (!std.ascii.eqlIgnoreCase(param.value, "UTF-8")) {
                return error.InvalidDigest;
            }
            charset_utf8 = true;
        } else if (std.ascii.eqlIgnoreCase(param.name, "userhash")) {
            if (seen_userhash or param.quoted) return error.InvalidDigest;
            seen_userhash = true;
            userhash = try parseBoolean(param.value);
        }
    }
    if (realm == null or realm.?.len == 0 or nonce == null or nonce.?.len == 0) {
        return error.InvalidDigest;
    }
    return .{
        .arena = arena,
        .challenge = .{
            .realm = realm.?,
            .nonce = nonce.?,
            .opaque_value = opaque_value,
            .domain = domain,
            .algorithm = algorithm,
            .qop = qop,
            .stale = stale,
            .charset_utf8 = charset_utf8,
            .userhash = userhash,
        },
    };
}

pub fn parseCredentials(
    allocator: std.mem.Allocator,
    header_value: []const u8,
) (SipError || std.mem.Allocator.Error)!ParsedCredentials {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const arena_allocator = arena.allocator();
    const trimmed = std.mem.trim(u8, header_value, " \t");
    try validateAuthText(trimmed);
    var cursor = try authSchemeEnd(trimmed);

    var username: ?[]const u8 = null;
    var realm: ?[]const u8 = null;
    var nonce: ?[]const u8 = null;
    var uri: ?[]const u8 = null;
    var response: ?[]const u8 = null;
    var algorithm: Algorithm = .md5;
    var qop: ?Qop = null;
    var nonce_count: ?u32 = null;
    var cnonce: ?[]const u8 = null;
    var opaque_value: ?[]const u8 = null;
    var userhash = false;
    var seen_username = false;
    var seen_realm = false;
    var seen_nonce = false;
    var seen_uri = false;
    var seen_response = false;
    var seen_algorithm = false;
    var seen_qop = false;
    var seen_nc = false;
    var seen_cnonce = false;
    var seen_opaque = false;
    var seen_userhash = false;

    while (try nextAuthParam(arena_allocator, trimmed, &cursor)) |param| {
        if (std.ascii.eqlIgnoreCase(param.name, "username")) {
            if (seen_username or !param.quoted) return error.InvalidDigest;
            seen_username = true;
            username = param.value;
        } else if (std.ascii.eqlIgnoreCase(param.name, "username*")) {
            return error.UnsupportedDigestParameter;
        } else if (std.ascii.eqlIgnoreCase(param.name, "realm")) {
            if (seen_realm or !param.quoted) return error.InvalidDigest;
            seen_realm = true;
            realm = param.value;
        } else if (std.ascii.eqlIgnoreCase(param.name, "nonce")) {
            if (seen_nonce or !param.quoted) return error.InvalidDigest;
            seen_nonce = true;
            nonce = param.value;
        } else if (std.ascii.eqlIgnoreCase(param.name, "uri")) {
            if (seen_uri or !param.quoted) return error.InvalidDigest;
            seen_uri = true;
            uri = param.value;
        } else if (std.ascii.eqlIgnoreCase(param.name, "response")) {
            if (seen_response or !param.quoted) return error.InvalidDigest;
            seen_response = true;
            response = param.value;
        } else if (std.ascii.eqlIgnoreCase(param.name, "algorithm")) {
            if (seen_algorithm or param.quoted) return error.InvalidDigest;
            seen_algorithm = true;
            algorithm = parseAlgorithm(param.value) orelse
                return error.UnsupportedDigestAlgorithm;
        } else if (std.ascii.eqlIgnoreCase(param.name, "qop")) {
            if (seen_qop or param.quoted) return error.InvalidDigest;
            seen_qop = true;
            qop = parseSingleQop(param.value) orelse return error.UnsupportedQop;
        } else if (std.ascii.eqlIgnoreCase(param.name, "nc")) {
            if (seen_nc or param.quoted) return error.InvalidDigest;
            seen_nc = true;
            nonce_count = try parseNonceCount(param.value);
        } else if (std.ascii.eqlIgnoreCase(param.name, "cnonce")) {
            if (seen_cnonce or !param.quoted) return error.InvalidDigest;
            seen_cnonce = true;
            cnonce = param.value;
        } else if (std.ascii.eqlIgnoreCase(param.name, "opaque")) {
            if (seen_opaque or !param.quoted) return error.InvalidDigest;
            seen_opaque = true;
            opaque_value = param.value;
        } else if (std.ascii.eqlIgnoreCase(param.name, "userhash")) {
            if (seen_userhash or param.quoted) return error.InvalidDigest;
            seen_userhash = true;
            userhash = try parseBoolean(param.value);
        }
    }
    if (username == null or realm == null or nonce == null or
        uri == null or response == null)
    {
        return error.InvalidDigest;
    }
    if (username.?.len == 0 or realm.?.len == 0 or nonce.?.len == 0 or
        uri.?.len == 0 or cnonce != null and cnonce.?.len == 0)
    {
        return error.InvalidDigest;
    }
    if (qop == null) {
        if (nonce_count != null or cnonce != null) return error.InvalidDigest;
    } else if (nonce_count == null or cnonce == null) {
        return error.InvalidDigest;
    }
    if (algorithm.isSession() and qop == null) return error.UnsupportedQop;
    const expected_hex_length: usize = if (algorithm.isSha256()) 64 else 32;
    if (response.?.len != expected_hex_length or !isHex(response.?)) {
        return error.InvalidDigest;
    }
    return .{
        .arena = arena,
        .credentials = .{
            .username = username.?,
            .realm = realm.?,
            .nonce = nonce.?,
            .uri = uri.?,
            .response = response.?,
            .algorithm = algorithm,
            .qop = qop,
            .nonce_count = nonce_count,
            .cnonce = cnonce,
            .opaque_value = opaque_value,
            .userhash = userhash,
        },
    };
}

pub fn computeResponse(input: ComputeInput) SipError!DigestHex {
    if (!method.isToken(input.method) or input.uri.len == 0) {
        return error.InvalidDigest;
    }
    if (input.algorithm.isSession() and input.qop == null) {
        return error.UnsupportedQop;
    }
    if (input.qop) |_| {
        if (input.cnonce.len == 0 or input.nonce_count == 0) {
            return error.InvalidDigest;
        }
    }
    if (input.algorithm.isSha256()) {
        const hex = try computeWith(std.crypto.hash.sha2.Sha256, input);
        var output: DigestHex = .{};
        output.len = hex.len;
        @memcpy(output.bytes[0..hex.len], &hex);
        return output;
    }
    const hex = try computeWith(std.crypto.hash.Md5, input);
    var output: DigestHex = .{};
    output.len = hex.len;
    @memcpy(output.bytes[0..hex.len], &hex);
    return output;
}

pub fn verifyCredentials(
    credentials: *const Credentials,
    challenge: *const Challenge,
    expected_username: []const u8,
    password: []const u8,
    request_method: []const u8,
    body: []const u8,
) SipError!bool {
    if (!std.mem.eql(u8, credentials.realm, challenge.realm) or
        !std.mem.eql(u8, credentials.nonce, challenge.nonce) or
        credentials.algorithm != challenge.algorithm)
    {
        return false;
    }
    if (!optionalEql(credentials.opaque_value, challenge.opaque_value)) {
        return false;
    }
    if (challenge.qop.offered) {
        const qop = credentials.qop orelse return false;
        if (!challenge.qop.allows(qop)) return false;
    } else if (credentials.qop != null) {
        return false;
    }
    if (challenge.algorithm.isSession() and credentials.qop == null) {
        return false;
    }
    if (challenge.userhash != credentials.userhash) return false;
    uri_mod.validateRequestUri(credentials.uri) catch return false;
    if (!method.isToken(request_method)) return false;

    if (credentials.userhash) {
        const hashed = hashUsername(
            credentials.algorithm,
            expected_username,
            challenge.realm,
        );
        if (!timingSafeHexEqual(hashed.slice(), credentials.username)) {
            return false;
        }
    } else if (!std.mem.eql(u8, credentials.username, expected_username)) {
        return false;
    }

    const computed = try computeResponse(.{
        .username = expected_username,
        .password = password,
        .realm = credentials.realm,
        .nonce = credentials.nonce,
        .uri = credentials.uri,
        .method = request_method,
        .body = body,
        .algorithm = credentials.algorithm,
        .qop = credentials.qop,
        .cnonce = credentials.cnonce orelse "",
        .nonce_count = credentials.nonce_count orelse 1,
    });
    return timingSafeHexEqual(computed.slice(), credentials.response);
}

pub fn renderChallenge(
    allocator: std.mem.Allocator,
    spec: ChallengeSpec,
) (SipError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    if (spec.realm.len == 0 or spec.nonce.len == 0) return error.InvalidDigest;
    try validateAuthText(spec.realm);
    try validateAuthText(spec.nonce);
    if (spec.opaque_value) |value| try validateAuthText(value);
    if (spec.domain) |value| try validateAuthText(value);
    if (!spec.qop.offered or (!spec.qop.auth and !spec.qop.auth_int)) {
        return error.UnsupportedQop;
    }

    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try writer.writeAll("Digest realm=");
    try writeQuoted(writer, spec.realm);
    try writer.writeAll(", nonce=");
    try writeQuoted(writer, spec.nonce);
    try writer.print(", algorithm={s}", .{spec.algorithm.wireName()});
    if (spec.opaque_value) |value| {
        try writer.writeAll(", opaque=");
        try writeQuoted(writer, value);
    }
    if (spec.domain) |value| {
        try writer.writeAll(", domain=");
        try writeQuoted(writer, value);
    }
    try writer.print(", qop=\"{s}\"", .{qopOfferText(spec.qop)});
    if (spec.stale) try writer.writeAll(", stale=true");
    if (spec.charset_utf8) try writer.writeAll(", charset=UTF-8");
    if (spec.userhash) try writer.writeAll(", userhash=true");
    return output.toOwnedSlice();
}

pub fn renderAuthorization(
    allocator: std.mem.Allocator,
    challenge: *const Challenge,
    options: AuthorizationOptions,
) (SipError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    if (!method.isToken(options.method) or options.username.len == 0) {
        return error.InvalidDigest;
    }
    uri_mod.validateRequestUri(options.uri) catch return error.InvalidDigest;
    try validateAuthText(options.username);
    try validateAuthText(options.uri);

    var selected_qop: ?Qop = null;
    var selected_cnonce: []const u8 = "";
    var cnonce_storage: [32]u8 = undefined;
    if (challenge.qop.offered) {
        const chosen = options.qop orelse challenge.qop.preferred() orelse
            return error.UnsupportedQop;
        if (!challenge.qop.allows(chosen)) return error.UnsupportedQop;
        if (options.nonce_count == 0) return error.InvalidNonceCount;
        if (options.cnonce) |cnonce| {
            if (cnonce.len == 0) return error.InvalidDigest;
            try validateAuthText(cnonce);
            selected_cnonce = cnonce;
        } else if (options.random) |random_value| {
            var random = random_value;
            var raw: [16]u8 = undefined;
            random.bytes(&raw);
            cnonce_storage = std.fmt.bytesToHex(raw, .lower);
            selected_cnonce = &cnonce_storage;
        } else {
            return error.InvalidDigest;
        }
        selected_qop = chosen;
    } else {
        if (options.qop != null or options.cnonce != null) {
            return error.UnsupportedQop;
        }
        if (challenge.algorithm.isSession()) return error.UnsupportedQop;
    }

    const computed = try computeResponse(.{
        .username = options.username,
        .password = options.password,
        .realm = challenge.realm,
        .nonce = challenge.nonce,
        .uri = options.uri,
        .method = options.method,
        .body = options.body,
        .algorithm = challenge.algorithm,
        .qop = selected_qop,
        .cnonce = selected_cnonce,
        .nonce_count = options.nonce_count,
    });

    const use_userhash = challenge.userhash and (options.userhash orelse true);
    var username_hex: DigestHex = .{};
    var rendered_username = options.username;
    if (use_userhash) {
        username_hex = hashUsername(
            challenge.algorithm,
            options.username,
            challenge.realm,
        );
        rendered_username = username_hex.slice();
    }

    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try writer.writeAll("Digest username=");
    try writeQuoted(writer, rendered_username);
    try writer.writeAll(", realm=");
    try writeQuoted(writer, challenge.realm);
    try writer.writeAll(", nonce=");
    try writeQuoted(writer, challenge.nonce);
    try writer.writeAll(", uri=");
    try writeQuoted(writer, options.uri);
    try writer.writeAll(", response=");
    try writeQuoted(writer, computed.slice());
    try writer.print(", algorithm={s}", .{challenge.algorithm.wireName()});
    if (challenge.opaque_value) |opaque_value| {
        try writer.writeAll(", opaque=");
        try writeQuoted(writer, opaque_value);
    }
    if (selected_qop) |qop| {
        try writer.print(", qop={s}", .{qop.wireName()});
        try writer.print(", nc={x:0>8}", .{options.nonce_count});
        try writer.writeAll(", cnonce=");
        try writeQuoted(writer, selected_cnonce);
    }
    if (use_userhash) try writer.writeAll(", userhash=true");
    return output.toOwnedSlice();
}

fn computeWith(
    comptime Hash: type,
    input: ComputeInput,
) SipError![Hash.digest_length * 2]u8 {
    var ha1: [Hash.digest_length * 2]u8 = undefined;
    if (input.algorithm.isSession()) {
        const inner = hashParts(Hash, &.{
            input.username,
            ":",
            input.realm,
            ":",
            input.password,
        });
        ha1 = hashParts(Hash, &.{
            inner[0..],
            ":",
            input.nonce,
            ":",
            input.cnonce,
        });
    } else {
        ha1 = hashParts(Hash, &.{
            input.username,
            ":",
            input.realm,
            ":",
            input.password,
        });
    }

    var ha2: [Hash.digest_length * 2]u8 = undefined;
    if (input.qop == .auth_int) {
        const entity = hashParts(Hash, &.{input.body});
        ha2 = hashParts(Hash, &.{
            input.method,
            ":",
            input.uri,
            ":",
            entity[0..],
        });
    } else {
        ha2 = hashParts(Hash, &.{ input.method, ":", input.uri });
    }

    if (input.qop) |qop| {
        const nc_hex = formatNonceCount(input.nonce_count);
        return hashParts(Hash, &.{
            ha1[0..],
            ":",
            input.nonce,
            ":",
            nc_hex[0..],
            ":",
            input.cnonce,
            ":",
            qop.wireName(),
            ":",
            ha2[0..],
        });
    }
    return hashParts(Hash, &.{
        ha1[0..],
        ":",
        input.nonce,
        ":",
        ha2[0..],
    });
}

fn hashParts(
    comptime Hash: type,
    parts: []const []const u8,
) [Hash.digest_length * 2]u8 {
    var hasher = Hash.init(.{});
    for (parts) |part| hasher.update(part);
    var digest: [Hash.digest_length]u8 = undefined;
    hasher.final(&digest);
    return std.fmt.bytesToHex(digest, .lower);
}

fn hashUsername(
    algorithm: Algorithm,
    username: []const u8,
    realm: []const u8,
) DigestHex {
    var output: DigestHex = .{};
    if (algorithm.isSha256()) {
        const hex = hashParts(std.crypto.hash.sha2.Sha256, &.{
            username,
            ":",
            realm,
        });
        output.len = hex.len;
        @memcpy(output.bytes[0..hex.len], &hex);
    } else {
        const hex = hashParts(std.crypto.hash.Md5, &.{ username, ":", realm });
        output.len = hex.len;
        @memcpy(output.bytes[0..hex.len], &hex);
    }
    return output;
}

fn parseAlgorithm(text: []const u8) ?Algorithm {
    if (std.ascii.eqlIgnoreCase(text, "MD5")) return .md5;
    if (std.ascii.eqlIgnoreCase(text, "MD5-sess")) return .md5_sess;
    if (std.ascii.eqlIgnoreCase(text, "SHA-256")) return .sha256;
    if (std.ascii.eqlIgnoreCase(text, "SHA-256-sess")) return .sha256_sess;
    return null;
}

fn parseSingleQop(text: []const u8) ?Qop {
    if (std.ascii.eqlIgnoreCase(text, "auth")) return .auth;
    if (std.ascii.eqlIgnoreCase(text, "auth-int")) return .auth_int;
    return null;
}

fn parseQopOffer(text: []const u8) SipError!QopOffer {
    var offer: QopOffer = .{ .offered = true };
    var tokens = std.mem.splitScalar(u8, text, ',');
    var count: usize = 0;
    while (tokens.next()) |raw_token| {
        const token = std.mem.trim(u8, raw_token, " \t");
        if (token.len == 0) return error.InvalidDigest;
        count += 1;
        if (std.ascii.eqlIgnoreCase(token, "auth")) {
            offer.auth = true;
        } else if (std.ascii.eqlIgnoreCase(token, "auth-int")) {
            offer.auth_int = true;
        }
    }
    if (count == 0) return error.InvalidDigest;
    return offer;
}

fn qopOfferText(offer: QopOffer) []const u8 {
    if (offer.auth and offer.auth_int) return "auth, auth-int";
    if (offer.auth) return "auth";
    return "auth-int";
}

fn parseBoolean(text: []const u8) SipError!bool {
    if (std.ascii.eqlIgnoreCase(text, "true")) return true;
    if (std.ascii.eqlIgnoreCase(text, "false")) return false;
    return error.InvalidDigest;
}

fn parseNonceCount(text: []const u8) SipError!u32 {
    if (text.len != 8 or !isHex(text)) return error.InvalidNonceCount;
    const value = std.fmt.parseInt(u32, text, 16) catch
        return error.InvalidNonceCount;
    if (value == 0) return error.InvalidNonceCount;
    return value;
}

fn formatNonceCount(value: u32) [8]u8 {
    const digits = "0123456789abcdef";
    var output: [8]u8 = undefined;
    for (0..8) |index| {
        const shift: u5 = @intCast(28 - index * 4);
        output[index] = digits[(value >> shift) & 0x0f];
    }
    return output;
}

const AuthParam = struct {
    name: []const u8,
    value: []const u8,
    quoted: bool,
};

fn authSchemeEnd(header_value: []const u8) SipError!usize {
    var end: usize = 0;
    while (end < header_value.len and header_value[end] != ' ' and
        header_value[end] != '\t')
    {
        end += 1;
    }
    if (!std.ascii.eqlIgnoreCase(header_value[0..end], "Digest")) {
        return error.UnsupportedAuthScheme;
    }
    while (end < header_value.len and
        (header_value[end] == ' ' or header_value[end] == '\t'))
    {
        end += 1;
    }
    if (end >= header_value.len) return error.InvalidDigest;
    return end;
}

fn nextAuthParam(
    allocator: std.mem.Allocator,
    text: []const u8,
    cursor: *usize,
) (SipError || std.mem.Allocator.Error)!?AuthParam {
    skipWhitespace(text, cursor);
    if (cursor.* >= text.len) return null;
    if (text[cursor.*] == ',' or text[cursor.*] == '=') return error.InvalidDigest;
    const name_start = cursor.*;
    while (cursor.* < text.len) : (cursor.* += 1) {
        const character = text[cursor.*];
        if (character == '=' or character == ' ' or character == '\t') break;
        if (character == ',') return error.InvalidDigest;
    }
    const name = text[name_start..cursor.*];
    if (!method.isToken(name)) return error.InvalidDigest;
    skipWhitespace(text, cursor);
    if (cursor.* >= text.len or text[cursor.*] != '=') return error.InvalidDigest;
    cursor.* += 1;
    skipWhitespace(text, cursor);
    if (cursor.* >= text.len) return error.InvalidDigest;

    var value: []const u8 = undefined;
    var quoted = false;
    if (text[cursor.*] == '"') {
        quoted = true;
        value = try parseQuotedValue(allocator, text, cursor);
    } else {
        const value_start = cursor.*;
        while (cursor.* < text.len) : (cursor.* += 1) {
            const character = text[cursor.*];
            if (character == ',' or character == ' ' or character == '\t') break;
        }
        value = text[value_start..cursor.*];
        if (!method.isToken(value)) return error.InvalidDigest;
    }
    skipWhitespace(text, cursor);
    if (cursor.* < text.len) {
        if (text[cursor.*] != ',') return error.InvalidDigest;
        cursor.* += 1;
        skipWhitespace(text, cursor);
        if (cursor.* >= text.len) return error.InvalidDigest;
    }
    return .{ .name = name, .value = value, .quoted = quoted };
}

fn parseQuotedValue(
    allocator: std.mem.Allocator,
    text: []const u8,
    cursor: *usize,
) (SipError || std.mem.Allocator.Error)![]const u8 {
    if (text[cursor.*] != '"') return error.InvalidDigest;
    cursor.* += 1;
    const content_start = cursor.*;
    var scan = cursor.*;
    var output_len: usize = 0;
    while (scan < text.len) {
        const character = text[scan];
        if (character == '\\') {
            if (scan + 1 >= text.len) return error.InvalidDigest;
            const escaped = text[scan + 1];
            if (escaped == '\r' or escaped == '\n') return error.InvalidDigest;
            scan += 2;
            output_len += 1;
            continue;
        }
        if (character == '"') break;
        scan += 1;
        output_len += 1;
    }
    if (scan >= text.len or text[scan] != '"') return error.InvalidDigest;
    const output = try allocator.alloc(u8, output_len);
    var source = content_start;
    var destination: usize = 0;
    while (source < scan) {
        if (text[source] == '\\') source += 1;
        output[destination] = text[source];
        source += 1;
        destination += 1;
    }
    cursor.* = scan + 1;
    return output;
}

fn skipWhitespace(text: []const u8, cursor: *usize) void {
    while (cursor.* < text.len and
        (text[cursor.*] == ' ' or text[cursor.*] == '\t'))
    {
        cursor.* += 1;
    }
}

fn validateAuthText(text: []const u8) SipError!void {
    for (text) |character| {
        if (character < 0x20 or character == 0x7f) return error.InvalidDigest;
    }
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidDigest;
}

fn writeQuoted(writer: *std.Io.Writer, value: []const u8) error{WriteFailed}!void {
    try writer.writeByte('"');
    for (value) |character| {
        if (character == '"' or character == '\\') try writer.writeByte('\\');
        try writer.writeByte(character);
    }
    try writer.writeByte('"');
}

fn isHex(text: []const u8) bool {
    for (text) |character| {
        if (!std.ascii.isHex(character)) return false;
    }
    return true;
}

fn timingSafeHexEqual(expected: []const u8, actual: []const u8) bool {
    if (expected.len != actual.len) return false;
    var difference: u8 = 0;
    for (expected, actual) |left, right| {
        difference |= left ^ std.ascii.toLower(right);
    }
    return difference == 0;
}

fn optionalEql(left: ?[]const u8, right: ?[]const u8) bool {
    if (left == null or right == null) return left == null and right == null;
    return std.mem.eql(u8, left.?, right.?);
}

test "Digest computes RFC 7616 MD5 and SHA-256 examples" {
    const md5 = try computeResponse(.{
        .username = "Mufasa",
        .password = "Circle of Life",
        .realm = "http-auth@example.org",
        .nonce = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v",
        .uri = "/dir/index.html",
        .method = "GET",
        .algorithm = .md5,
        .qop = .auth,
        .cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
        .nonce_count = 1,
    });
    try std.testing.expectEqualStrings(
        "8ca523f5e9506fed4657c9700eebdbec",
        md5.slice(),
    );

    const sha256 = try computeResponse(.{
        .username = "Mufasa",
        .password = "Circle of Life",
        .realm = "http-auth@example.org",
        .nonce = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v",
        .uri = "/dir/index.html",
        .method = "GET",
        .algorithm = .sha256,
        .qop = .auth,
        .cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
        .nonce_count = 1,
    });
    try std.testing.expectEqualStrings(
        "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1",
        sha256.slice(),
    );
}

test "Digest parses challenges, credentials and renders a round trip" {
    const allocator = std.testing.allocator;
    var parsed_challenge = try parseChallenge(
        allocator,
        "Digest realm=\"example.com\", nonce=\"abc123\", " ++
            "algorithm=SHA-256, qop=\"auth, auth-int\", " ++
            "opaque=\"opaque-value\", stale=FALSE",
    );
    defer parsed_challenge.deinit();
    const challenge = &parsed_challenge.challenge;
    try std.testing.expectEqualStrings("example.com", challenge.realm);
    try std.testing.expectEqualStrings("abc123", challenge.nonce);
    try std.testing.expectEqual(Algorithm.sha256, challenge.algorithm);
    try std.testing.expect(challenge.qop.auth and challenge.qop.auth_int);

    const auth_header = try renderAuthorization(allocator, challenge, .{
        .username = "alice",
        .password = "secret",
        .method = "REGISTER",
        .uri = "sip:registrar.example.com",
        .nonce_count = 1,
        .cnonce = "client-nonce",
    });
    defer allocator.free(auth_header);
    var parsed_credentials = try parseCredentials(allocator, auth_header);
    defer parsed_credentials.deinit();
    const credentials = &parsed_credentials.credentials;
    try std.testing.expectEqualStrings("alice", credentials.username);
    try std.testing.expectEqual(Algorithm.sha256, credentials.algorithm);
    try std.testing.expectEqual(Qop.auth, credentials.qop.?);
    try std.testing.expectEqual(@as(u32, 1), credentials.nonce_count.?);
    try std.testing.expect(try verifyCredentials(
        credentials,
        challenge,
        "alice",
        "secret",
        "REGISTER",
        "",
    ));
    try std.testing.expect(!try verifyCredentials(
        credentials,
        challenge,
        "alice",
        "wrong",
        "REGISTER",
        "",
    ));
}

test "Digest supports auth-int and verifies body tampering" {
    const allocator = std.testing.allocator;
    const vector = try computeResponse(.{
        .username = "bob",
        .password = "secret",
        .realm = "example.com",
        .nonce = "nonce-1",
        .uri = "sip:bob@example.com",
        .method = "MESSAGE",
        .body = "hello",
        .algorithm = .sha256,
        .qop = .auth_int,
        .cnonce = "cnonce-1",
        .nonce_count = 1,
    });
    try std.testing.expectEqualStrings(
        "731e69578f008edf48ecd60faf3248c3b5b1689fcd779dd1b617da6cb0403ea2",
        vector.slice(),
    );

    var challenge = Challenge{
        .realm = "example.com",
        .nonce = "nonce-1",
        .algorithm = .sha256,
        .qop = .{ .offered = true, .auth = true, .auth_int = true },
    };
    const auth = try renderAuthorization(allocator, &challenge, .{
        .username = "bob",
        .password = "secret",
        .method = "MESSAGE",
        .uri = "sip:bob@example.com",
        .body = "hello",
        .qop = .auth_int,
        .cnonce = "cnonce-1",
    });
    defer allocator.free(auth);
    var parsed = try parseCredentials(allocator, auth);
    defer parsed.deinit();
    try std.testing.expect(try verifyCredentials(
        &parsed.credentials,
        &challenge,
        "bob",
        "secret",
        "MESSAGE",
        "hello",
    ));
    try std.testing.expect(!try verifyCredentials(
        &parsed.credentials,
        &challenge,
        "bob",
        "secret",
        "MESSAGE",
        "tampered",
    ));
}

test "Digest supports MD5-sess, userhash and random cnonce" {
    const allocator = std.testing.allocator;
    const sess_vector = try computeResponse(.{
        .username = "carol",
        .password = "secret",
        .realm = "example.com",
        .nonce = "nonce-2",
        .uri = "sip:registrar.example.com",
        .method = "REGISTER",
        .algorithm = .md5_sess,
        .qop = .auth,
        .cnonce = "cnonce-sess",
        .nonce_count = 1,
    });
    try std.testing.expectEqualStrings(
        "7ada28a1c939a1f3d61054ba558c8fbf",
        sess_vector.slice(),
    );
    const username_hash = hashUsername(.md5_sess, "carol", "example.com");
    try std.testing.expectEqualStrings(
        "8920de57dc48dde525963299036a4a0f",
        username_hash.slice(),
    );

    var challenge = Challenge{
        .realm = "example.com",
        .nonce = "nonce-2",
        .algorithm = .md5_sess,
        .qop = .{ .offered = true, .auth = true },
        .userhash = true,
    };
    var prng = std.Random.DefaultPrng.init(0x534950);
    const auth = try renderAuthorization(allocator, &challenge, .{
        .username = "carol",
        .password = "secret",
        .method = "REGISTER",
        .uri = "sip:registrar.example.com",
        .random = prng.random(),
    });
    defer allocator.free(auth);
    var parsed = try parseCredentials(allocator, auth);
    defer parsed.deinit();
    try std.testing.expect(parsed.credentials.userhash);
    try std.testing.expect(!std.mem.eql(u8, "carol", parsed.credentials.username));
    try std.testing.expect(try verifyCredentials(
        &parsed.credentials,
        &challenge,
        "carol",
        "secret",
        "REGISTER",
        "",
    ));
}

test "Digest challenge rendering round-trips escaped quoted values" {
    const allocator = std.testing.allocator;
    const challenge_value = try renderChallenge(allocator, .{
        .realm = "realm \"quoted\"",
        .nonce = "nonce\\value",
        .opaque_value = "opaque",
        .domain = "sip:example.com",
        .algorithm = .sha256,
        .qop = .{ .offered = true, .auth = true, .auth_int = true },
        .stale = true,
        .charset_utf8 = true,
        .userhash = true,
    });
    defer allocator.free(challenge_value);
    var parsed = try parseChallenge(allocator, challenge_value);
    defer parsed.deinit();
    try std.testing.expectEqualStrings("realm \"quoted\"", parsed.challenge.realm);
    try std.testing.expectEqualStrings("nonce\\value", parsed.challenge.nonce);
    try std.testing.expectEqualStrings("opaque", parsed.challenge.opaque_value.?);
    try std.testing.expectEqualStrings("sip:example.com", parsed.challenge.domain.?);
    try std.testing.expect(parsed.challenge.stale);
    try std.testing.expect(parsed.challenge.charset_utf8);
    try std.testing.expect(parsed.challenge.userhash);
    try std.testing.expect(parsed.challenge.qop.auth and parsed.challenge.qop.auth_int);
}

test "Digest rejects Basic, missing parameters and malformed nonce counts" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        error.UnsupportedAuthScheme,
        parseChallenge(allocator, "Basic realm=\"example.com\""),
    );
    try std.testing.expectError(
        error.InvalidDigest,
        parseChallenge(allocator, "Digest realm=\"example.com\""),
    );
    try std.testing.expectError(
        error.UnsupportedDigestAlgorithm,
        parseChallenge(
            allocator,
            "Digest realm=\"x\", nonce=\"y\", algorithm=SHA-512-256",
        ),
    );
    try std.testing.expectError(
        error.InvalidNonceCount,
        parseCredentials(
            allocator,
            "Digest username=\"a\", realm=\"x\", nonce=\"y\", " ++
                "uri=\"sip:a@x\", response=\"" ++
                "00000000000000000000000000000000\", qop=auth, " ++
                "nc=0000000, cnonce=\"z\"",
        ),
    );
    try std.testing.expectError(
        error.InvalidDigest,
        parseCredentials(
            allocator,
            "Digest username=\"a\", realm=\"x\", nonce=\"y\", " ++
                "uri=\"sip:a@x\", response=\"" ++
                "00000000000000000000000000000000\", cnonce=\"z\"",
        ),
    );
}
