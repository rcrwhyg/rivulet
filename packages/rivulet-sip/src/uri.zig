const std = @import("std");
const errors = @import("errors.zig");
const SipError = errors.SipError;

pub const Scheme = enum {
    sip,
    sips,
};

pub const Uri = struct {
    raw: []const u8,
    scheme: Scheme,
    user: ?[]const u8,
    password: ?[]const u8,
    host: []const u8,
    ipv6: bool,
    port: ?u16,
    parameters: []const u8,
    headers: []const u8,
};

pub fn parse(raw: []const u8) SipError!Uri {
    if (raw.len == 0) return error.InvalidUri;
    var scheme: Scheme = undefined;
    var rest: []const u8 = undefined;
    if (hasScheme(raw, "sip:")) {
        scheme = .sip;
        rest = raw[4..];
    } else if (hasScheme(raw, "sips:")) {
        scheme = .sips;
        rest = raw[5..];
    } else {
        return error.UnsupportedScheme;
    }
    if (rest.len == 0) return error.InvalidUri;
    try validateUriCharacters(rest);

    var authority_and_tail = rest;
    var user: ?[]const u8 = null;
    var password: ?[]const u8 = null;
    if (std.mem.indexOfScalar(u8, rest, '@')) |at| {
        if (at == 0) return error.InvalidUri;
        const userinfo = rest[0..at];
        if (std.mem.indexOfScalar(u8, userinfo, ':')) |colon| {
            user = userinfo[0..colon];
            password = userinfo[colon + 1 ..];
        } else {
            user = userinfo;
        }
        if (user.?.len == 0) return error.InvalidUri;
        authority_and_tail = rest[at + 1 ..];
    }

    const authority_end = firstOf(authority_and_tail, ";?") orelse
        authority_and_tail.len;
    const authority = authority_and_tail[0..authority_end];
    const tail = authority_and_tail[authority_end..];
    if (authority.len == 0) return error.InvalidUri;

    var host: []const u8 = undefined;
    var ipv6 = false;
    var port: ?u16 = null;
    if (authority[0] == '[') {
        const close = std.mem.indexOfScalar(u8, authority, ']') orelse
            return error.InvalidUri;
        host = authority[1..close];
        if (host.len == 0) return error.InvalidUri;
        _ = std.Io.net.Ip6Address.parse(host, 0) catch return error.InvalidUri;
        ipv6 = true;
        const suffix = authority[close + 1 ..];
        if (suffix.len != 0) {
            if (suffix[0] != ':') return error.InvalidUri;
            port = try parsePort(suffix[1..]);
        }
    } else {
        const colon = std.mem.lastIndexOfScalar(u8, authority, ':');
        const host_part = if (colon) |index| authority[0..index] else authority;
        if (colon) |index| port = try parsePort(authority[index + 1 ..]);
        if (host_part.len == 0) return error.InvalidUri;
        try validateHost(host_part);
        host = host_part;
    }

    var parameters = tail;
    var headers: []const u8 = "";
    if (std.mem.indexOfScalar(u8, tail, '?')) |question| {
        parameters = tail[0..question];
        headers = tail[question..];
    }
    if (parameters.len != 0 and parameters[0] != ';') return error.InvalidUri;
    if (headers.len != 0 and headers[0] != '?') return error.InvalidUri;

    return .{
        .raw = raw,
        .scheme = scheme,
        .user = user,
        .password = password,
        .host = host,
        .ipv6 = ipv6,
        .port = port,
        .parameters = parameters,
        .headers = headers,
    };
}

pub fn validateRequestUri(text: []const u8) SipError!void {
    if (text.len == 0) return error.InvalidRequestUri;
    if (std.mem.eql(u8, text, "*")) return;
    if (hasScheme(text, "sip:") or hasScheme(text, "sips:")) {
        _ = parse(text) catch return error.InvalidRequestUri;
        return;
    }
    try validateAbsoluteUri(text);
}

pub fn isRfc3261Branch(branch: []const u8) bool {
    return std.mem.startsWith(u8, branch, "z9hG4bK") and branch.len > 7;
}

fn validateAbsoluteUri(text: []const u8) SipError!void {
    const colon = std.mem.indexOfScalar(u8, text, ':') orelse
        return error.InvalidRequestUri;
    const scheme = text[0..colon];
    if (scheme.len == 0 or !std.ascii.isAlphabetic(scheme[0])) {
        return error.InvalidRequestUri;
    }
    for (scheme[1..]) |character| {
        if (!std.ascii.isAlphanumeric(character) and
            character != '+' and character != '-' and character != '.')
        {
            return error.InvalidRequestUri;
        }
    }
    if (colon + 1 >= text.len) return error.InvalidRequestUri;
    validateUriCharacters(text[colon + 1 ..]) catch return error.InvalidRequestUri;
}

fn hasScheme(text: []const u8, prefix: []const u8) bool {
    return text.len >= prefix.len and std.ascii.eqlIgnoreCase(text[0..prefix.len], prefix);
}

fn firstOf(text: []const u8, needles: []const u8) ?usize {
    for (text, 0..) |character, index| {
        if (std.mem.indexOfScalar(u8, needles, character) != null) return index;
    }
    return null;
}

fn parsePort(text: []const u8) SipError!u16 {
    if (text.len == 0 or text.len > 5) return error.InvalidPort;
    for (text) |character| {
        if (!std.ascii.isDigit(character)) return error.InvalidPort;
    }
    const port = std.fmt.parseInt(u16, text, 10) catch return error.InvalidPort;
    if (port == 0) return error.InvalidPort;
    return port;
}

fn validateHost(host: []const u8) SipError!void {
    if (host.len > 255) return error.InvalidUri;
    // GB/T 28181 uses a 10-digit numeric SIP domain identifier. Accept it as
    // an explicit compatibility extension without changing RFC hostnames.
    if (isGb28181Domain(host)) return;
    if (isIpv4Candidate(host)) {
        _ = std.Io.net.Ip4Address.parse(host, 0) catch return error.InvalidUri;
        return;
    }
    var label_start: usize = 0;
    var label_count: usize = 0;
    var last_label_start: usize = 0;
    while (label_start < host.len) {
        const dot = std.mem.indexOfScalarPos(u8, host, label_start, '.');
        const label_end = dot orelse host.len;
        const label = host[label_start..label_end];
        if (label.len != 0) {
            if (label.len > 63) return error.InvalidUri;
            if (!std.ascii.isAlphanumeric(label[0]) or
                !std.ascii.isAlphanumeric(label[label.len - 1]))
            {
                return error.InvalidUri;
            }
            for (label) |character| {
                if (!std.ascii.isAlphanumeric(character) and character != '-') {
                    return error.InvalidUri;
                }
            }
            label_count += 1;
            last_label_start = label_start;
        } else if (dot == null or dot.? + 1 != host.len) {
            return error.InvalidUri;
        }
        label_start = label_end + 1;
    }
    if (label_count == 0 or !std.ascii.isAlphabetic(host[last_label_start])) {
        return error.InvalidUri;
    }
}

fn isGb28181Domain(host: []const u8) bool {
    if (host.len != 10) return false;
    for (host) |character| {
        if (!std.ascii.isDigit(character)) return false;
    }
    return true;
}

fn isIpv4Candidate(host: []const u8) bool {
    if (std.mem.indexOfScalar(u8, host, '.') == null) return false;
    for (host) |character| {
        if (!std.ascii.isDigit(character) and character != '.') return false;
    }
    return true;
}

fn validateUriCharacters(text: []const u8) SipError!void {
    var index: usize = 0;
    while (index < text.len) : (index += 1) {
        const character = text[index];
        if (std.ascii.isAlphanumeric(character)) continue;
        switch (character) {
            '-',
            '.',
            '_',
            '~',
            '!',
            '*',
            '\'',
            '(',
            ')',
            ';',
            '/',
            '?',
            ':',
            '@',
            '&',
            '=',
            '+',
            '$',
            ',',
            '[',
            ']',
            => {},
            '%' => {
                if (index + 2 >= text.len or
                    !std.ascii.isHex(text[index + 1]) or
                    !std.ascii.isHex(text[index + 2]))
                {
                    return error.InvalidUri;
                }
                index += 2;
            },
            else => return error.InvalidUri,
        }
    }
}

test "SIP URI parses user, password, IPv4, port, parameters and headers" {
    const parsed = try parse("sip:alice:secret@192.0.2.10:5060;transport=tcp?subject=hi");
    try std.testing.expectEqual(Scheme.sip, parsed.scheme);
    try std.testing.expectEqualStrings("alice", parsed.user.?);
    try std.testing.expectEqualStrings("secret", parsed.password.?);
    try std.testing.expectEqualStrings("192.0.2.10", parsed.host);
    try std.testing.expect(!parsed.ipv6);
    try std.testing.expectEqual(@as(u16, 5060), parsed.port.?);
    try std.testing.expectEqualStrings(";transport=tcp", parsed.parameters);
    try std.testing.expectEqualStrings("?subject=hi", parsed.headers);
}

test "SIP URI accepts SIPS domain and IPv6 literals" {
    const secure = try parse("SIPS:alice@example.com");
    try std.testing.expectEqual(Scheme.sips, secure.scheme);
    try std.testing.expectEqualStrings("example.com", secure.host);
    try std.testing.expect(secure.port == null);

    const ipv6 = try parse("sip:bob@[2001:db8::1]:5070;transport=tcp");
    try std.testing.expect(ipv6.ipv6);
    try std.testing.expectEqualStrings("2001:db8::1", ipv6.host);
    try std.testing.expectEqual(@as(u16, 5070), ipv6.port.?);
}

test "SIP URI accepts GB28181 numeric domain identifiers" {
    const gb = try parse(
        "sip:34020000001320000001@3402000000",
    );
    try std.testing.expectEqual(Scheme.sip, gb.scheme);
    try std.testing.expectEqualStrings("34020000001320000001", gb.user.?);
    try std.testing.expectEqualStrings("3402000000", gb.host);
    try std.testing.expectError(
        error.InvalidUri,
        parse("sip:34020000001320000001@34020000001"),
    );
}

test "SIP URI rejects malformed and unsafe forms" {
    try std.testing.expectError(error.UnsupportedScheme, parse("http://example.com"));
    try std.testing.expectError(error.InvalidUri, parse("sip:@example.com"));
    try std.testing.expectError(error.InvalidPort, parse("sip:alice@example.com:0"));
    try std.testing.expectError(error.InvalidUri, parse("sip:alice@999.1.1.1"));
    try std.testing.expectError(error.InvalidUri, parse("sip:alice@[2001:db8::1"));
    try std.testing.expectError(error.InvalidUri, parse("sip:alice@example.com/%zz"));
    try std.testing.expectError(error.InvalidUri, parse("sip:alice@exa mple.com"));
}

test "request URI validation accepts SIP, general URIs and OPTIONS asterisk" {
    try validateRequestUri("sip:alice@example.com");
    try validateRequestUri("sips:alice@example.com");
    try validateRequestUri("tel:+15551234567");
    try validateRequestUri("*");
    try std.testing.expectError(
        error.InvalidRequestUri,
        validateRequestUri("sip:alice@example.com extra"),
    );
    try std.testing.expectError(
        error.InvalidRequestUri,
        validateRequestUri("not-a-uri"),
    );
}
