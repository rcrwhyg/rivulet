const std = @import("std");
const errors = @import("errors.zig");
const method = @import("method.zig");

const SipError = errors.SipError;

const KnownHeader = struct {
    name: []const u8,
    compact: ?u8 = null,
};

const known_headers = [_]KnownHeader{
    .{ .name = "Accept" },
    .{ .name = "Accept-Encoding" },
    .{ .name = "Accept-Language" },
    .{ .name = "Alert-Info" },
    .{ .name = "Allow" },
    .{ .name = "Allow-Events" },
    .{ .name = "Authentication-Info" },
    .{ .name = "Authorization" },
    .{ .name = "Call-ID", .compact = 'i' },
    .{ .name = "Call-Info" },
    .{ .name = "Contact", .compact = 'm' },
    .{ .name = "Content-Disposition" },
    .{ .name = "Content-Encoding", .compact = 'e' },
    .{ .name = "Content-Language" },
    .{ .name = "Content-Length", .compact = 'l' },
    .{ .name = "Content-Type", .compact = 'c' },
    .{ .name = "CSeq" },
    .{ .name = "Date" },
    .{ .name = "Error-Info" },
    .{ .name = "Event" },
    .{ .name = "Expires" },
    .{ .name = "From", .compact = 'f' },
    .{ .name = "In-Reply-To" },
    .{ .name = "Max-Forwards" },
    .{ .name = "Min-Expires" },
    .{ .name = "MIME-Version" },
    .{ .name = "Organization" },
    .{ .name = "P-Asserted-Identity" },
    .{ .name = "Path" },
    .{ .name = "Priority" },
    .{ .name = "Proxy-Authenticate" },
    .{ .name = "Proxy-Authorization" },
    .{ .name = "Proxy-Require" },
    .{ .name = "Record-Route" },
    .{ .name = "Refer-To" },
    .{ .name = "Referred-By" },
    .{ .name = "Reply-To" },
    .{ .name = "Require" },
    .{ .name = "Retry-After" },
    .{ .name = "Route" },
    .{ .name = "Server" },
    .{ .name = "Service-Route" },
    .{ .name = "Subject", .compact = 's' },
    .{ .name = "Subscription-State" },
    .{ .name = "Supported", .compact = 'k' },
    .{ .name = "Timestamp" },
    .{ .name = "To", .compact = 't' },
    .{ .name = "Unsupported" },
    .{ .name = "User-Agent" },
    .{ .name = "Via", .compact = 'v' },
    .{ .name = "Warning" },
    .{ .name = "WWW-Authenticate" },
};

pub const CSeq = struct {
    sequence: u32,
    method: []const u8,
};

/// Returns the canonical long form for known headers and compact forms.
/// Unknown extension header names are returned unchanged after token checks.
pub fn canonicalName(raw_name: []const u8) SipError![]const u8 {
    if (!method.isToken(raw_name)) return error.InvalidHeaderName;
    if (raw_name.len == 1) {
        const compact = std.ascii.toLower(raw_name[0]);
        for (known_headers) |known| {
            if (known.compact) |candidate| {
                if (candidate == compact) return known.name;
            }
        }
    }
    for (known_headers) |known| {
        if (std.ascii.eqlIgnoreCase(raw_name, known.name)) return known.name;
    }
    return raw_name;
}

pub fn headerNameEql(left: []const u8, right: []const u8) bool {
    return std.ascii.eqlIgnoreCase(left, right);
}

pub fn parseCSeq(value: []const u8) SipError!CSeq {
    var tokens = std.mem.tokenizeAny(u8, value, " \t");
    const sequence_text = tokens.next() orelse return error.InvalidCSeq;
    const method_text = tokens.next() orelse return error.InvalidCSeq;
    if (tokens.next() != null) return error.InvalidCSeq;
    if (!decimalDigits(sequence_text)) return error.InvalidCSeq;
    const sequence = std.fmt.parseInt(u32, sequence_text, 10) catch
        return error.InvalidCSeq;
    if (sequence > 0x7fff_ffff) return error.InvalidCSeq;
    if (!method.isToken(method_text)) return error.InvalidCSeq;
    return .{ .sequence = sequence, .method = method_text };
}

pub fn parseMaxForwards(value: []const u8) SipError!u8 {
    const trimmed = std.mem.trim(u8, value, " \t");
    if (!decimalDigits(trimmed)) return error.InvalidMaxForwards;
    return std.fmt.parseInt(u8, trimmed, 10) catch
        return error.InvalidMaxForwards;
}

pub fn extractViaBranch(via_value: []const u8) SipError![]const u8 {
    const value = std.mem.trim(u8, via_value, " \t");
    if (value.len < 9 or !std.ascii.eqlIgnoreCase(value[0..8], "SIP/2.0/")) {
        return error.InvalidVia;
    }
    var cursor: usize = 8;
    while (cursor < value.len and value[cursor] != ' ' and value[cursor] != '\t') {
        cursor += 1;
    }
    const transport = value[8..cursor];
    if (!method.isToken(transport)) return error.InvalidVia;
    while (cursor < value.len and (value[cursor] == ' ' or value[cursor] == '\t')) {
        cursor += 1;
    }
    if (cursor >= value.len) return error.InvalidVia;
    const sent_by_end = firstViaDelimiter(value, cursor) orelse value.len;
    const sent_by = std.mem.trim(u8, value[cursor..sent_by_end], " \t");
    if (sent_by.len == 0) return error.InvalidVia;
    const branch = findParameter(value, "branch") orelse
        return error.MissingViaBranch;
    if (!method.isToken(branch)) return error.InvalidVia;
    return branch;
}

pub fn extractTag(value: []const u8) SipError!?[]const u8 {
    const tag = findParameter(value, "tag") orelse return null;
    if (!method.isToken(tag)) return error.InvalidHeaderValue;
    return tag;
}

/// Finds a semicolon-delimited parameter outside quoted strings and angle
/// brackets. Quoted values are returned without surrounding quotes, without
/// unescaping; callers that need unescaping must parse the quoted string.
pub fn findParameter(value: []const u8, wanted_name: []const u8) ?[]const u8 {
    var index: usize = 0;
    var in_quotes = false;
    var in_angle = false;
    while (index < value.len) : (index += 1) {
        const character = value[index];
        if (in_quotes) {
            if (character == '\\' and index + 1 < value.len) {
                index += 1;
            } else if (character == '"') {
                in_quotes = false;
            }
            continue;
        }
        if (character == '"') {
            in_quotes = true;
            continue;
        }
        if (character == '<') {
            in_angle = true;
            continue;
        }
        if (character == '>') {
            in_angle = false;
            continue;
        }
        if (in_angle or character != ';') continue;

        const segment_start = index + 1;
        var segment_end = segment_start;
        var segment_quoted = false;
        while (segment_end < value.len) : (segment_end += 1) {
            const candidate = value[segment_end];
            if (segment_quoted) {
                if (candidate == '\\' and segment_end + 1 < value.len) {
                    segment_end += 1;
                } else if (candidate == '"') {
                    segment_quoted = false;
                }
                continue;
            }
            if (candidate == '"') {
                segment_quoted = true;
            } else if (candidate == ';') {
                break;
            }
        }
        const segment = std.mem.trim(u8, value[segment_start..segment_end], " \t");
        const equals = std.mem.indexOfScalar(u8, segment, '=');
        const name = std.mem.trim(
            u8,
            segment[0 .. equals orelse segment.len],
            " \t",
        );
        if (std.ascii.eqlIgnoreCase(name, wanted_name)) {
            const equals_index = equals orelse return "";
            const raw = std.mem.trim(u8, segment[equals_index + 1 ..], " \t");
            if (raw.len >= 2 and raw[0] == '"' and raw[raw.len - 1] == '"') {
                return raw[1 .. raw.len - 1];
            }
            return raw;
        }
        index = segment_end - 1;
    }
    return null;
}

fn decimalDigits(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |character| {
        if (!std.ascii.isDigit(character)) return false;
    }
    return true;
}

fn firstViaDelimiter(text: []const u8, start: usize) ?usize {
    var cursor = start;
    while (cursor < text.len) : (cursor += 1) {
        switch (text[cursor]) {
            ';', ' ', '\t' => return cursor,
            else => {},
        }
    }
    return null;
}

test "SIP header names canonicalize compact and case-insensitive forms" {
    try std.testing.expectEqualStrings("Call-ID", try canonicalName("i"));
    try std.testing.expectEqualStrings("Contact", try canonicalName("M"));
    try std.testing.expectEqualStrings("Content-Length", try canonicalName("l"));
    try std.testing.expectEqualStrings("Via", try canonicalName("v"));
    try std.testing.expectEqualStrings("Via", try canonicalName("VIA"));
    try std.testing.expectEqualStrings("X-Extension", try canonicalName("X-Extension"));
    try std.testing.expectError(error.InvalidHeaderName, canonicalName("bad name"));
}

test "CSeq and Max-Forwards parsing enforce RFC bounds" {
    const parsed = try parseCSeq("4711 INVITE");
    try std.testing.expectEqual(@as(u32, 4711), parsed.sequence);
    try std.testing.expectEqualStrings("INVITE", parsed.method);
    try std.testing.expectEqual(@as(u8, 0), try parseMaxForwards("0"));
    try std.testing.expectEqual(@as(u8, 255), try parseMaxForwards("255"));
    try std.testing.expectError(error.InvalidCSeq, parseCSeq("2147483648 INVITE"));
    try std.testing.expectError(error.InvalidCSeq, parseCSeq("1 INVITE EXTRA"));
    try std.testing.expectError(error.InvalidCSeq, parseCSeq("1 invalid method"));
    try std.testing.expectError(error.InvalidMaxForwards, parseMaxForwards("256"));
}

test "header parameter parsing ignores quoted and angle-bracket semicolons" {
    const from = "\"Bob; Team\" <sip:bob@example.com;transport=udp>;tag=abc123";
    try std.testing.expectEqualStrings("abc123", (try extractTag(from)).?);
    try std.testing.expect((try extractTag("<sip:bob@example.com>")) == null);
    try std.testing.expect(
        findParameter("<sip:bob@example.com;transport=udp>", "transport") == null,
    );
    try std.testing.expectEqualStrings(
        "abc",
        findParameter("sip:bob@example.com;transport=udp;tag=abc", "tag").?,
    );

    const via = "SIP/2.0/UDP pc33.example.com;branch=z9hG4bK776asdhds;rport";
    try std.testing.expectEqualStrings(
        "z9hG4bK776asdhds",
        try extractViaBranch(via),
    );
    try std.testing.expectError(
        error.MissingViaBranch,
        extractViaBranch("SIP/2.0/UDP pc33.example.com;rport"),
    );
    try std.testing.expectError(
        error.InvalidVia,
        extractViaBranch("SIP/3.0/UDP pc33.example.com;branch=z9hG4bK"),
    );
}
