const std = @import("std");

pub const max_header_bytes = 16 * 1024;
pub const max_request_line = 8 * 1024;
pub const max_headers = 64;

pub const HttpMethod = enum(u8) {
    GET,
    HEAD,
    POST,
    PATCH,
    DELETE,
    OPTIONS,
};

pub const HttpRequest = struct {
    method: HttpMethod,
    target: []const u8,
    version: []const u8,
    body: []const u8,
    authorization: []const u8 = &.{},
    content_type: []const u8 = &.{},
    origin: []const u8 = &.{},
    if_match: []const u8 = &.{},
    access_control_request_method: []const u8 = &.{},
    access_control_request_headers: []const u8 = &.{},

    /// Target with any query string removed.
    pub fn path(self: *const HttpRequest) []const u8 {
        const query_start = std.mem.indexOfScalar(u8, self.target, '?') orelse self.target.len;
        return self.target[0..query_start];
    }

    pub fn query(self: *const HttpRequest) []const u8 {
        const query_start = std.mem.indexOfScalar(u8, self.target, '?') orelse return &.{};
        return self.target[query_start + 1 ..];
    }
};

pub const ParseError = error{
    Incomplete,
    InvalidRequest,
    HeaderTooLarge,
    TooManyHeaders,
    BodyTooLarge,
    UnsupportedMethod,
    UnsupportedVersion,
};

/// Parses one complete HTTP/1.1 request from a byte buffer. It never copies
/// request data; all returned slices point into `input`.
pub fn parseRequest(input: []const u8, max_body: usize) ParseError!HttpRequest {
    const header_end = std.mem.indexOf(u8, input, "\r\n\r\n") orelse return error.Incomplete;
    const header = input[0..header_end];
    if (header.len > max_header_bytes) return error.HeaderTooLarge;
    var lines = std.mem.splitSequence(u8, header, "\r\n");

    const request_line = lines.next() orelse return error.Incomplete;
    if (request_line.len == 0 or request_line.len > max_request_line) return error.InvalidRequest;
    var parts = std.mem.tokenizeScalar(u8, request_line, ' ');
    const method_text = parts.next() orelse return error.InvalidRequest;
    const target = parts.next() orelse return error.InvalidRequest;
    const version = parts.next() orelse return error.InvalidRequest;
    if (parts.next() != null or target.len == 0 or target[0] != '/') return error.InvalidRequest;
    if (!std.mem.eql(u8, version, "HTTP/1.1") and !std.mem.eql(u8, version, "HTTP/1.0")) return error.UnsupportedVersion;

    const method: HttpMethod = if (std.mem.eql(u8, method_text, "GET"))
        .GET
    else if (std.mem.eql(u8, method_text, "HEAD"))
        .HEAD
    else if (std.mem.eql(u8, method_text, "POST"))
        .POST
    else if (std.mem.eql(u8, method_text, "PATCH"))
        .PATCH
    else if (std.mem.eql(u8, method_text, "DELETE"))
        .DELETE
    else if (std.mem.eql(u8, method_text, "OPTIONS"))
        .OPTIONS
    else
        return error.UnsupportedMethod;

    var authorization: []const u8 = &.{};
    var content_type: []const u8 = &.{};
    var origin: []const u8 = &.{};
    var if_match: []const u8 = &.{};
    var access_control_request_method: []const u8 = &.{};
    var access_control_request_headers: []const u8 = &.{};
    var content_length: usize = 0;
    var has_content_length = false;
    var header_count: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) return error.InvalidRequest;
        header_count += 1;
        if (header_count > max_headers) return error.TooManyHeaders;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidRequest;
        const name = line[0..colon];
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (!isHeaderName(name) or !isHeaderValue(value)) {
            return error.InvalidRequest;
        }
        if (std.ascii.eqlIgnoreCase(name, "authorization")) {
            authorization = value;
        } else if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            content_type = value;
        } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (has_content_length) return error.InvalidRequest;
            has_content_length = true;
            content_length = std.fmt.parseInt(usize, value, 10) catch return error.InvalidRequest;
        } else if (std.ascii.eqlIgnoreCase(name, "origin")) {
            origin = value;
        } else if (std.ascii.eqlIgnoreCase(name, "if-match")) {
            if_match = value;
        } else if (std.ascii.eqlIgnoreCase(name, "access-control-request-method")) {
            access_control_request_method = value;
        } else if (std.ascii.eqlIgnoreCase(name, "access-control-request-headers")) {
            access_control_request_headers = value;
        }
    }

    const body_start = header_end + 4;
    if (content_length > max_body) return error.BodyTooLarge;
    if (content_length > input.len - body_start) return error.Incomplete;
    const body_end = body_start + content_length;
    if (body_end != input.len) return error.InvalidRequest;

    return .{
        .method = method,
        .target = target,
        .version = version,
        .body = input[body_start..body_end],
        .authorization = authorization,
        .content_type = content_type,
        .origin = origin,
        .if_match = if_match,
        .access_control_request_method = access_control_request_method,
        .access_control_request_headers = access_control_request_headers,
    };
}

fn isHeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |byte| {
        const allowed = (byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or
            byte == '!' or byte == '#' or byte == '$' or byte == '%' or
            byte == '&' or byte == '\'' or byte == '*' or byte == '+' or
            byte == '-' or byte == '.' or byte == '^' or byte == '_' or
            byte == '`' or byte == '|' or byte == '~';
        if (!allowed) return false;
    }
    return true;
}

fn isHeaderValue(value: []const u8) bool {
    for (value) |byte| {
        if (byte == '\t') continue;
        if (byte < 0x20 or byte == 0x7f) return false;
    }
    return true;
}

pub const Response = struct {
    status: u16,
    content_type: []const u8,
    body: []u8,
    location: ?[]u8 = null,
    etag: ?[]u8 = null,
    link: ?[]const u8 = null,
    accept_post: ?[]const u8 = null,
    allow: ?[]const u8 = null,
    cors_origin: ?[]const u8 = null,
    cors_allow_methods: ?[]const u8 = null,
    cors_allow_headers: ?[]const u8 = null,
    cors_expose_headers: ?[]const u8 = null,
    vary_origin: bool = false,

    pub fn deinit(self: *Response, allocator: std.mem.Allocator) void {
        if (self.location) |location| allocator.free(location);
        if (self.etag) |etag| allocator.free(etag);
        allocator.free(self.body);
        self.* = undefined;
    }
};

test "parse complete HTTP request and expose path/query/body" {
    const input =
        "POST /v0/streams?dry=false HTTP/1.1\r\n" ++
        "Authorization: Bearer abc\r\n" ++
        "Content-Type: application/json\r\n" ++
        "Content-Length: 6\r\n" ++
        "\r\nhello!";
    const request = try parseRequest(input, 64);
    try std.testing.expectEqual(HttpMethod.POST, request.method);
    try std.testing.expectEqualStrings("/v0/streams?dry=false", request.target);
    try std.testing.expectEqualStrings("/v0/streams", request.path());
    try std.testing.expectEqualStrings("dry=false", request.query());
    try std.testing.expectEqualStrings("hello!", request.body);
    try std.testing.expectEqualStrings("Bearer abc", request.authorization);
}

test "reject oversized and duplicate Content-Length without arithmetic overflow" {
    const huge_request =
        "POST /v0/streams HTTP/1.1\r\n" ++
        "Content-Length: 18446744073709551615\r\n\r\n";
    if (@sizeOf(usize) >= 8) {
        try std.testing.expectError(
            error.BodyTooLarge,
            parseRequest(huge_request, 1024),
        );
    } else {
        try std.testing.expectError(
            error.InvalidRequest,
            parseRequest(huge_request, 1024),
        );
    }
    try std.testing.expectError(
        error.InvalidRequest,
        parseRequest(
            "POST /v0/streams HTTP/1.1\r\n" ++
                "Content-Length: 0\r\n" ++
                "Content-Length: 0\r\n\r\n",
            1024,
        ),
    );
    try std.testing.expectError(
        error.InvalidRequest,
        parseRequest(
            "POST /v0/streams HTTP/1.1\r\nContent-Length : 0\r\n\r\n",
            1024,
        ),
    );
}

test "parse CORS preflight and conditional headers" {
    const input =
        "OPTIONS /v0/whip/camera HTTP/1.1\r\n" ++
        "Origin: https://studio.example\r\n" ++
        "Access-Control-Request-Method: POST\r\n" ++
        "Access-Control-Request-Headers: authorization, content-type\r\n" ++
        "If-Match: \"11111111-1111-4111-8111-111111111111\"\r\n" ++
        "\r\n";
    const request = try parseRequest(input, 64);
    try std.testing.expectEqual(HttpMethod.OPTIONS, request.method);
    try std.testing.expectEqualStrings("https://studio.example", request.origin);
    try std.testing.expectEqualStrings("POST", request.access_control_request_method);
    try std.testing.expectEqualStrings(
        "authorization, content-type",
        request.access_control_request_headers,
    );
    try std.testing.expectEqualStrings(
        "\"11111111-1111-4111-8111-111111111111\"",
        request.if_match,
    );
    const head = try parseRequest("HEAD /v0/whep/camera HTTP/1.1\r\n\r\n", 64);
    try std.testing.expectEqual(HttpMethod.HEAD, head.method);
}

test "reject incomplete body and oversized content" {
    const input = "GET / HTTP/1.1\r\nContent-Length: 4\r\n\r\nab";
    try std.testing.expectError(error.Incomplete, parseRequest(input, 64));
    const oversized = "POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
    try std.testing.expectError(error.BodyTooLarge, parseRequest(oversized, 4));
    const injected = "GET / HTTP/1.1\r\nOrigin: https://a.example\nX: y\r\n\r\n";
    try std.testing.expectError(error.InvalidRequest, parseRequest(injected, 64));
}
