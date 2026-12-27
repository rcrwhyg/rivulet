const std = @import("std");
pub const RtspError = @import("errors.zig").RtspError;

pub const version = "RTSP/1.0";
pub const max_header_bytes = 16 * 1024;
pub const max_request_line = 8 * 1024;
pub const max_headers = 64;

pub const Method = enum(u8) {
    OPTIONS,
    DESCRIBE,
    ANNOUNCE,
    SETUP,
    PLAY,
    PAUSE,
    TEARDOWN,
    GET_PARAMETER,
    SET_PARAMETER,
    REDIRECT,

    pub fn parse(text: []const u8) ?Method {
        inline for (@typeInfo(Method).@"enum".field_names) |field_name| {
            if (std.ascii.eqlIgnoreCase(text, field_name)) return @field(Method, field_name);
        }
        return null;
    }

    pub fn label(self: Method) []const u8 {
        return @tagName(self);
    }
};

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const Request = struct {
    method: Method,
    target: []const u8,
    headers: []Header,
    body: []const u8,

    pub fn deinit(self: *Request, allocator: std.mem.Allocator) void {
        allocator.free(self.headers);
        self.* = undefined;
    }

    pub fn header(self: *const Request, name: []const u8) ?[]const u8 {
        for (self.headers) |candidate| {
            if (std.ascii.eqlIgnoreCase(candidate.name, name)) return candidate.value;
        }
        return null;
    }

    pub fn cseq(self: *const Request) u32 {
        const value = self.header("CSeq") orelse return 0;
        return std.fmt.parseInt(u32, value, 10) catch 0;
    }
};

pub const Response = struct {
    status: u16,
    reason: []const u8,
    headers: []Header,
    body: []const u8,

    pub fn deinit(self: *Response, allocator: std.mem.Allocator) void {
        allocator.free(self.headers);
        self.* = undefined;
    }

    pub fn header(self: *const Response, name: []const u8) ?[]const u8 {
        for (self.headers) |candidate| {
            if (std.ascii.eqlIgnoreCase(candidate.name, name)) return candidate.value;
        }
        return null;
    }

    pub fn cseq(self: *const Response) u32 {
        const value = self.header("CSeq") orelse return 0;
        return std.fmt.parseInt(u32, value, 10) catch 0;
    }
};

const Wire = struct {
    start: []const u8,
    headers_start: usize,
    headers: []Header,
    body: []const u8,
};

fn parseWire(
    allocator: std.mem.Allocator,
    input: []const u8,
    max_body: usize,
    expect_request: bool,
) (RtspError || std.mem.Allocator.Error)!Wire {
    const separator = std.mem.indexOf(u8, input, "\r\n\r\n") orelse {
        if (input.len > max_header_bytes) return error.HeaderTooLarge;
        return error.Incomplete;
    };
    const header_bytes = input[0..separator];
    if (header_bytes.len > max_header_bytes) return error.HeaderTooLarge;
    var lines = std.mem.splitSequence(u8, header_bytes, "\r\n");
    const start = lines.next() orelse return error.Incomplete;
    if (start.len == 0 or start.len > max_request_line) return error.ProtocolViolation;
    if (expect_request) {
        var parts = std.mem.tokenizeScalar(u8, start, ' ');
        const method = parts.next() orelse return error.ProtocolViolation;
        const target = parts.next() orelse return error.ProtocolViolation;
        const protocol = parts.next() orelse return error.ProtocolViolation;
        if (parts.next() != null or method.len == 0 or target.len == 0) {
            return error.ProtocolViolation;
        }
        if (!std.mem.eql(u8, protocol, version)) return error.UnsupportedVersion;
        if (Method.parse(method) == null) return error.UnsupportedMethod;
    } else {
        var parts = std.mem.splitScalar(u8, start, ' ');
        const protocol = parts.next() orelse return error.ProtocolViolation;
        const status_text = parts.next() orelse return error.ProtocolViolation;
        if (!std.mem.eql(u8, protocol, version)) return error.UnsupportedVersion;
        const status = std.fmt.parseInt(u16, status_text, 10) catch return error.ProtocolViolation;
        if (status < 100 or status > 599) return error.ProtocolViolation;
    }

    var headers: std.ArrayListUnmanaged(Header) = .empty;
    errdefer headers.deinit(allocator);
    var content_length: usize = 0;
    var header_count: usize = 0;
    while (lines.next()) |line| {
        header_count += 1;
        if (header_count > max_headers) return error.TooManyHeaders;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.ProtocolViolation;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (name.len == 0) return error.ProtocolViolation;
        try headers.append(allocator, .{ .name = name, .value = value });
        if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
            content_length = std.fmt.parseInt(usize, value, 10) catch {
                return error.ProtocolViolation;
            };
        }
    }
    const owned_headers = try headers.toOwnedSlice(allocator);
    errdefer allocator.free(owned_headers);

    if (content_length > max_body) return error.BodyTooLarge;
    const body_start = separator + 4;
    const body_end = body_start + content_length;
    if (input.len < body_end) return error.Incomplete;
    if (input.len != body_end) return error.TrailingData;

    return .{
        .start = start,
        .headers_start = body_start,
        .headers = owned_headers,
        .body = input[body_start..body_end],
    };
}

pub fn parseRequest(
    allocator: std.mem.Allocator,
    input: []const u8,
    max_body: usize,
) (RtspError || std.mem.Allocator.Error)!Request {
    const wire = try parseWire(allocator, input, max_body, true);
    errdefer allocator.free(wire.headers);
    var parts = std.mem.splitScalar(u8, wire.start, ' ');
    const method_text = parts.next() orelse return error.ProtocolViolation;
    const target = parts.next() orelse return error.ProtocolViolation;
    const method = Method.parse(method_text) orelse return error.UnsupportedMethod;
    var cseq: u32 = 0;
    var has_cseq = false;
    for (wire.headers) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "CSeq")) {
            cseq = std.fmt.parseInt(u32, header.value, 10) catch return error.InvalidCSeq;
            has_cseq = true;
        }
    }
    if (!has_cseq) return error.MissingCSeq;
    return .{
        .method = method,
        .target = target,
        .headers = wire.headers,
        .body = wire.body,
    };
}

pub fn parseResponse(
    allocator: std.mem.Allocator,
    input: []const u8,
    max_body: usize,
) (RtspError || std.mem.Allocator.Error)!Response {
    const wire = try parseWire(allocator, input, max_body, false);
    errdefer allocator.free(wire.headers);
    var parts = std.mem.splitScalar(u8, wire.start, ' ');
    const protocol = parts.next() orelse return error.ProtocolViolation;
    const status_text = parts.next() orelse return error.ProtocolViolation;
    const reason = parts.next() orelse return error.ProtocolViolation;
    const status = std.fmt.parseInt(u16, status_text, 10) catch return error.ProtocolViolation;
    if (!std.mem.eql(u8, protocol, version) or
        status < 100 or status > 599)
    {
        return error.UnsupportedVersion;
    }
    var cseq: u32 = 0;
    var has_cseq = false;
    for (wire.headers) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "CSeq")) {
            cseq = std.fmt.parseInt(u32, header.value, 10) catch return error.InvalidCSeq;
            has_cseq = true;
        }
    }
    if (!has_cseq) return error.MissingCSeq;
    return .{
        .status = status,
        .reason = reason,
        .headers = wire.headers,
        .body = wire.body,
    };
}

pub fn renderRequest(
    allocator: std.mem.Allocator,
    method: Method,
    target: []const u8,
    cseq: u32,
    session: ?[]const u8,
    transport: ?[]const u8,
    content_type: ?[]const u8,
    body: []const u8,
) (std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try writer.print("{s} {s} " ++ version ++ "\r\nCSeq: {d}\r\n", .{
        method.label(),
        target,
        cseq,
    });
    if (session) |value| try writer.print("Session: {s}\r\n", .{value});
    if (transport) |value| try writer.print("Transport: {s}\r\n", .{value});
    if (content_type) |value| try writer.print("Content-Type: {s}\r\n", .{value});
    if (body.len != 0) try writer.print("Content-Length: {d}\r\n", .{body.len});
    try writer.writeAll("\r\n");
    try writer.writeAll(body);
    return output.toOwnedSlice();
}

pub fn renderResponse(
    allocator: std.mem.Allocator,
    status: u16,
    reason: []const u8,
    cseq: u32,
    session: ?[]const u8,
    transport: ?[]const u8,
    content_type: ?[]const u8,
    body: []const u8,
) (std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try writer.print(version ++ " {d} {s}\r\nCSeq: {d}\r\n", .{ status, reason, cseq });
    if (session) |value| try writer.print("Session: {s}\r\n", .{value});
    if (transport) |value| try writer.print("Transport: {s}\r\n", .{value});
    if (content_type) |value| try writer.print("Content-Type: {s}\r\n", .{value});
    if (body.len != 0) try writer.print("Content-Length: {d}\r\n", .{body.len});
    try writer.writeAll("\r\n");
    try writer.writeAll(body);
    return output.toOwnedSlice();
}

test "RTSP request round trip and response parsing" {
    const body = "v=0\r\n";
    const wire = try renderRequest(
        std.testing.allocator,
        .DESCRIBE,
        "/live/camera",
        4,
        "session-1",
        "RTP/AVP/UDP;client_port=1-2",
        "application/sdp",
        body,
    );
    defer std.testing.allocator.free(wire);
    var request = try parseRequest(std.testing.allocator, wire, 1024);
    defer request.deinit(std.testing.allocator);
    try std.testing.expectEqual(Method.DESCRIBE, request.method);
    try std.testing.expectEqualStrings("/live/camera", request.target);
    try std.testing.expectEqual(@as(u32, 4), request.cseq());
    try std.testing.expectEqualStrings("session-1", request.header("Session").?);
    try std.testing.expectEqualStrings(
        "RTP/AVP/UDP;client_port=1-2",
        request.header("Transport").?,
    );
    try std.testing.expectEqualStrings(body, request.body);

    const response_wire = try renderResponse(
        std.testing.allocator,
        200,
        "OK",
        4,
        "session-1",
        "RTP/AVP/UDP;unicast",
        "application/sdp",
        body,
    );
    defer std.testing.allocator.free(response_wire);
    var response = try parseResponse(std.testing.allocator, response_wire, 1024);
    defer response.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("RTP/AVP/UDP;unicast", response.header("Transport").?);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqual(@as(u32, 4), response.cseq());
    try std.testing.expectEqualStrings(body, response.body);
}

test "RTSP parser rejects incomplete, oversized and malformed messages" {
    const wire = try renderRequest(std.testing.allocator, .OPTIONS, "*", 1, null, null, null, "");
    defer std.testing.allocator.free(wire);
    try std.testing.expectError(
        error.Incomplete,
        parseRequest(std.testing.allocator, wire[0 .. wire.len - 2], 64),
    );
    var request = try parseRequest(std.testing.allocator, wire, 64);
    defer request.deinit(std.testing.allocator);
    const trailing = try std.mem.concat(std.testing.allocator, u8, &.{ wire, "x" });
    defer std.testing.allocator.free(trailing);
    try std.testing.expectError(
        error.TrailingData,
        parseRequest(std.testing.allocator, trailing, 64),
    );

    const no_cseq = "OPTIONS * RTSP/1.0\r\n\r\n";
    try std.testing.expectError(
        error.MissingCSeq,
        parseRequest(std.testing.allocator, no_cseq, 64),
    );
    const unsupported = "GET * RTSP/1.0\r\nCSeq: 1\r\n\r\n";
    try std.testing.expectError(
        error.UnsupportedMethod,
        parseRequest(std.testing.allocator, unsupported, 64),
    );
    const oversized = try std.fmt.allocPrint(
        std.testing.allocator,
        "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nContent-Length: {d}\r\n\r\n",
        .{65},
    );
    defer std.testing.allocator.free(oversized);
    try std.testing.expectError(
        error.BodyTooLarge,
        parseRequest(std.testing.allocator, oversized, 64),
    );
}
