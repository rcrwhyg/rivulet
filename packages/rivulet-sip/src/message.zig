const std = @import("std");
const errors = @import("errors.zig");
const method = @import("method.zig");
const uri_mod = @import("uri.zig");
const headers_mod = @import("headers.zig");

pub const SipError = errors.SipError;
pub const version = "SIP/2.0";
pub const default_max_header_bytes = 16 * 1024;
pub const default_max_body_bytes = 64 * 1024;
pub const default_max_headers = 64;

pub const Transport = enum {
    datagram,
    stream,
};

pub const ParseOptions = struct {
    transport: Transport = .datagram,
    max_header_bytes: usize = default_max_header_bytes,
    max_body_bytes: usize = default_max_body_bytes,
    max_headers: usize = default_max_headers,
};

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const HeaderIterator = struct {
    headers: []const Header,
    name: []const u8,
    index: usize = 0,

    pub fn next(self: *HeaderIterator) ?Header {
        while (self.index < self.headers.len) {
            const candidate = self.headers[self.index];
            self.index += 1;
            if (headers_mod.headerNameEql(candidate.name, self.name)) {
                return candidate;
            }
        }
        return null;
    }
};

pub const Request = struct {
    method: []const u8,
    request_uri: []const u8,
    headers: []Header,
    header_storage: []u8,
    body_storage: []u8,
    body: []const u8,
    wire_length: usize,
    trailing_bytes: usize,

    pub fn deinit(self: *Request, allocator: std.mem.Allocator) void {
        allocator.free(self.headers);
        allocator.free(self.header_storage);
        allocator.free(self.body_storage);
        self.* = undefined;
    }

    pub fn methodKind(self: *const Request) method.MethodKind {
        return method.kind(self.method);
    }

    pub fn header(self: *const Request, name: []const u8) ?[]const u8 {
        var iterator = self.headersNamed(name);
        return if (iterator.next()) |found| found.value else null;
    }

    pub fn headersNamed(self: *const Request, name: []const u8) HeaderIterator {
        return .{ .headers = self.headers, .name = name };
    }

    pub fn headerCount(self: *const Request, name: []const u8) usize {
        var count: usize = 0;
        var iterator = self.headersNamed(name);
        while (iterator.next() != null) count += 1;
        return count;
    }

    pub fn cseq(self: *const Request) SipError!headers_mod.CSeq {
        const value = self.header("CSeq") orelse return error.MissingRequiredHeader;
        return headers_mod.parseCSeq(value);
    }

    pub fn viaBranch(self: *const Request) SipError![]const u8 {
        const via = self.header("Via") orelse return error.MissingRequiredHeader;
        return headers_mod.extractViaBranch(via);
    }

    pub fn validate(self: *const Request) SipError!void {
        try requireSingle(self.headers, "Call-ID");
        try requireSingle(self.headers, "From");
        try requireSingle(self.headers, "To");
        try requireSingle(self.headers, "CSeq");
        try requireSingle(self.headers, "Max-Forwards");
        if (self.headerCount("Content-Length") > 1 or
            self.headerCount("Content-Type") > 1)
        {
            return error.DuplicateHeader;
        }
        if (self.header("Call-ID").?.len == 0 or
            self.header("From").?.len == 0 or self.header("To").?.len == 0)
        {
            return error.MissingRequiredHeader;
        }
        if (self.header("Via") == null) return error.MissingRequiredHeader;
        const parsed_cseq = try self.cseq();
        if (!std.mem.eql(u8, parsed_cseq.method, self.method)) {
            return error.InvalidCSeq;
        }
        _ = try headers_mod.parseMaxForwards(self.header("Max-Forwards").?);
        _ = try headers_mod.extractViaBranch(self.header("Via").?);
        if ((try headers_mod.extractTag(self.header("From").?)) == null) {
            return error.MissingRequiredHeader;
        }
        if (self.body.len != 0 and self.header("Content-Type") == null) {
            return error.MissingContentType;
        }
    }
};

pub const Response = struct {
    status: u16,
    reason: []const u8,
    headers: []Header,
    header_storage: []u8,
    body_storage: []u8,
    body: []const u8,
    wire_length: usize,
    trailing_bytes: usize,

    pub fn deinit(self: *Response, allocator: std.mem.Allocator) void {
        allocator.free(self.headers);
        allocator.free(self.header_storage);
        allocator.free(self.body_storage);
        self.* = undefined;
    }

    pub fn isProvisional(self: *const Response) bool {
        return self.status >= 100 and self.status <= 199;
    }

    pub fn isSuccess(self: *const Response) bool {
        return self.status >= 200 and self.status <= 299;
    }

    pub fn isClientError(self: *const Response) bool {
        return self.status >= 400 and self.status <= 499;
    }

    pub fn isServerError(self: *const Response) bool {
        return self.status >= 500 and self.status <= 599;
    }

    pub fn header(self: *const Response, name: []const u8) ?[]const u8 {
        var iterator = self.headersNamed(name);
        return if (iterator.next()) |found| found.value else null;
    }

    pub fn headersNamed(self: *const Response, name: []const u8) HeaderIterator {
        return .{ .headers = self.headers, .name = name };
    }

    pub fn headerCount(self: *const Response, name: []const u8) usize {
        var count: usize = 0;
        var iterator = self.headersNamed(name);
        while (iterator.next() != null) count += 1;
        return count;
    }

    pub fn cseq(self: *const Response) SipError!headers_mod.CSeq {
        const value = self.header("CSeq") orelse return error.MissingRequiredHeader;
        return headers_mod.parseCSeq(value);
    }

    pub fn viaBranch(self: *const Response) SipError![]const u8 {
        const via = self.header("Via") orelse return error.MissingRequiredHeader;
        return headers_mod.extractViaBranch(via);
    }

    pub fn validate(self: *const Response) SipError!void {
        try requireSingle(self.headers, "Call-ID");
        try requireSingle(self.headers, "From");
        try requireSingle(self.headers, "To");
        try requireSingle(self.headers, "CSeq");
        if (self.headerCount("Content-Length") > 1 or
            self.headerCount("Content-Type") > 1)
        {
            return error.DuplicateHeader;
        }
        if (self.header("Call-ID").?.len == 0 or
            self.header("From").?.len == 0 or self.header("To").?.len == 0)
        {
            return error.MissingRequiredHeader;
        }
        if (self.header("Via") == null) return error.MissingRequiredHeader;
        const parsed_cseq = try self.cseq();
        _ = try headers_mod.extractViaBranch(self.header("Via").?);
        if (self.body.len != 0 and self.header("Content-Type") == null) {
            return error.MissingContentType;
        }
        if (self.status == 401 and self.headerCount("WWW-Authenticate") == 0) {
            return error.MissingRequiredHeader;
        }
        if (self.status == 407 and self.headerCount("Proxy-Authenticate") == 0) {
            return error.MissingRequiredHeader;
        }
        if (parsed_cseq.method.len == 4 and
            std.mem.eql(u8, parsed_cseq.method, "INVITE") and
            self.isSuccess() and self.header("Contact") == null)
        {
            return error.MissingRequiredHeader;
        }
        if (self.status >= 200 and (try headers_mod.extractTag(self.header("To").?)) == null) {
            return error.MissingRequiredHeader;
        }
    }
};

pub const RequestSpec = struct {
    method: []const u8,
    request_uri: []const u8,
    headers: []const Header = &.{},
    body: []const u8 = "",
};

pub const ResponseSpec = struct {
    status: u16,
    reason: []const u8,
    headers: []const Header = &.{},
    body: []const u8 = "",
};

const Head = struct {
    start_line: []const u8,
    headers: []Header,
    header_storage: []u8,
    body_start: usize,
};

const BodySlice = struct {
    body: []const u8,
    wire_length: usize,
    trailing_bytes: usize,
};

pub fn parseRequest(
    allocator: std.mem.Allocator,
    input: []const u8,
    options: ParseOptions,
) (SipError || std.mem.Allocator.Error)!Request {
    var head = try parseHead(allocator, input, options);
    errdefer {
        allocator.free(head.headers);
        allocator.free(head.header_storage);
    }
    const body_slice = try resolveBody(input, &head, options);
    const owned_body = try allocator.dupe(u8, body_slice.body);
    errdefer allocator.free(owned_body);

    const first_space = std.mem.indexOfScalar(u8, head.start_line, ' ') orelse
        return error.ProtocolViolation;
    const second_space = std.mem.indexOfScalarPos(
        u8,
        head.start_line,
        first_space + 1,
        ' ',
    ) orelse return error.ProtocolViolation;
    const request_method = head.start_line[0..first_space];
    const request_uri = head.start_line[first_space + 1 .. second_space];
    const version_text = head.start_line[second_space + 1 ..];
    if (request_method.len == 0 or request_uri.len == 0) {
        return error.ProtocolViolation;
    }
    if (!method.isToken(request_method)) return error.ProtocolViolation;
    if (std.mem.indexOfScalar(u8, version_text, ' ') != null) {
        return error.ProtocolViolation;
    }
    if (!std.ascii.eqlIgnoreCase(version_text, version)) {
        return error.UnsupportedVersion;
    }
    try uri_mod.validateRequestUri(request_uri);

    return .{
        .method = request_method,
        .request_uri = request_uri,
        .headers = head.headers,
        .header_storage = head.header_storage,
        .body_storage = owned_body,
        .body = owned_body,
        .wire_length = body_slice.wire_length,
        .trailing_bytes = body_slice.trailing_bytes,
    };
}

pub fn parseResponse(
    allocator: std.mem.Allocator,
    input: []const u8,
    options: ParseOptions,
) (SipError || std.mem.Allocator.Error)!Response {
    var head = try parseHead(allocator, input, options);
    errdefer {
        allocator.free(head.headers);
        allocator.free(head.header_storage);
    }
    const body_slice = try resolveBody(input, &head, options);
    const owned_body = try allocator.dupe(u8, body_slice.body);
    errdefer allocator.free(owned_body);

    const first_space = std.mem.indexOfScalar(u8, head.start_line, ' ') orelse
        return error.ProtocolViolation;
    const second_space = std.mem.indexOfScalarPos(
        u8,
        head.start_line,
        first_space + 1,
        ' ',
    ) orelse return error.ProtocolViolation;
    const version_text = head.start_line[0..first_space];
    const status_text = head.start_line[first_space + 1 .. second_space];
    const reason = head.start_line[second_space + 1 ..];
    if (!std.ascii.eqlIgnoreCase(version_text, version)) {
        return error.UnsupportedVersion;
    }
    if (status_text.len != 3) return error.ProtocolViolation;
    for (status_text) |character| {
        if (!std.ascii.isDigit(character)) return error.ProtocolViolation;
    }
    const status = std.fmt.parseInt(u16, status_text, 10) catch
        return error.ProtocolViolation;
    if (status < 100 or status > 699) return error.ProtocolViolation;
    try validateText(reason);

    return .{
        .status = status,
        .reason = reason,
        .headers = head.headers,
        .header_storage = head.header_storage,
        .body_storage = owned_body,
        .body = owned_body,
        .wire_length = body_slice.wire_length,
        .trailing_bytes = body_slice.trailing_bytes,
    };
}

pub fn renderRequest(
    allocator: std.mem.Allocator,
    spec: RequestSpec,
) (SipError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    if (!method.isToken(spec.method)) return error.ProtocolViolation;
    try uri_mod.validateRequestUri(spec.request_uri);
    try validateRenderedHeaders(spec.headers, spec.body.len != 0);
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try writer.print("{s} {s} {s}\r\n", .{
        spec.method,
        spec.request_uri,
        version,
    });
    try writeHeaders(writer, spec.headers);
    try writer.print("Content-Length: {d}\r\n\r\n", .{spec.body.len});
    try writer.writeAll(spec.body);
    return output.toOwnedSlice();
}

pub fn renderResponse(
    allocator: std.mem.Allocator,
    spec: ResponseSpec,
) (SipError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    if (spec.status < 100 or spec.status > 699) return error.ProtocolViolation;
    try validateText(spec.reason);
    try validateRenderedHeaders(spec.headers, spec.body.len != 0);
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try writer.print("{s} {d} {s}\r\n", .{
        version,
        spec.status,
        spec.reason,
    });
    try writeHeaders(writer, spec.headers);
    try writer.print("Content-Length: {d}\r\n\r\n", .{spec.body.len});
    try writer.writeAll(spec.body);
    return output.toOwnedSlice();
}

/// Builds the transaction-layer ACK for a 3xx-6xx final response to INVITE.
/// ACK for a 2xx response belongs to the dialog layer and is not built here.
pub fn renderAckForNon2xx(
    allocator: std.mem.Allocator,
    invite: *const Request,
    response: *const Response,
) (SipError || std.mem.Allocator.Error || error{WriteFailed})![]u8 {
    if (!std.mem.eql(u8, invite.method, "INVITE")) return error.InvalidTransactionState;
    if (response.status < 300 or response.status > 699) {
        return error.InvalidTransactionState;
    }
    const invite_cseq = try invite.cseq();
    const response_cseq = try response.cseq();
    if (invite_cseq.sequence != response_cseq.sequence or
        !std.mem.eql(u8, response_cseq.method, "INVITE"))
    {
        return error.TransactionMismatch;
    }
    if (!std.mem.eql(u8, try invite.viaBranch(), try response.viaBranch())) {
        return error.TransactionMismatch;
    }
    const to_value = response.header("To") orelse
        return error.MissingRequiredHeader;
    const invite_via = invite.header("Via") orelse
        return error.MissingRequiredHeader;
    const invite_from = invite.header("From") orelse
        return error.MissingRequiredHeader;
    const invite_call_id = invite.header("Call-ID") orelse
        return error.MissingRequiredHeader;

    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    const writer = &output.writer;
    try writer.print("ACK {s} {s}\r\n", .{ invite.request_uri, version });
    try writer.print("Via: {s}\r\n", .{invite_via});
    try writer.print("To: {s}\r\n", .{to_value});
    try writer.print("From: {s}\r\n", .{invite_from});
    try writer.print("Call-ID: {s}\r\n", .{invite_call_id});
    if (invite.header("Max-Forwards")) |max_forwards| {
        try writer.print("Max-Forwards: {s}\r\n", .{max_forwards});
    }
    var route_iterator = invite.headersNamed("Route");
    while (route_iterator.next()) |route| {
        try writer.print("Route: {s}\r\n", .{route.value});
    }
    try writer.print("CSeq: {d} ACK\r\n", .{invite_cseq.sequence});
    try writer.writeAll("Content-Length: 0\r\n\r\n");
    return output.toOwnedSlice();
}

pub fn reasonPhrase(status: u16) []const u8 {
    return switch (status) {
        100 => "Trying",
        180 => "Ringing",
        183 => "Session Progress",
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        415 => "Unsupported Media Type",
        420 => "Extension Required",
        423 => "Interval Too Brief",
        480 => "Temporarily Unavailable",
        481 => "Call/Transaction Does Not Exist",
        486 => "Busy Here",
        487 => "Request Terminated",
        500 => "Server Internal Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        504 => "Server Time-out",
        600 => "Busy Everywhere",
        603 => "Decline",
        604 => "Does Not Exist Anywhere",
        606 => "Not Acceptable",
        else => "Unknown",
    };
}

fn parseHead(
    allocator: std.mem.Allocator,
    input: []const u8,
    options: ParseOptions,
) (SipError || std.mem.Allocator.Error)!Head {
    var prefix: usize = 0;
    if (options.transport == .stream) {
        while (true) {
            if (prefix == input.len) return error.Incomplete;
            if (input.len - prefix < 2) return error.Incomplete;
            if (input[prefix] == '\r' and input[prefix + 1] == '\n') {
                prefix += 2;
                continue;
            }
            break;
        }
    }
    const message_input = input[prefix..];
    const separator = std.mem.indexOf(u8, message_input, "\r\n\r\n") orelse {
        if (message_input.len > options.max_header_bytes + 4) {
            return error.HeaderTooLarge;
        }
        return error.Incomplete;
    };
    if (separator > options.max_header_bytes) return error.HeaderTooLarge;
    const header_block = message_input[0..separator];
    const first_crlf = std.mem.indexOf(u8, header_block, "\r\n");
    const start_line_end = first_crlf orelse header_block.len;
    const input_start_line = header_block[0..start_line_end];
    if (input_start_line.len == 0 or containsCrLf(input_start_line)) {
        return error.ProtocolViolation;
    }

    const storage = try allocator.alloc(u8, header_block.len);
    errdefer allocator.free(storage);
    @memcpy(storage[0..input_start_line.len], input_start_line);
    const start_line = storage[0..input_start_line.len];
    var storage_len: usize = input_start_line.len;
    var header_list: std.ArrayListUnmanaged(Header) = .empty;
    errdefer header_list.deinit(allocator);
    var current_name: ?[]const u8 = null;
    var current_start: usize = 0;
    var current_end: usize = 0;
    var header_count: usize = 0;

    if (first_crlf) |line_end| {
        var lines = std.mem.splitSequence(
            u8,
            header_block[line_end + 2 ..],
            "\r\n",
        );
        while (lines.next()) |line| {
            if (containsCrLf(line)) return error.ProtocolViolation;
            if (line.len != 0 and (line[0] == ' ' or line[0] == '\t')) {
                if (current_name == null) return error.ProtocolViolation;
                const continuation = std.mem.trimStart(u8, line, " \t");
                if (storage_len + 1 + continuation.len > storage.len) {
                    return error.HeaderTooLarge;
                }
                storage[storage_len] = ' ';
                storage_len += 1;
                @memcpy(storage[storage_len..][0..continuation.len], continuation);
                storage_len += continuation.len;
                current_end = storage_len;
                continue;
            }

            if (current_name) |name| {
                try finishHeader(
                    allocator,
                    storage,
                    &header_list,
                    name,
                    &current_start,
                    &current_end,
                );
            }
            current_name = null;
            header_count += 1;
            if (header_count > options.max_headers) return error.TooManyHeaders;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse
                return error.ProtocolViolation;
            const raw_name = std.mem.trim(u8, line[0..colon], " \t");
            var canonical = try headers_mod.canonicalName(raw_name);
            if (canonical.ptr == raw_name.ptr) {
                if (storage_len + raw_name.len > storage.len) {
                    return error.HeaderTooLarge;
                }
                const name_start = storage_len;
                @memcpy(storage[name_start..][0..raw_name.len], raw_name);
                storage_len += raw_name.len;
                canonical = storage[name_start..][0..raw_name.len];
            }
            const initial_value = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (storage_len + initial_value.len > storage.len) {
                return error.HeaderTooLarge;
            }
            current_name = canonical;
            current_start = storage_len;
            @memcpy(storage[storage_len..][0..initial_value.len], initial_value);
            storage_len += initial_value.len;
            current_end = storage_len;
        }
    }
    if (current_name) |name| {
        try finishHeader(
            allocator,
            storage,
            &header_list,
            name,
            &current_start,
            &current_end,
        );
    }
    const owned_headers = try header_list.toOwnedSlice(allocator);
    return .{
        .start_line = start_line,
        .headers = owned_headers,
        .header_storage = storage,
        .body_start = prefix + separator + 4,
    };
}

fn finishHeader(
    allocator: std.mem.Allocator,
    storage: []const u8,
    list: *std.ArrayListUnmanaged(Header),
    name: []const u8,
    start: *usize,
    end: *usize,
) (SipError || std.mem.Allocator.Error)!void {
    var trimmed_start = start.*;
    var trimmed_end = end.*;
    while (trimmed_start < trimmed_end and
        (storage[trimmed_start] == ' ' or storage[trimmed_start] == '\t'))
    {
        trimmed_start += 1;
    }
    while (trimmed_end > trimmed_start and
        (storage[trimmed_end - 1] == ' ' or storage[trimmed_end - 1] == '\t'))
    {
        trimmed_end -= 1;
    }
    try validateHeaderValue(storage[trimmed_start..trimmed_end]);
    try list.append(allocator, .{
        .name = name,
        .value = storage[trimmed_start..trimmed_end],
    });
    start.* = 0;
    end.* = 0;
}

fn resolveBody(
    input: []const u8,
    head: *const Head,
    options: ParseOptions,
) SipError!BodySlice {
    var content_length: ?usize = null;
    var content_type_count: usize = 0;
    for (head.headers) |header| {
        if (headers_mod.headerNameEql(header.name, "Content-Length")) {
            if (content_length != null) return error.DuplicateHeader;
            if (!decimalDigits(header.value)) return error.InvalidContentLength;
            const parsed = std.fmt.parseInt(usize, header.value, 10) catch
                return error.InvalidContentLength;
            if (parsed > options.max_body_bytes) return error.BodyTooLarge;
            content_length = parsed;
        } else if (headers_mod.headerNameEql(header.name, "Content-Type")) {
            content_type_count += 1;
        }
    }
    if (content_type_count > 1) return error.DuplicateHeader;

    if (content_length) |length| {
        if (head.body_start > input.len or length > input.len - head.body_start) {
            return error.Incomplete;
        }
        const body_end = head.body_start + length;
        if (length != 0 and content_type_count == 0) {
            return error.MissingContentType;
        }
        return .{
            .body = input[head.body_start..body_end],
            .wire_length = body_end,
            .trailing_bytes = input.len - body_end,
        };
    }
    if (options.transport == .stream) return error.ContentLengthRequired;
    const body = input[head.body_start..];
    if (body.len > options.max_body_bytes) return error.BodyTooLarge;
    if (body.len != 0 and content_type_count == 0) {
        return error.MissingContentType;
    }
    return .{
        .body = body,
        .wire_length = input.len,
        .trailing_bytes = 0,
    };
}

fn validateRenderedHeaders(
    headers: []const Header,
    has_body: bool,
) SipError!void {
    var content_type_count: usize = 0;
    for (headers) |header| {
        const canonical = try headers_mod.canonicalName(header.name);
        _ = canonical;
        try validateHeaderValue(header.value);
        if (headers_mod.headerNameEql(header.name, "Content-Length")) {
            return error.ManagedHeader;
        }
        if (headers_mod.headerNameEql(header.name, "Content-Type")) {
            content_type_count += 1;
        }
    }
    if (content_type_count > 1) return error.DuplicateHeader;
    if (has_body and content_type_count == 0) return error.MissingContentType;
}

fn writeHeaders(
    writer: *std.Io.Writer,
    headers: []const Header,
) error{WriteFailed}!void {
    for (headers) |header| {
        const canonical = headers_mod.canonicalName(header.name) catch
            return error.WriteFailed;
        if (header.value.len == 0) {
            try writer.print("{s}:\r\n", .{canonical});
        } else {
            try writer.print("{s}: {s}\r\n", .{ canonical, header.value });
        }
    }
}

fn requireSingle(headers: []const Header, name: []const u8) SipError!void {
    var count: usize = 0;
    for (headers) |header| {
        if (headers_mod.headerNameEql(header.name, name)) count += 1;
    }
    if (count == 0) return error.MissingRequiredHeader;
    if (count > 1) return error.DuplicateHeader;
}

fn validateHeaderValue(value: []const u8) SipError!void {
    for (value) |character| {
        if (character < 0x20 and character != '\t') {
            return error.InvalidHeaderValue;
        }
        if (character == 0x7f) return error.InvalidHeaderValue;
    }
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidHeaderValue;
}

fn validateText(text: []const u8) SipError!void {
    for (text) |character| {
        if ((character < 0x20 and character != '\t') or character == 0x7f) {
            return error.ProtocolViolation;
        }
    }
    if (!std.unicode.utf8ValidateSlice(text)) return error.ProtocolViolation;
}

fn containsCrLf(text: []const u8) bool {
    for (text) |character| {
        if (character == '\r' or character == '\n') return true;
    }
    return false;
}

fn decimalDigits(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |character| {
        if (!std.ascii.isDigit(character)) return false;
    }
    return true;
}

const sample_register =
    "REGISTER sip:registrar.example.com SIP/2.0\r\n" ++
    "Via: SIP/2.0/UDP pc33.example.com;branch=z9hG4bK776asdhds\r\n" ++
    "Max-Forwards: 70\r\n" ++
    "To: <sip:alice@example.com>\r\n" ++
    "From: <sip:alice@example.com>;tag=1928301774\r\n" ++
    "Call-ID: reg-1@pc33.example.com\r\n" ++
    "CSeq: 1 REGISTER\r\n" ++
    "Contact: <sip:alice@pc33.example.com>\r\n" ++
    "Expires: 3600\r\n" ++
    "Content-Length: 0\r\n\r\n";

test "SIP request parses compact headers and folded header values" {
    const wire =
        "MESSAGE sip:bob@example.com SIP/2.0\r\n" ++
        "v: SIP/2.0/UDP pc33.example.com;branch=z9hG4bKabc\r\n" ++
        "Max-Forwards: 70\r\n" ++
        "t: <sip:bob@example.com>\r\n" ++
        "f: <sip:alice@example.com>;tag=1234\r\n" ++
        "i: msg-1@pc33.example.com\r\n" ++
        "CSeq: 7 MESSAGE\r\n" ++
        "c: text/plain\r\n" ++
        "Subject: first line\r\n" ++
        " second line\r\n" ++
        "Content-Length: 5\r\n\r\nhello";
    var request = try parseRequest(
        std.testing.allocator,
        wire,
        .{ .max_body_bytes = 16 },
    );
    defer request.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("MESSAGE", request.method);
    try std.testing.expectEqualStrings("sip:bob@example.com", request.request_uri);
    try std.testing.expectEqualStrings("msg-1@pc33.example.com", request.header("Call-ID").?);
    try std.testing.expectEqualStrings("first line second line", request.header("Subject").?);
    try std.testing.expectEqualStrings("hello", request.body);
    try std.testing.expectEqual(wire.len, request.wire_length);
    try request.validate();
}

test "SIP response parses status and enforces framing by transport" {
    const wire =
        "SIP/2.0 401 Unauthorized\r\n" ++
        "Via: SIP/2.0/UDP pc33.example.com;branch=z9hG4bK776asdhds\r\n" ++
        "To: <sip:alice@example.com>;tag=9981\r\n" ++
        "From: <sip:alice@example.com>;tag=1928301774\r\n" ++
        "Call-ID: reg-1@pc33.example.com\r\n" ++
        "CSeq: 1 REGISTER\r\n" ++
        "WWW-Authenticate: Digest realm=\"example.com\", nonce=\"abc\"\r\n" ++
        "Content-Length: 0\r\n\r\n";
    var response = try parseResponse(
        std.testing.allocator,
        wire,
        .{ .transport = .stream },
    );
    defer response.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 401), response.status);
    try std.testing.expectEqualStrings("Unauthorized", response.reason);
    try std.testing.expect(response.isClientError());
    try std.testing.expectEqual(wire.len, response.wire_length);
    try response.validate();

    const missing_length =
        "SIP/2.0 200 OK\r\n" ++
        "Via: SIP/2.0/TCP host;branch=z9hG4bK1\r\n" ++
        "To: <sip:a@b>;tag=1\r\n" ++
        "From: <sip:a@b>;tag=2\r\n" ++
        "Call-ID: x\r\n" ++
        "CSeq: 1 REGISTER\r\n\r\n";
    try std.testing.expectError(
        error.ContentLengthRequired,
        parseResponse(
            std.testing.allocator,
            missing_length,
            .{ .transport = .stream },
        ),
    );
}

test "SIP datagram discards trailing bytes after declared body" {
    const wire =
        "MESSAGE sip:bob@example.com SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP host;branch=z9hG4bK1\r\n" ++
        "Max-Forwards: 70\r\n" ++
        "To: <sip:bob@example.com>\r\n" ++
        "From: <sip:alice@example.com>;tag=1\r\n" ++
        "Call-ID: x\r\n" ++
        "CSeq: 1 MESSAGE\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Content-Length: 4\r\n\r\nbodyEXTRA";
    var request = try parseRequest(std.testing.allocator, wire, .{});
    defer request.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("body", request.body);
    try std.testing.expectEqual(@as(usize, 5), request.trailing_bytes);
    try std.testing.expectEqual(wire.len - 5, request.wire_length);
}

test "SIP stream parser skips leading CRLF and preserves next message" {
    const wire = "\r\n" ++ sample_register ++
        "SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n";
    var request = try parseRequest(
        std.testing.allocator,
        wire,
        .{ .transport = .stream },
    );
    defer request.deinit(std.testing.allocator);
    try std.testing.expectEqual(sample_register.len + 2, request.wire_length);
    try std.testing.expect(request.trailing_bytes > 0);

    const next_wire = wire[request.wire_length..];
    var response = try parseResponse(
        std.testing.allocator,
        next_wire,
        .{ .transport = .stream },
    );
    defer response.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u16, 200), response.status);
}

test "SIP renderer round-trips request, response and non-2xx ACK" {
    const allocator = std.testing.allocator;
    const request_wire = try renderRequest(allocator, .{
        .method = "INVITE",
        .request_uri = "sip:bob@example.com",
        .headers = &.{
            .{
                .name = "Via",
                .value = "SIP/2.0/UDP pc33.example.com;branch=z9hG4bK776asdhds",
            },
            .{ .name = "Max-Forwards", .value = "70" },
            .{ .name = "To", .value = "<sip:bob@example.com>" },
            .{ .name = "From", .value = "<sip:alice@example.com>;tag=1928301774" },
            .{ .name = "Call-ID", .value = "call-1@pc33.example.com" },
            .{ .name = "CSeq", .value = "314159 INVITE" },
            .{ .name = "Contact", .value = "<sip:alice@pc33.example.com>" },
            .{ .name = "Content-Type", .value = "application/sdp" },
        },
        .body = "v=0\r\n",
    });
    defer allocator.free(request_wire);
    var invite = try parseRequest(allocator, request_wire, .{});
    defer invite.deinit(allocator);
    try invite.validate();
    try std.testing.expectEqual(method.MethodKind.invite, invite.methodKind());

    const response_wire = try renderResponse(allocator, .{
        .status = 486,
        .reason = reasonPhrase(486),
        .headers = &.{
            .{
                .name = "Via",
                .value = "SIP/2.0/UDP pc33.example.com;branch=z9hG4bK776asdhds",
            },
            .{ .name = "To", .value = "<sip:bob@example.com>;tag=a6c85cf" },
            .{ .name = "From", .value = "<sip:alice@example.com>;tag=1928301774" },
            .{ .name = "Call-ID", .value = "call-1@pc33.example.com" },
            .{ .name = "CSeq", .value = "314159 INVITE" },
        },
    });
    defer allocator.free(response_wire);
    var response = try parseResponse(allocator, response_wire, .{});
    defer response.deinit(allocator);
    try response.validate();

    const ack_wire = try renderAckForNon2xx(allocator, &invite, &response);
    defer allocator.free(ack_wire);
    var ack = try parseRequest(allocator, ack_wire, .{});
    defer ack.deinit(allocator);
    try std.testing.expectEqualStrings("ACK", ack.method);
    try std.testing.expectEqualStrings("sip:bob@example.com", ack.request_uri);
    try std.testing.expectEqual(@as(u32, 314159), (try ack.cseq()).sequence);
    try std.testing.expectEqualStrings("ACK", (try ack.cseq()).method);
    try std.testing.expectEqualStrings(
        "<sip:bob@example.com>;tag=a6c85cf",
        ack.header("To").?,
    );
    try ack.validate();
}

test "SIP parser rejects malformed, truncated and oversized messages" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(
        error.Incomplete,
        parseRequest(allocator, "INVITE sip:bob@example.com SIP/2.0\r\n", .{}),
    );
    try std.testing.expectError(
        error.UnsupportedVersion,
        parseRequest(allocator, "INVITE sip:bob@example.com SIP/3.0\r\n\r\n", .{}),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        parseRequest(allocator, "INVITE sip:b@c SIP/2.0\r\nBadHeader\r\n\r\n", .{}),
    );
    try std.testing.expectError(
        error.DuplicateHeader,
        parseResponse(
            allocator,
            "SIP/2.0 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
            .{},
        ),
    );
    try std.testing.expectError(
        error.BodyTooLarge,
        parseRequest(
            allocator,
            "MESSAGE sip:b@c SIP/2.0\r\nContent-Type: text/plain\r\n" ++
                "Content-Length: 17\r\n\r\n0123456789abcdefg",
            .{ .max_body_bytes = 16 },
        ),
    );
    try std.testing.expectError(
        error.ManagedHeader,
        renderRequest(allocator, .{
            .method = "REGISTER",
            .request_uri = "sip:registrar.example.com",
            .headers = &.{
                .{ .name = "Content-Length", .value = "0" },
            },
        }),
    );
    try std.testing.expectError(
        error.InvalidHeaderValue,
        renderRequest(allocator, .{
            .method = "REGISTER",
            .request_uri = "sip:registrar.example.com",
            .headers = &.{
                .{ .name = "User-Agent", .value = "bad\r\nInjected: yes" },
            },
        }),
    );
    try std.testing.expectError(
        error.ProtocolViolation,
        parseRequest(
            allocator,
            "REGISTER sip:example.com SIP/2.0\r\n continued\r\n\r\n",
            .{},
        ),
    );
    try std.testing.expectError(
        error.MissingContentType,
        parseRequest(
            allocator,
            "MESSAGE sip:b@example.com SIP/2.0\r\nContent-Length: 1\r\n\r\nx",
            .{},
        ),
    );
    try std.testing.expectError(
        error.InvalidHeaderValue,
        parseRequest(
            allocator,
            "MESSAGE sip:b@example.com SIP/2.0\r\nX-Bad: \xff\r\n" ++
                "Content-Length: 0\r\n\r\n",
            .{},
        ),
    );
}

test "SIP semantic validation detects missing and inconsistent headers" {
    const allocator = std.testing.allocator;
    var request = try parseRequest(allocator, sample_register, .{});
    defer request.deinit(allocator);
    try request.validate();
    try std.testing.expectEqualStrings(
        "z9hG4bK776asdhds",
        try request.viaBranch(),
    );

    const missing_tag =
        "REGISTER sip:registrar.example.com SIP/2.0\r\n" ++
        "Via: SIP/2.0/UDP pc33.example.com;branch=z9hG4bK1\r\n" ++
        "Max-Forwards: 70\r\n" ++
        "To: <sip:alice@example.com>\r\n" ++
        "From: <sip:alice@example.com>\r\n" ++
        "Call-ID: x\r\n" ++
        "CSeq: 1 REGISTER\r\n" ++
        "Content-Length: 0\r\n\r\n";
    var invalid = try parseRequest(allocator, missing_tag, .{});
    defer invalid.deinit(allocator);
    try std.testing.expectError(error.MissingRequiredHeader, invalid.validate());
}

test "SIP parsed messages own copied input and body storage" {
    const allocator = std.testing.allocator;
    const wire = try allocator.dupe(
        u8,
        "MESSAGE sip:bob@example.com SIP/2.0\r\n" ++
            "Via: SIP/2.0/UDP host;branch=z9hG4bKown\r\n" ++
            "Max-Forwards: 70\r\n" ++
            "To: <sip:bob@example.com>\r\n" ++
            "From: <sip:alice@example.com>;tag=1\r\n" ++
            "Call-ID: own@host\r\n" ++
            "CSeq: 1 MESSAGE\r\n" ++
            "X-Trace: trace-123\r\n" ++
            "Content-Type: text/plain\r\n" ++
            "Content-Length: 7\r\n\r\npayload",
    );
    var request = try parseRequest(allocator, wire, .{});
    defer request.deinit(allocator);
    allocator.free(wire);

    const wipe = try allocator.alloc(u8, request.wire_length);
    defer allocator.free(wipe);
    @memset(wipe, 'Z');

    try std.testing.expectEqualStrings("MESSAGE", request.method);
    try std.testing.expectEqualStrings("sip:bob@example.com", request.request_uri);
    try std.testing.expectEqual(@as(usize, 1), request.headerCount("X-Trace"));
    for (request.headers) |header| {
        if (headers_mod.headerNameEql(header.name, "X-Trace")) {
            try std.testing.expectEqualStrings("X-Trace", header.name);
        }
    }
    try std.testing.expectEqualStrings("trace-123", request.header("X-Trace").?);
    try std.testing.expectEqualStrings("payload", request.body);
}
