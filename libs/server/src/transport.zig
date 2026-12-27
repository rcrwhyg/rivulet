const std = @import("std");
const core = @import("rivulet-core");
const net = @import("rivulet-net");
const observability = @import("rivulet-observability");
const http = @import("http.zig");
const router_mod = @import("router.zig");

pub const HttpRequest = http.HttpRequest;
pub const Response = http.Response;
pub const ControlServer = router_mod.ControlServer;

/// The only component allowed to connect Control API state to a socket.
/// This adapter owns framing and connection lifecycle; the router remains
/// sans-I/O and independently testable.
pub const ControlTransport = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    listener: net.TcpListener,
    server: *ControlServer,

    pub fn listen(
        allocator: std.mem.Allocator,
        io: std.Io,
        address: net.Address,
        server: *ControlServer,
    ) net.Address.ListenError!ControlTransport {
        const listener = try net.TcpListener.listen(io, address, .{});
        return .{
            .allocator = allocator,
            .io = io,
            .listener = listener,
            .server = server,
        };
    }

    pub fn localAddress(self: *const ControlTransport) net.Address {
        return self.listener.localAddress();
    }

    pub fn fileDescriptor(self: *const ControlTransport) std.posix.fd_t {
        return self.listener.server.socket.handle;
    }

    /// Waits until a connection is ready or timeout_ns elapses. The short poll
    /// window lets signal handlers and control-plane shutdown flags be observed
    /// while the listener is otherwise idle.
    pub fn acceptReady(self: *ControlTransport, timeout_ms: i32) !?u16 {
        if (@import("builtin").os.tag == .windows) return try self.serveOnce();
        var fds: [1]std.posix.pollfd = .{.{
            .fd = self.listener.server.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const ready = try std.posix.poll(&fds, timeout_ms);
        if (ready == 0) return null;
        return try self.serveOnce();
    }

    /// Accepts and services one HTTP keep-alive=close request. A production
    /// runner can repeatedly call this method from its selected execution model.
    pub fn serveOnce(self: *ControlTransport) !u16 {
        var session = try self.listener.accept(self.io, core.StableId.zero);
        defer session.close(self.io);

        const raw = try self.readRequest(&session);
        defer self.allocator.free(raw);
        const request = try http.parseRequest(raw, self.server.config.limits.max_http_body);
        if (ControlServer.isEventStreamPath(request.path())) {
            return try self.serveEventStream(&session, request);
        }
        var response = try self.server.handle(request);
        defer response.deinit(self.allocator);

        const header = try renderResponseHeader(self.allocator, response);
        defer self.allocator.free(header);
        try session.writeAll(self.io, header);
        try session.writeAll(self.io, response.body);
        return response.status;
    }

    const SseSink = struct {
        io: std.Io,
        session: *net.TcpSession,
        allocator: std.mem.Allocator,
        failed: bool = false,

        fn deliver(pointer: *anyopaque, event: *const observability.EventEnvelope) void {
            const self: *SseSink = @ptrCast(@alignCast(pointer));
            if (self.failed) return;
            var frame: std.Io.Writer.Allocating = .init(self.allocator);
            defer frame.deinit();
            observability.writeSseEvent(event, &frame.writer) catch {
                self.failed = true;
                return;
            };
            self.session.writeAll(self.io, frame.written()) catch {
                self.failed = true;
            };
        }
    };

    fn serveEventStream(self: *ControlTransport, session: *net.TcpSession, request: HttpRequest) !u16 {
        if (try self.server.authorizeRequest(request.authorization)) |status| {
            try self.writeSimpleError(session, status);
            return status;
        }

        var header: std.Io.Writer.Allocating = .init(self.allocator);
        defer header.deinit();
        header.writer.writeAll(
            "HTTP/1.1 200 OK\r\n" ++
                "Content-Type: text/event-stream\r\n" ++
                "Cache-Control: no-cache\r\n" ++
                "Connection: close\r\n\r\n",
        ) catch return error.WriteFailed;
        header.writer.writeAll("retry: 1000\n\n") catch return error.WriteFailed;
        try session.writeAll(self.io, header.written());

        const cursor = parseCursor(request.query());
        for (self.server.events.events.items) |*event| {
            if (event.sequence <= cursor) continue;
            var frame: std.Io.Writer.Allocating = .init(self.allocator);
            defer frame.deinit();
            observability.writeSseEvent(event, &frame.writer) catch return error.WriteFailed;
            try session.writeAll(self.io, frame.written());
        }

        var sink: SseSink = .{
            .io = self.io,
            .session = session,
            .allocator = self.allocator,
        };
        var subscriber: observability.Subscriber = .{
            .pointer = &sink,
            .callback = SseSink.deliver,
        };
        try self.server.events.subscribe(subscriber);
        defer _ = self.server.events.unsubscribe(&subscriber);

        if (std.mem.indexOf(u8, request.query(), "replay_only=true") != null) return 200;

        // The client controls stream lifetime. Closing its write side is the
        // normal disconnect signal; received bytes are ignored by SSE clients.
        while (true) {
            var packet = session.readChunk(self.io, self.allocator, 4096) catch |err| switch (err) {
                error.EndOfStream => break,
                else => return err,
            };
            packet.release();
            if (sink.failed) return error.WriteFailed;
        }
        if (sink.failed) return error.WriteFailed;
        return 200;
    }

    fn writeSimpleError(self: *ControlTransport, session: *net.TcpSession, status: u16) !void {
        const code: []const u8 = if (status == 401) "UNAUTHORIZED" else "FORBIDDEN";
        const body = try std.fmt.allocPrint(
            self.allocator,
            "{{\"error\":{{\"code\":\"{s}\",\"message\":\"event stream authorization failed\",\"retryable\":false,\"trace_id\":\"0\"}}}}",
            .{code},
        );
        defer self.allocator.free(body);
        const wire = try std.fmt.allocPrint(
            self.allocator,
            "HTTP/1.1 {d} {s}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ status, reasonPhrase(status), body.len, body },
        );
        defer self.allocator.free(wire);
        try session.writeAll(self.io, wire);
    }

    fn readRequest(self: *ControlTransport, session: *net.TcpSession) anyerror![]u8 {
        var buffered: std.ArrayListUnmanaged(u8) = .empty;
        defer buffered.deinit(self.allocator);
        const chunk_limit = @min(16 * 1024, self.server.config.limits.max_http_body);

        while (true) {
            if (buffered.items.len > self.server.config.limits.max_http_body + http.max_header_bytes) {
                return error.BodyTooLarge;
            }
            var packet = session.readChunk(self.io, self.allocator, chunk_limit) catch |err| switch (err) {
                error.EndOfStream => return error.Incomplete,
                else => return err,
            };
            defer packet.release();
            try buffered.appendSlice(self.allocator, packet.bytes());
            const request = http.parseRequest(buffered.items, self.server.config.limits.max_http_body) catch |err| switch (err) {
                error.Incomplete => continue,
                else => return err,
            };
            // Ensure no pipelined second request is accepted by this one-shot API.
            if (request.body.ptr + request.body.len != buffered.items.ptr + buffered.items.len) {
                return error.InvalidRequest;
            }
            return buffered.toOwnedSlice(self.allocator);
        }
    }

    pub fn close(self: *ControlTransport) void {
        self.listener.close(self.io);
        self.* = undefined;
    }
};

fn reasonPhrase(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        409 => "Conflict",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Content",
        428 => "Precondition Required",
        500 => "Internal Server Error",
        507 => "Insufficient Storage",
        else => "Unknown",
    };
}

fn parseCursor(query: []const u8) u64 {
    var iterator = std.mem.splitScalar(u8, query, '&');
    while (iterator.next()) |parameter| {
        var pair = std.mem.splitScalar(u8, parameter, '=');
        const key = pair.next() orelse continue;
        const value = pair.next() orelse continue;
        if (std.mem.eql(u8, key, "cursor")) return std.fmt.parseInt(u64, value, 10) catch 0;
    }
    return 0;
}

fn renderResponseHeader(
    allocator: std.mem.Allocator,
    response: Response,
) ![]u8 {
    var header: std.Io.Writer.Allocating = .init(allocator);
    errdefer header.deinit();
    header.writer.print(
        "HTTP/1.1 {d} {s}\r\n",
        .{ response.status, reasonPhrase(response.status) },
    ) catch return error.WriteFailed;
    const no_content = response.status == 204 or response.status == 304;
    if (!no_content and response.content_type.len != 0) {
        header.writer.print("Content-Type: {s}\r\n", .{response.content_type}) catch
            return error.WriteFailed;
    }
    if (response.location) |location| {
        header.writer.print("Location: {s}\r\n", .{location}) catch
            return error.WriteFailed;
    }
    if (response.etag) |etag| {
        header.writer.print("ETag: {s}\r\n", .{etag}) catch
            return error.WriteFailed;
    }
    if (response.link) |link| {
        header.writer.print("Link: {s}\r\n", .{link}) catch
            return error.WriteFailed;
    }
    if (response.accept_post) |accept_post| {
        header.writer.print("Accept-Post: {s}\r\n", .{accept_post}) catch
            return error.WriteFailed;
    }
    if (response.allow) |allow| {
        header.writer.print("Allow: {s}\r\n", .{allow}) catch
            return error.WriteFailed;
    }
    if (response.cors_origin) |origin| {
        header.writer.print("Access-Control-Allow-Origin: {s}\r\n", .{origin}) catch
            return error.WriteFailed;
    }
    if (response.cors_allow_methods) |methods| {
        header.writer.print(
            "Access-Control-Allow-Methods: {s}\r\n",
            .{methods},
        ) catch return error.WriteFailed;
    }
    if (response.cors_allow_headers) |headers| {
        header.writer.print(
            "Access-Control-Allow-Headers: {s}\r\n",
            .{headers},
        ) catch return error.WriteFailed;
    }
    if (response.cors_expose_headers) |headers| {
        header.writer.print(
            "Access-Control-Expose-Headers: {s}\r\n",
            .{headers},
        ) catch return error.WriteFailed;
    }
    if (response.vary_origin) {
        header.writer.writeAll("Vary: Origin\r\n") catch
            return error.WriteFailed;
    }
    if (!no_content) {
        header.writer.print("Content-Length: {d}\r\n", .{response.body.len}) catch
            return error.WriteFailed;
    }
    header.writer.writeAll("Connection: close\r\n\r\n") catch
        return error.WriteFailed;
    return header.toOwnedSlice() catch return error.OutOfMemory;
}

test "control transport renders response location header" {
    const allocator = std.testing.allocator;
    const body = try allocator.dupe(u8, "answer");
    errdefer allocator.free(body);
    var response = Response{
        .status = 201,
        .content_type = "application/sdp",
        .body = body,
        .location = try allocator.dupe(u8, "/v0/whip/stream/resource"),
    };
    defer response.deinit(allocator);
    const header = try renderResponseHeader(allocator, response);
    defer allocator.free(header);
    try std.testing.expect(std.mem.indexOf(u8, header, "HTTP/1.1 201 Created\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, header, "Content-Type: application/sdp\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, header, "Location: /v0/whip/stream/resource\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, header, "Content-Length: 6\r\n") != null);
}

test "control transport renders WHIP headers and empty 204 responses" {
    const allocator = std.testing.allocator;
    const body = try allocator.alloc(u8, 0);
    errdefer allocator.free(body);
    var response = Response{
        .status = 200,
        .content_type = "application/sdp",
        .body = body,
        .etag = try allocator.dupe(u8, "\"resource-etag\""),
        .link = "<urn:ietf:params:whep>; rel=\"profile\"",
        .accept_post = "application/sdp",
        .allow = "OPTIONS, GET, HEAD, PATCH, DELETE",
        .cors_origin = "https://studio.example",
        .cors_allow_methods = "OPTIONS, POST",
        .cors_allow_headers = "Authorization, Content-Type, If-Match",
        .cors_expose_headers = "Location, ETag",
        .vary_origin = true,
    };
    defer response.deinit(allocator);
    const header = try renderResponseHeader(allocator, response);
    defer allocator.free(header);
    try std.testing.expect(std.mem.indexOf(u8, header, "HTTP/1.1 200 OK\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, header, "ETag: \"resource-etag\"\r\n") != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        header,
        "Link: <urn:ietf:params:whep>; rel=\"profile\"\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        header,
        "Accept-Post: application/sdp\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        header,
        "Allow: OPTIONS, GET, HEAD, PATCH, DELETE\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        header,
        "Access-Control-Allow-Origin: https://studio.example\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, header, "Vary: Origin\r\n") != null);

    response.status = 204;
    response.content_type = "";
    allocator.free(response.etag.?);
    response.etag = null;
    const no_content_header = try renderResponseHeader(allocator, response);
    defer allocator.free(no_content_header);
    try std.testing.expect(std.mem.indexOf(
        u8,
        no_content_header,
        "HTTP/1.1 204 No Content\r\n",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, no_content_header, "Content-Type:") == null);
    try std.testing.expect(std.mem.indexOf(u8, no_content_header, "Content-Length:") == null);
}

test "control transport serves an HTTP create request over loopback TCP" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var config = try @import("rivulet-config").parse(std.testing.allocator, @import("rivulet-config").example_json);
    defer config.deinit();
    var prng = std.Random.DefaultPrng.init(2036);
    var events = @import("rivulet-observability").EventBus.init(std.testing.allocator, 32, prng.random());
    defer events.deinit();
    var metrics = @import("rivulet-observability").MetricRegistry.init(std.testing.allocator);
    defer metrics.deinit();
    var registry = @import("registry.zig").Registry.init(std.testing.allocator, config.limits.max_streams, config.limits.max_sessions_per_stream, config.limits.max_tracks_per_stream, prng.random(), &events);
    defer registry.deinit();
    var server = ControlServer.init(std.testing.allocator, &config, &registry, &events, &metrics);

    var transport = try ControlTransport.listen(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, &server);
    const address = transport.localAddress();

    var client = try net.TcpSession.connect(io, address, core.StableId{ .high = 0x20, .low = 0x26 });
    const body = "{\"tenant\":\"tenant\",\"namespace\":\"live\",\"stream_id\":\"http-camera\"}";
    const request = try std.fmt.allocPrint(
        std.testing.allocator,
        "POST /v0/streams HTTP/1.1\r\nAuthorization: Bearer {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ config.control.auth_token, body.len, body },
    );
    defer std.testing.allocator.free(request);
    try client.writeAll(io, request);
    try client.startDrain(io);

    const status = try transport.serveOnce();
    try std.testing.expectEqual(@as(u16, 201), status);

    var response_bytes: std.ArrayListUnmanaged(u8) = .empty;
    defer response_bytes.deinit(std.testing.allocator);
    var data: [1][]u8 = .{try std.testing.allocator.alloc(u8, 4096)};
    defer std.testing.allocator.free(data[0]);
    while (true) {
        const count = try client.stream.read(io, &data);
        if (count == 0) break;
        try response_bytes.appendSlice(std.testing.allocator, data[0][0..count]);
    }
    client.close(io);
    try std.testing.expect(std.mem.startsWith(u8, response_bytes.items, "HTTP/1.1 201 Created\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, response_bytes.items, "\"stream_id\":\"http-camera\"") != null);

    // Reuse one Threaded Io instance: repeated init/deinit in one test process
    // installs/restores global POSIX signal handlers and is not a supported
    // multi-instance pattern.
    const subject = try @import("rivulet-observability").EventSubject.init("tenant", "live", "sse");
    _ = try events.publish(.stream_created, subject, "replayed", 1);
    var sse_transport = try ControlTransport.listen(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, &server);
    var sse_client = try net.TcpSession.connect(io, sse_transport.localAddress(), core.StableId{ .high = 0x20, .low = 0x27 });
    const sse_request = try std.fmt.allocPrint(
        std.testing.allocator,
        "GET /v0/events/stream?cursor=0&replay_only=true HTTP/1.1\r\nAuthorization: Bearer {s}\r\nConnection: close\r\n\r\n",
        .{config.control.auth_token},
    );
    defer std.testing.allocator.free(sse_request);
    try sse_client.writeAll(io, sse_request);
    try sse_client.startDrain(io);
    const sse_status = try sse_transport.serveOnce();
    try std.testing.expectEqual(@as(u16, 200), sse_status);

    var sse_bytes: std.ArrayListUnmanaged(u8) = .empty;
    defer sse_bytes.deinit(std.testing.allocator);
    while (true) {
        const count = try sse_client.stream.read(io, &data);
        if (count == 0) break;
        try sse_bytes.appendSlice(std.testing.allocator, data[0][0..count]);
    }
    sse_client.close(io);
    sse_transport.close();
    try std.testing.expect(std.mem.indexOf(u8, sse_bytes.items, "Content-Type: text/event-stream") != null);
    try std.testing.expect(std.mem.indexOf(u8, sse_bytes.items, "event: rivulet.stream.created") != null);
    try std.testing.expect(std.mem.indexOf(u8, sse_bytes.items, "\"stream_id\":\"sse\"") != null);

    transport.close();
}
