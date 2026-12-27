const std = @import("std");
const builtin = @import("builtin");
const core = @import("rivulet-core");
const net = @import("rivulet-net");
const http = @import("http.zig");
const onvif = @import("onvif.zig");

pub const Stats = struct {
    onvif: onvif.Stats = .{},
    http_requests_received: u64 = 0,
    http_responses_sent: u64 = 0,
    http_parse_errors: u64 = 0,
    discovery_datagrams_received: u64 = 0,
    discovery_responses_sent: u64 = 0,
    discovery_send_errors: u64 = 0,
};

pub const Config = struct {
    service: onvif.Config,
    http_listen: net.Address,
    discovery_listen: ?net.Address = null,
    discovery_group: ?net.Address = null,
};

const MulticastRequest = extern struct {
    multiaddr: u32,
    interface: u32,
};

/// Transport adapter for the sans-I/O ONVIF core. The HTTP listener owns one
/// connection at a time and the optional UDP socket serves WS-Discovery Probe
/// datagrams. Protocol parsing, authentication and timers stay in
/// `OnvifService`.
pub const OnvifServer = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    service: onvif.OnvifService,
    http_listener: net.TcpListener,
    discovery_socket: ?net.UdpSession = null,
    discovery_group: ?net.Address = null,
    maximum_message_bytes: usize,
    next_connection_id: u64 = 1,
    stats_state: Stats = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
        random_seed: [std.Random.DefaultCsprng.secret_seed_length]u8,
    ) !OnvifServer {
        try validateTransportConfig(config);
        var http_listener = try net.TcpListener.listen(
            io,
            config.http_listen,
            .{},
        );
        errdefer http_listener.close(io);

        var service_config = config.service;
        service_config.http_port = http_listener.localAddress().getPort();
        const wall_seconds = readWallClockUs(io) / std.time.us_per_s;
        const app_instance_id: u32 = @intCast(@min(
            wall_seconds,
            @as(u64, std.math.maxInt(u32)),
        ));
        var service = try onvif.OnvifService.init(
            allocator,
            service_config,
            random_seed,
            app_instance_id,
        );
        errdefer service.deinit();

        var discovery_socket: ?net.UdpSession = null;
        errdefer if (discovery_socket) |*socket| socket.close(io);
        if (config.discovery_listen) |address| {
            discovery_socket = try net.UdpSession.bind(
                io,
                address,
                .{ .high = 0x4f4e_5646, .low = 0x0001 },
                .{
                    .allow_broadcast = true,
                    .ip6_only = switch (address) {
                        .ip4 => null,
                        .ip6 => false,
                    },
                },
            );
        }
        if (config.discovery_group) |group| {
            const socket = if (discovery_socket) |*value|
                value
            else
                return error.InvalidConfiguration;
            try joinMulticastGroup(socket, group);
        }
        return .{
            .allocator = allocator,
            .io = io,
            .service = service,
            .http_listener = http_listener,
            .discovery_socket = discovery_socket,
            .discovery_group = config.discovery_group,
            .maximum_message_bytes = service_config.maximum_message_bytes,
        };
    }

    pub fn deinit(self: *OnvifServer) void {
        if (self.discovery_socket) |*socket| socket.close(self.io);
        self.http_listener.close(self.io);
        self.service.deinit();
        self.* = undefined;
    }

    pub fn httpAddress(self: *const OnvifServer) net.Address {
        return self.http_listener.localAddress();
    }

    pub fn httpFileDescriptor(self: *const OnvifServer) std.posix.fd_t {
        return self.http_listener.server.socket.handle;
    }

    pub fn discoveryAddress(self: *const OnvifServer) ?net.Address {
        if (self.discovery_socket) |socket| return socket.localAddress();
        return null;
    }

    pub fn discoveryFileDescriptor(
        self: *const OnvifServer,
    ) ?std.posix.fd_t {
        if (self.discovery_socket) |socket| return socket.socket.handle;
        return null;
    }

    pub fn stats(self: *const OnvifServer) Stats {
        var result = self.stats_state;
        result.onvif = self.service.stats();
        return result;
    }

    pub fn nextTimerDeadlineUs(self: *const OnvifServer) ?u64 {
        return self.service.nextTimerDeadlineUs();
    }

    pub fn pollTimers(self: *OnvifServer, now_us: u64) void {
        self.service.pollTimers(now_us);
    }

    pub fn announceHello(self: *OnvifServer) !void {
        try self.announce(true);
    }

    pub fn announceBye(self: *OnvifServer) !void {
        try self.announce(false);
    }

    pub fn receiveDiscovery(self: *OnvifServer) !bool {
        const socket = if (self.discovery_socket) |*value| value else return false;
        var received = try socket.receive(
            self.io,
            self.allocator,
            self.maximum_message_bytes,
        );
        defer received.packet.release();
        self.stats_state.discovery_datagrams_received += 1;
        const response_optional = try self.service.handleDiscovery(
            self.allocator,
            received.packet.bytes(),
        );
        const response = response_optional orelse return false;
        defer self.allocator.free(response);
        socket.send(self.io, received.source, response) catch |err| {
            self.stats_state.discovery_send_errors += 1;
            return err;
        };
        self.stats_state.discovery_responses_sent += 1;
        return true;
    }

    pub fn serveOnce(self: *OnvifServer, now_us: u64) !u16 {
        var session = try self.http_listener.accept(
            self.io,
            .{
                .high = 0x4f4e_5648,
                .low = self.next_connection_id,
            },
        );
        self.next_connection_id +%= 1;
        defer session.close(self.io);

        const max_request_bytes = self.maximum_message_bytes +
            http.max_header_bytes + 4;
        var request_buffer: std.ArrayListUnmanaged(u8) = .empty;
        defer request_buffer.deinit(self.allocator);
        var parsed: http.HttpRequest = undefined;
        while (true) {
            if (request_buffer.items.len > max_request_bytes) {
                self.stats_state.http_parse_errors += 1;
                try self.writeSimpleError(&session, 413, "");
                return 413;
            }
            const read_limit = @min(
                16 * 1024,
                max_request_bytes - request_buffer.items.len + 1,
            );
            var packet = session.readChunk(
                self.io,
                self.allocator,
                read_limit,
            ) catch |err| switch (err) {
                error.EndOfStream => return error.Incomplete,
                error.MessageOversize => {
                    self.stats_state.http_parse_errors += 1;
                    try self.writeSimpleError(&session, 413, "");
                    return 413;
                },
                else => return err,
            };
            defer packet.release();
            if (request_buffer.items.len + packet.bytes().len >
                max_request_bytes)
            {
                self.stats_state.http_parse_errors += 1;
                try self.writeSimpleError(&session, 413, "");
                return 413;
            }
            try request_buffer.appendSlice(
                self.allocator,
                packet.bytes(),
            );
            parsed = http.parseRequest(
                request_buffer.items,
                self.maximum_message_bytes,
            ) catch |err| switch (err) {
                error.Incomplete => continue,
                error.UnsupportedMethod => {
                    self.stats_state.http_parse_errors += 1;
                    try self.writeSimpleError(&session, 405, "POST");
                    return 405;
                },
                error.BodyTooLarge => {
                    self.stats_state.http_parse_errors += 1;
                    try self.writeSimpleError(&session, 413, "");
                    return 413;
                },
                else => {
                    self.stats_state.http_parse_errors += 1;
                    try self.writeSimpleError(&session, 400, "");
                    return 400;
                },
            };
            const request_end = parsed.body.ptr +
                parsed.body.len - request_buffer.items.ptr;
            if (request_end != request_buffer.items.len) {
                self.stats_state.http_parse_errors += 1;
                try self.writeSimpleError(&session, 400, "");
                return 400;
            }
            break;
        }

        self.stats_state.http_requests_received += 1;
        const wall_clock_us = readWallClockUs(self.io);
        var response = try self.service.handleHttp(
            self.allocator,
            .{
                .method = parsed.method,
                .target = parsed.target,
                .content_type = parsed.content_type,
                .authorization = parsed.authorization,
                .body = parsed.body,
            },
            now_us,
            wall_clock_us,
        );
        defer response.deinit(self.allocator);
        try self.writeResponse(&session, &response);
        self.stats_state.http_responses_sent += 1;
        return response.status;
    }

    fn announce(self: *OnvifServer, hello: bool) !void {
        const group = self.discovery_group orelse return;
        const socket = if (self.discovery_socket) |*value| value else return;
        const message = if (hello)
            try self.service.buildHello(self.allocator)
        else
            try self.service.buildBye(self.allocator);
        defer self.allocator.free(message);
        try socket.send(self.io, group, message);
    }

    fn writeResponse(
        self: *OnvifServer,
        session: *net.TcpSession,
        response: *const onvif.Response,
    ) !void {
        var header: std.Io.Writer.Allocating = .init(self.allocator);
        defer header.deinit();
        header.writer.print(
            "HTTP/1.1 {d} {s}\r\n",
            .{ response.status, reasonPhrase(response.status) },
        ) catch return error.OutOfMemory;
        if (response.content_type.len != 0) {
            header.writer.print(
                "Content-Type: {s}\r\n",
                .{response.content_type},
            ) catch return error.OutOfMemory;
        }
        for (response.headers.items) |item| {
            header.writer.print(
                "{s}: {s}\r\n",
                .{ item.name, item.value },
            ) catch return error.OutOfMemory;
        }
        header.writer.print(
            "Content-Length: {d}\r\nConnection: close\r\n\r\n",
            .{response.body.len},
        ) catch return error.OutOfMemory;
        try session.writeAll(self.io, header.written());
        if (response.body.len != 0) {
            try session.writeAll(self.io, response.body);
        }
    }

    fn writeSimpleError(
        self: *OnvifServer,
        session: *net.TcpSession,
        status: u16,
        allow: []const u8,
    ) !void {
        var header: std.Io.Writer.Allocating = .init(self.allocator);
        defer header.deinit();
        header.writer.print(
            "HTTP/1.1 {d} {s}\r\n",
            .{ status, reasonPhrase(status) },
        ) catch return error.OutOfMemory;
        if (allow.len != 0) {
            header.writer.print(
                "Allow: {s}\r\n",
                .{allow},
            ) catch return error.OutOfMemory;
        }
        header.writer.writeAll(
            "Content-Length: 0\r\nConnection: close\r\n\r\n",
        ) catch return error.OutOfMemory;
        try session.writeAll(self.io, header.written());
    }
};

fn validateTransportConfig(config: Config) !void {
    if (config.discovery_group) |group| {
        if (config.discovery_listen == null) {
            return error.InvalidConfiguration;
        }
        switch (group) {
            .ip6 => return error.InvalidConfiguration,
            .ip4 => |ip4| {
                if (!isMulticastIpv4(ip4.bytes)) {
                    return error.InvalidConfiguration;
                }
            },
        }
        switch (config.discovery_listen.?) {
            .ip6 => return error.InvalidConfiguration,
            .ip4 => {},
        }
    }
}

fn isMulticastIpv4(bytes: [4]u8) bool {
    return bytes[0] >= 224 and bytes[0] <= 239;
}

fn ip4BytesToU32(bytes: [4]u8) u32 {
    const pointer: *align(1) const u32 = @ptrCast(&bytes);
    return pointer.*;
}

fn joinMulticastGroup(
    socket: *net.UdpSession,
    group: net.Address,
) !void {
    if (comptime builtin.target.os.tag != .linux and
        !builtin.target.os.tag.isDarwin())
    {
        return error.UnsupportedPlatform;
    }
    const ip4 = switch (group) {
        .ip4 => |value| value,
        .ip6 => return error.InvalidConfiguration,
    };
    switch (socket.localAddress()) {
        .ip6 => return error.InvalidConfiguration,
        .ip4 => {},
    }
    var request: MulticastRequest = .{
        .multiaddr = ip4BytesToU32(ip4.bytes),
        .interface = 0,
    };
    try std.posix.setsockopt(
        socket.socket.handle,
        std.posix.IPPROTO.IP,
        std.posix.IP.ADD_MEMBERSHIP,
        std.mem.asBytes(&request),
    );
}

fn reasonPhrase(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        500 => "Internal Server Error",
        else => "Unknown",
    };
}

fn readWallClockUs(io: std.Io) u64 {
    const nanoseconds = std.Io.Clock.real.now(io).nanoseconds;
    if (nanoseconds <= 0) return 0;
    const microseconds = @divTrunc(nanoseconds, std.time.ns_per_us);
    return @intCast(@min(
        microseconds,
        @as(i96, std.math.maxInt(u64)),
    ));
}

fn serverTestConfig() onvif.Config {
    return .{
        .advertised_host = "127.0.0.1",
        .http_port = 0,
        .device_uuid = "urn:uuid:11111111-2222-4333-8444-555555555555",
        .device_name = "Rivulet Test",
        .manufacturer = "Rivulet",
        .model = "Rivulet Media Server",
        .firmware_version = "0.1.0",
        .serial_number = "rivulet-test",
        .hardware_id = "rivulet-test",
        .location = "local",
        .stream_uri = "rtsp://127.0.0.1:8554/live",
        .profile_token = "profile_main",
        .profile_name = "Rivulet Main",
        .username = "admin",
        .password = "secret",
        .realm = "rivulet",
    };
}

test "ONVIF HTTP server serves SOAP capabilities over loopback TCP" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try OnvifServer.init(
        allocator,
        io,
        .{
            .service = serverTestConfig(),
            .http_listen = .{ .ip4 = .loopback(0) },
        },
        @splat(0x44),
    );
    defer server.deinit();

    const body =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" ++
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">" ++
        "<s:Body><tds:GetCapabilities " ++
        "xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"/>" ++
        "</s:Body></s:Envelope>";
    const request = try allocator.print(
        "POST /onvif/device_service HTTP/1.1\r\n" ++
            "Host: 127.0.0.1\r\n" ++
            "Content-Type: application/soap+xml; charset=utf-8\r\n" ++
            "Content-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ body.len, body },
    );
    defer allocator.free(request);

    var client = try net.TcpSession.connect(
        io,
        server.httpAddress(),
        core.StableId{ .high = 0x4f4e, .low = 0x0001 },
    );
    defer client.close(io);
    try client.writeAll(io, request);
    try client.startDrain(io);
    try std.testing.expectEqual(@as(u16, 200), try server.serveOnce(1_000));

    var response: std.ArrayListUnmanaged(u8) = .empty;
    defer response.deinit(allocator);
    var buffer: [4_096]u8 = undefined;
    while (true) {
        const count = client.readSome(io, &buffer) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        try response.appendSlice(allocator, buffer[0..count]);
    }
    try std.testing.expect(std.mem.startsWith(
        u8,
        response.items,
        "HTTP/1.1 200 OK\r\n",
    ));
    try std.testing.expect(std.mem.indexOf(
        u8,
        response.items,
        "GetCapabilitiesResponse",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        response.items,
        "/onvif/media_service",
    ) != null);
    try std.testing.expectEqual(
        @as(u64, 1),
        server.stats().http_requests_received,
    );
}

test "ONVIF discovery adapter replies to a unicast Probe over loopback UDP" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try OnvifServer.init(
        allocator,
        io,
        .{
            .service = serverTestConfig(),
            .http_listen = .{ .ip4 = .loopback(0) },
            .discovery_listen = .{ .ip4 = .loopback(0) },
        },
        @splat(0x45),
    );
    defer server.deinit();
    const discovery_address = server.discoveryAddress() orelse
        return error.TestExpectedDiscoveryAddress;

    var client = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        core.StableId{ .high = 0x4f4e, .low = 0x0002 },
        .{},
    );
    defer client.close(io);
    const probe =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" ++
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" " ++
        "xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" " ++
        "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" " ++
        "xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\">" ++
        "<s:Header><a:Action>" ++
        "http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe" ++
        "</a:Action><a:MessageID>urn:uuid:probe-1</a:MessageID>" ++
        "</s:Header><s:Body><d:Probe><d:Types>" ++
        "dn:NetworkVideoTransmitter</d:Types></d:Probe>" ++
        "</s:Body></s:Envelope>";
    try client.send(io, discovery_address, probe);
    try std.testing.expect(try server.receiveDiscovery());

    var reply = try client.receive(io, allocator, 65_535);
    defer reply.packet.release();
    try std.testing.expect(std.mem.indexOf(
        u8,
        reply.packet.bytes(),
        "ProbeMatches",
    ) != null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        reply.packet.bytes(),
        "urn:uuid:11111111-2222-4333-8444-555555555555",
    ) != null);
    try std.testing.expectEqual(
        @as(u64, 1),
        server.stats().discovery_datagrams_received,
    );
    try std.testing.expectEqual(
        @as(u64, 1),
        server.stats().discovery_responses_sent,
    );
}
