const std = @import("std");
const net = @import("rivulet-net");
const sip = @import("rivulet_sip");
const endpoint_mod = @import("sip_endpoint.zig");

pub const max_tcp_connections: usize = 64;
pub const max_message_size: usize = 65_535;

pub const Config = struct {
    endpoint: endpoint_mod.Config,
    udp_listen: ?net.Address = null,
    tcp_listen: ?net.Address = null,
    maximum_message_size: usize = 65_535,
    maximum_tcp_connections: usize = 32,
};

pub const Stats = struct {
    endpoint: endpoint_mod.Stats = .{},
    udp_datagrams_received: u64 = 0,
    udp_datagrams_sent: u64 = 0,
    tcp_connections_accepted: u64 = 0,
    tcp_connections_closed: u64 = 0,
    tcp_messages_received: u64 = 0,
    tcp_messages_sent: u64 = 0,
    udp_responses_received: u64 = 0,
    tcp_responses_received: u64 = 0,
    parse_errors: u64 = 0,
    tcp_responses_dropped: u64 = 0,
};

const TcpConnection = struct {
    id: u64,
    session: net.TcpSession,
    read_buffer: []u8,
    read_used: usize = 0,
};

pub const SipServer = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    endpoint: endpoint_mod.SipEndpoint,
    udp_socket: ?net.UdpSession = null,
    tcp_listener: ?net.TcpListener = null,
    tcp_connections: std.ArrayListUnmanaged(*TcpConnection) = .empty,
    maximum_message_size: usize,
    maximum_tcp_connections: usize,
    next_tcp_connection_id: u64 = 1,
    stats_state: Stats = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
        random_seed: [std.Random.DefaultCsprng.secret_seed_length]u8,
    ) !SipServer {
        try validateConfig(config);
        var endpoint = try endpoint_mod.SipEndpoint.init(
            allocator,
            config.endpoint,
            random_seed,
        );
        errdefer endpoint.deinit();

        var udp_socket: ?net.UdpSession = null;
        errdefer if (udp_socket) |*socket| socket.close(io);
        if (config.udp_listen) |address| {
            udp_socket = try net.UdpSession.bind(
                io,
                address,
                .{ .high = 0x5349_5055, .low = 0x0001 },
                .{
                    .ip6_only = switch (address) {
                        .ip4 => null,
                        .ip6 => false,
                    },
                },
            );
        }
        var tcp_listener: ?net.TcpListener = null;
        errdefer if (tcp_listener) |*listener| listener.close(io);
        if (config.tcp_listen) |address| {
            tcp_listener = try net.TcpListener.listen(io, address, .{});
        }
        return .{
            .allocator = allocator,
            .io = io,
            .endpoint = endpoint,
            .udp_socket = udp_socket,
            .tcp_listener = tcp_listener,
            .maximum_message_size = config.maximum_message_size,
            .maximum_tcp_connections = config.maximum_tcp_connections,
        };
    }

    pub fn deinit(self: *SipServer) void {
        var index = self.tcp_connections.items.len;
        while (index > 0) {
            index -= 1;
            self.closeTcpConnectionAt(index);
        }
        self.tcp_connections.deinit(self.allocator);
        if (self.tcp_listener) |*listener| listener.close(self.io);
        if (self.udp_socket) |*socket| socket.close(self.io);
        self.endpoint.deinit();
        self.* = undefined;
    }

    pub fn udpAddress(self: *const SipServer) ?net.Address {
        if (self.udp_socket) |socket| return socket.localAddress();
        return null;
    }

    pub fn udpFileDescriptor(self: *const SipServer) ?std.posix.fd_t {
        if (self.udp_socket) |socket| return socket.socket.handle;
        return null;
    }

    pub fn tcpAddress(self: *const SipServer) ?net.Address {
        if (self.tcp_listener) |listener| return listener.localAddress();
        return null;
    }

    pub fn tcpListenerFileDescriptor(
        self: *const SipServer,
    ) ?std.posix.fd_t {
        if (self.tcp_listener) |listener| {
            return listener.server.socket.handle;
        }
        return null;
    }

    pub fn tcpConnectionCount(self: *const SipServer) usize {
        return self.tcp_connections.items.len;
    }

    pub fn tcpConnectionFileDescriptor(
        self: *const SipServer,
        index: usize,
    ) ?std.posix.fd_t {
        if (index >= self.tcp_connections.items.len) return null;
        return self.tcp_connections.items[index].session.stream.socket.handle;
    }

    pub fn closeTcpConnection(self: *SipServer, index: usize) void {
        if (index >= self.tcp_connections.items.len) return;
        self.closeTcpConnectionAt(index);
    }

    pub fn stats(self: *const SipServer) Stats {
        var result = self.stats_state;
        result.endpoint = self.endpoint.stats();
        return result;
    }

    pub fn setMessageHandler(
        self: *SipServer,
        handler: ?endpoint_mod.MessageHandler,
    ) void {
        self.endpoint.setMessageHandler(handler);
    }

    pub fn setAllowRegisteredMessageWithoutAuth(
        self: *SipServer,
        allow: bool,
    ) void {
        self.endpoint.setAllowRegisteredMessageWithoutAuth(allow);
    }

    pub fn sendMessageToRegistered(
        self: *SipServer,
        from_user: []const u8,
        to_user: []const u8,
        content_type: []const u8,
        body: []const u8,
        now_us: u64,
    ) !endpoint_mod.StartMessageResult {
        var udp_buffer: [128]u8 = undefined;
        var tcp_buffer: [128]u8 = undefined;
        const udp_sent_by: ?[]const u8 = if (self.udpAddress()) |address|
            try std.fmt.bufPrint(&udp_buffer, "{f}", .{address})
        else
            null;
        const tcp_sent_by: ?[]const u8 = if (self.tcpAddress()) |address|
            try std.fmt.bufPrint(&tcp_buffer, "{f}", .{address})
        else
            null;
        var outbounds: std.ArrayListUnmanaged(endpoint_mod.Outbound) = .empty;
        defer freeOutbounds(self.allocator, &outbounds);
        const result = try self.endpoint.startMessageToRegistered(
            from_user,
            to_user,
            content_type,
            body,
            udp_sent_by,
            tcp_sent_by,
            now_us,
            &outbounds,
        );
        if (result == .queued) try self.sendOutbounds(&outbounds);
        return result;
    }

    pub fn nextTimerDeadlineUs(self: *const SipServer) ?u64 {
        return self.endpoint.nextTimerDeadlineUs();
    }

    pub fn receiveAndDispatchUdp(
        self: *SipServer,
        now_us: u64,
    ) !bool {
        const socket = if (self.udp_socket) |*value| value else return false;
        var received = try socket.receive(
            self.io,
            self.allocator,
            self.maximum_message_size,
        );
        defer received.packet.release();
        self.stats_state.udp_datagrams_received += 1;
        return self.dispatchDatagram(
            received.packet.bytes(),
            received.source,
            now_us,
        );
    }

    pub fn acceptTcpConnection(self: *SipServer) !bool {
        if (self.tcp_listener == null) return false;
        var session = try self.tcp_listener.?.accept(
            self.io,
            .{ .high = 0x5349_5054, .low = self.next_tcp_connection_id },
        );
        self.next_tcp_connection_id +%= 1;
        errdefer session.close(self.io);
        if (self.tcp_connections.items.len >= self.maximum_tcp_connections) {
            session.close(self.io);
            return false;
        }
        const read_buffer = try self.allocator.alloc(
            u8,
            self.maximum_message_size,
        );
        errdefer self.allocator.free(read_buffer);
        const connection = try self.allocator.create(TcpConnection);
        errdefer self.allocator.destroy(connection);
        connection.* = .{
            .id = self.next_tcp_connection_id,
            .session = session,
            .read_buffer = read_buffer,
        };
        try self.tcp_connections.append(self.allocator, connection);
        self.stats_state.tcp_connections_accepted += 1;
        return true;
    }

    pub fn receiveAndDispatchTcp(
        self: *SipServer,
        connection_index: usize,
        now_us: u64,
    ) !bool {
        if (connection_index >= self.tcp_connections.items.len) {
            return error.InvalidArgument;
        }
        const connection = self.tcp_connections.items[connection_index];
        if (connection.read_used >= connection.read_buffer.len) {
            self.closeTcpConnectionAt(connection_index);
            return false;
        }
        const count = connection.session.readSome(
            self.io,
            connection.read_buffer[connection.read_used..],
        ) catch |err| switch (err) {
            error.EndOfStream, error.ReadFailed => {
                self.closeTcpConnectionAt(connection_index);
                return false;
            },
            else => return err,
        };
        connection.read_used += count;

        tcp_read: while (connection.read_used != 0) {
            const consumed = if (streamStartsWithResponse(
                connection.read_buffer[0..connection.read_used],
            )) blk: {
                var response = sip.message.parseResponse(
                    self.allocator,
                    connection.read_buffer[0..connection.read_used],
                    self.parseOptions(.stream),
                ) catch |err| switch (err) {
                    error.Incomplete => {
                        if (connection.read_used ==
                            connection.read_buffer.len)
                        {
                            self.stats_state.parse_errors += 1;
                            self.closeTcpConnectionAt(connection_index);
                            return false;
                        }
                        break :tcp_read;
                    },
                    else => {
                        self.stats_state.parse_errors += 1;
                        self.closeTcpConnectionAt(connection_index);
                        return false;
                    },
                };
                defer response.deinit(self.allocator);
                if (response.wire_length == 0 or
                    response.wire_length > connection.read_used)
                {
                    self.stats_state.parse_errors += 1;
                    self.closeTcpConnectionAt(connection_index);
                    return false;
                }
                self.stats_state.tcp_responses_received += 1;
                _ = self.endpoint.handleResponse(
                    &response,
                    .tcp,
                    .{ .tcp = connection.id },
                    now_us,
                ) catch |err| return err;
                break :blk response.wire_length;
            } else blk: {
                var request = sip.message.parseRequest(
                    self.allocator,
                    connection.read_buffer[0..connection.read_used],
                    self.parseOptions(.stream),
                ) catch |err| switch (err) {
                    error.Incomplete => {
                        if (connection.read_used ==
                            connection.read_buffer.len)
                        {
                            self.stats_state.parse_errors += 1;
                            self.closeTcpConnectionAt(connection_index);
                            return false;
                        }
                        break :tcp_read;
                    },
                    else => {
                        self.stats_state.parse_errors += 1;
                        self.closeTcpConnectionAt(connection_index);
                        return false;
                    },
                };
                defer request.deinit(self.allocator);
                if (request.wire_length == 0 or
                    request.wire_length > connection.read_used)
                {
                    self.stats_state.parse_errors += 1;
                    self.closeTcpConnectionAt(connection_index);
                    return false;
                }
                self.stats_state.tcp_messages_received += 1;
                var outbounds: std.ArrayListUnmanaged(endpoint_mod.Outbound) =
                    .empty;
                defer freeOutbounds(self.allocator, &outbounds);
                self.endpoint.handleRequest(
                    &request,
                    .tcp,
                    .{ .tcp = connection.id },
                    now_us,
                    &outbounds,
                ) catch |err| return err;
                self.sendOutbounds(&outbounds) catch {
                    self.closeTcpConnectionAt(connection_index);
                    return false;
                };
                break :blk request.wire_length;
            };
            const remaining = connection.read_used - consumed;
            if (remaining != 0) {
                std.mem.copyForwards(
                    u8,
                    connection.read_buffer[0..remaining],
                    connection.read_buffer[consumed..connection.read_used],
                );
            }
            connection.read_used = remaining;
        }
        return true;
    }

    pub fn pollTimers(
        self: *SipServer,
        now_us: u64,
    ) !void {
        var outbounds: std.ArrayListUnmanaged(endpoint_mod.Outbound) = .empty;
        defer freeOutbounds(self.allocator, &outbounds);
        try self.endpoint.pollTimers(now_us, &outbounds);
        try self.sendOutbounds(&outbounds);
    }

    fn dispatchDatagram(
        self: *SipServer,
        bytes: []const u8,
        source: net.Address,
        now_us: u64,
    ) !bool {
        if (std.mem.startsWith(u8, bytes, "SIP/2.0 ")) {
            var response = sip.message.parseResponse(
                self.allocator,
                bytes,
                self.parseOptions(.datagram),
            ) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => {
                    self.stats_state.parse_errors += 1;
                    return false;
                },
            };
            defer response.deinit(self.allocator);
            self.stats_state.udp_responses_received += 1;
            _ = try self.endpoint.handleResponse(
                &response,
                .udp,
                .{ .udp = source },
                now_us,
            );
            return false;
        }
        var request = sip.message.parseRequest(
            self.allocator,
            bytes,
            self.parseOptions(.datagram),
        ) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => {
                self.stats_state.parse_errors += 1;
                return false;
            },
        };
        defer request.deinit(self.allocator);
        var outbounds: std.ArrayListUnmanaged(endpoint_mod.Outbound) = .empty;
        defer freeOutbounds(self.allocator, &outbounds);
        try self.endpoint.handleRequest(
            &request,
            .udp,
            .{ .udp = source },
            now_us,
            &outbounds,
        );
        try self.sendOutbounds(&outbounds);
        return outbounds.items.len != 0;
    }

    fn sendOutbounds(
        self: *SipServer,
        outbounds: *const std.ArrayListUnmanaged(endpoint_mod.Outbound),
    ) !void {
        for (outbounds.items) |item| {
            switch (item.route) {
                .udp => |destination| {
                    const socket = if (self.udp_socket) |*value|
                        value
                    else
                        return error.NotConfigured;
                    try socket.send(self.io, destination, item.wire);
                    self.stats_state.udp_datagrams_sent += 1;
                },
                .tcp => |connection_id| {
                    if (self.findTcpConnection(connection_id)) |index| {
                        self.tcp_connections.items[index].session.writeAll(
                            self.io,
                            item.wire,
                        ) catch return error.WriteFailed;
                        self.stats_state.tcp_messages_sent += 1;
                    } else {
                        self.stats_state.tcp_responses_dropped += 1;
                    }
                },
            }
        }
    }

    fn findTcpConnection(self: *const SipServer, id: u64) ?usize {
        for (self.tcp_connections.items, 0..) |connection, index| {
            if (connection.id == id) return index;
        }
        return null;
    }

    fn parseOptions(
        self: *const SipServer,
        transport: sip.message.Transport,
    ) sip.message.ParseOptions {
        return .{
            .transport = transport,
            .max_header_bytes = @min(
                sip.message.default_max_header_bytes,
                self.maximum_message_size,
            ),
            .max_body_bytes = self.maximum_message_size,
        };
    }

    fn closeTcpConnectionAt(self: *SipServer, index: usize) void {
        const connection = self.tcp_connections.orderedRemove(index);
        self.allocator.free(connection.read_buffer);
        connection.session.close(self.io);
        self.allocator.destroy(connection);
        self.stats_state.tcp_connections_closed += 1;
    }
};

fn validateConfig(config: Config) !void {
    if (config.udp_listen == null and config.tcp_listen == null) {
        return error.InvalidConfig;
    }
    if (config.maximum_message_size < 1_024 or
        config.maximum_message_size > max_message_size or
        config.maximum_tcp_connections == 0 or
        config.maximum_tcp_connections > max_tcp_connections)
    {
        return error.InvalidConfig;
    }
}

fn freeOutbounds(
    allocator: std.mem.Allocator,
    outbounds: *std.ArrayListUnmanaged(endpoint_mod.Outbound),
) void {
    for (outbounds.items) |item| allocator.free(item.wire);
    outbounds.deinit(allocator);
    outbounds.* = .empty;
}

fn streamStartsWithResponse(buffer: []const u8) bool {
    var position: usize = 0;
    while (position + 1 < buffer.len and
        buffer[position] == '\r' and buffer[position + 1] == '\n')
    {
        position += 2;
    }
    return std.mem.startsWith(u8, buffer[position..], "SIP/2.0 ");
}

fn testRegisterWire(
    allocator: std.mem.Allocator,
    branch: []const u8,
    cseq: u32,
    via_transport: []const u8,
    authorization: ?[]const u8,
) ![]u8 {
    var via_buffer: [256]u8 = undefined;
    const via = try std.fmt.bufPrint(
        &via_buffer,
        "SIP/2.0/{s} 127.0.0.1:5060;branch={s}",
        .{ via_transport, branch },
    );
    var cseq_buffer: [64]u8 = undefined;
    const cseq_value = try std.fmt.bufPrint(
        &cseq_buffer,
        "{d} REGISTER",
        .{cseq},
    );
    var headers: [10]sip.message.Header = undefined;
    var count: usize = 0;
    headers[count] = .{ .name = "Via", .value = via };
    count += 1;
    headers[count] = .{ .name = "Max-Forwards", .value = "70" };
    count += 1;
    headers[count] = .{
        .name = "To",
        .value = "<sip:alice@example.com>",
    };
    count += 1;
    headers[count] = .{
        .name = "From",
        .value = "<sip:alice@example.com>;tag=client-1",
    };
    count += 1;
    headers[count] = .{
        .name = "Call-ID",
        .value = "server-call-1@client.example.com",
    };
    count += 1;
    headers[count] = .{ .name = "CSeq", .value = cseq_value };
    count += 1;
    headers[count] = .{
        .name = "Contact",
        .value = "<sip:alice@client.example.com>",
    };
    count += 1;
    headers[count] = .{ .name = "Expires", .value = "3600" };
    count += 1;
    if (authorization) |value| {
        headers[count] = .{ .name = "Authorization", .value = value };
        count += 1;
    }
    return sip.message.renderRequest(allocator, .{
        .method = "REGISTER",
        .request_uri = "sip:example.com",
        .headers = headers[0..count],
    });
}

fn testAuthorization(
    allocator: std.mem.Allocator,
    response: *const sip.message.Response,
    cnonce: []const u8,
) ![]u8 {
    var iterator = response.headersNamed("WWW-Authenticate");
    while (iterator.next()) |header| {
        var parsed = try sip.digest.parseChallenge(
            allocator,
            header.value,
        );
        defer parsed.deinit();
        if (parsed.challenge.algorithm != .sha256) continue;
        return sip.digest.renderAuthorization(
            allocator,
            &parsed.challenge,
            .{
                .username = "alice",
                .password = "secret",
                .method = "REGISTER",
                .uri = "sip:example.com",
                .cnonce = cnonce,
                .nonce_count = 1,
            },
        );
    }
    return error.TestExpectedSha256Challenge;
}

fn testServerConfig(udp: bool, tcp: bool) Config {
    return .{
        .endpoint = .{
            .domain = "example.com",
            .realm = "example",
            .credentials = &.{.{
                .username = "alice",
                .password = "secret",
            }},
        },
        .udp_listen = if (udp) .{ .ip4 = .loopback(0) } else null,
        .tcp_listen = if (tcp) .{ .ip4 = .loopback(0) } else null,
        .maximum_message_size = 8_192,
        .maximum_tcp_connections = 4,
    };
}

fn testReadTcpResponse(
    allocator: std.mem.Allocator,
    io: std.Io,
    client: *net.TcpSession,
) !sip.message.Response {
    var buffer: [8_192]u8 = undefined;
    var used: usize = 0;
    while (used < buffer.len) {
        const count = try client.readSome(io, buffer[used..]);
        used += count;
        var response = sip.message.parseResponse(
            allocator,
            buffer[0..used],
            .{ .transport = .stream },
        ) catch |err| switch (err) {
            error.Incomplete => continue,
            else => return err,
        };
        errdefer response.deinit(allocator);
        try response.validate();
        return response;
    }
    return error.TestResponseTooLarge;
}

fn testReadTcpRequest(
    allocator: std.mem.Allocator,
    io: std.Io,
    client: *net.TcpSession,
) !sip.message.Request {
    var buffer: [8_192]u8 = undefined;
    var used: usize = 0;
    while (used < buffer.len) {
        const count = try client.readSome(io, buffer[used..]);
        used += count;
        var request = sip.message.parseRequest(
            allocator,
            buffer[0..used],
            .{ .transport = .stream },
        ) catch |err| switch (err) {
            error.Incomplete => continue,
            else => return err,
        };
        errdefer request.deinit(allocator);
        return request;
    }
    return error.TestRequestTooLarge;
}

test "SIP UDP server challenges and registers over loopback" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try SipServer.init(
        allocator,
        io,
        testServerConfig(true, false),
        @splat(0x55),
    );
    defer server.deinit();
    const server_address = server.udpAddress() orelse
        return error.TestExpectedUdpAddress;
    var client = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5349, .low = 1 },
        .{},
    );
    defer client.close(io);

    const first_wire = try testRegisterWire(
        allocator,
        "z9hG4bKudp1",
        1,
        "UDP",
        null,
    );
    defer allocator.free(first_wire);
    try client.send(io, server_address, first_wire);
    try std.testing.expect(try server.receiveAndDispatchUdp(1_000_000));
    var first_packet = try client.receive(io, allocator, 8_192);
    defer first_packet.packet.release();
    var challenge = try sip.message.parseResponse(
        allocator,
        first_packet.packet.bytes(),
        .{},
    );
    defer challenge.deinit(allocator);
    try challenge.validate();
    try std.testing.expectEqual(@as(u16, 401), challenge.status);

    const authorization = try testAuthorization(
        allocator,
        &challenge,
        "udp-client",
    );
    defer allocator.free(authorization);
    const second_wire = try testRegisterWire(
        allocator,
        "z9hG4bKudp2",
        2,
        "UDP",
        authorization,
    );
    defer allocator.free(second_wire);
    try client.send(io, server_address, second_wire);
    try std.testing.expect(try server.receiveAndDispatchUdp(1_100_000));
    var second_packet = try client.receive(io, allocator, 8_192);
    defer second_packet.packet.release();
    var success = try sip.message.parseResponse(
        allocator,
        second_packet.packet.bytes(),
        .{},
    );
    defer success.deinit(allocator);
    try success.validate();
    try std.testing.expectEqual(@as(u16, 200), success.status);
    try std.testing.expectEqual(@as(usize, 1), success.headerCount("Contact"));

    try client.send(io, server_address, "not a SIP message");
    try std.testing.expect(!try server.receiveAndDispatchUdp(1_200_000));
    try std.testing.expect(server.stats().parse_errors >= 1);
}

test "SIP TCP server frames fragmented requests and closes malformed streams" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try SipServer.init(
        allocator,
        io,
        testServerConfig(false, true),
        @splat(0x66),
    );
    defer server.deinit();
    const tcp_address = server.tcpAddress() orelse
        return error.TestExpectedTcpAddress;
    var client = try net.TcpSession.connect(
        io,
        tcp_address,
        .{ .high = 0x5349, .low = 2 },
    );
    defer client.close(io);
    try std.testing.expect(try server.acceptTcpConnection());

    const first_wire = try testRegisterWire(
        allocator,
        "z9hG4bKtcp1",
        1,
        "TCP",
        null,
    );
    defer allocator.free(first_wire);
    const split = first_wire.len / 2;
    try client.writeAll(io, first_wire[0..split]);
    try std.testing.expect(try server.receiveAndDispatchTcp(0, 2_000_000));
    try client.writeAll(io, first_wire[split..]);
    try std.testing.expect(try server.receiveAndDispatchTcp(0, 2_000_100));
    var challenge = try testReadTcpResponse(allocator, io, &client);
    defer challenge.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 401), challenge.status);

    const authorization = try testAuthorization(
        allocator,
        &challenge,
        "tcp-client",
    );
    defer allocator.free(authorization);
    const second_wire = try testRegisterWire(
        allocator,
        "z9hG4bKtcp2",
        2,
        "TCP",
        authorization,
    );
    defer allocator.free(second_wire);
    try client.writeAll(io, second_wire);
    try std.testing.expect(try server.receiveAndDispatchTcp(0, 2_100_000));
    var success = try testReadTcpResponse(allocator, io, &client);
    defer success.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), success.status);
    try std.testing.expect(
        std.mem.indexOf(u8, success.header("Contact").?, "expires=") != null,
    );

    var broken = try net.TcpSession.connect(
        io,
        tcp_address,
        .{ .high = 0x5349, .low = 3 },
    );
    defer broken.close(io);
    try std.testing.expect(try server.acceptTcpConnection());
    try std.testing.expectEqual(@as(usize, 2), server.tcpConnectionCount());
    try broken.writeAll(io, "BROKEN\r\n\r\n");
    try std.testing.expect(!try server.receiveAndDispatchTcp(1, 2_200_000));
    try std.testing.expectEqual(@as(usize, 1), server.tcpConnectionCount());
    try std.testing.expect(server.stats().parse_errors >= 1);
}

test "SIP server sends registered MESSAGE query and matches responses" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try SipServer.init(
        allocator,
        io,
        testServerConfig(true, false),
        @splat(0x77),
    );
    defer server.deinit();
    const server_address = server.udpAddress() orelse
        return error.TestExpectedUdpAddress;
    var client = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5349, .low = 4 },
        .{},
    );
    defer client.close(io);

    const first_wire = try testRegisterWire(
        allocator,
        "z9hG4bKquery-reg-1",
        1,
        "UDP",
        null,
    );
    defer allocator.free(first_wire);
    try client.send(io, server_address, first_wire);
    try std.testing.expect(try server.receiveAndDispatchUdp(1_000_000));
    var challenge_packet = try client.receive(io, allocator, 8_192);
    defer challenge_packet.packet.release();
    var challenge = try sip.message.parseResponse(
        allocator,
        challenge_packet.packet.bytes(),
        .{},
    );
    defer challenge.deinit(allocator);
    const authorization = try testAuthorization(
        allocator,
        &challenge,
        "query-register",
    );
    defer allocator.free(authorization);
    const second_wire = try testRegisterWire(
        allocator,
        "z9hG4bKquery-reg-2",
        2,
        "UDP",
        authorization,
    );
    defer allocator.free(second_wire);
    try client.send(io, server_address, second_wire);
    try std.testing.expect(try server.receiveAndDispatchUdp(1_100_000));
    var registered_packet = try client.receive(io, allocator, 8_192);
    defer registered_packet.packet.release();
    const transactions_before_query =
        server.stats().endpoint.active_transactions;

    try std.testing.expectEqual(
        endpoint_mod.StartMessageResult.queued,
        try server.sendMessageToRegistered(
            "platform",
            "alice",
            "application/manscdp+xml",
            "<Query/>",
            2_000_000,
        ),
    );
    var query_packet = try client.receive(io, allocator, 8_192);
    defer query_packet.packet.release();
    const query_wire = query_packet.packet.bytes();
    var query = try sip.message.parseRequest(allocator, query_wire, .{});
    defer query.deinit(allocator);
    try std.testing.expectEqualStrings("MESSAGE", query.method);
    try std.testing.expectEqualStrings("<Query/>", query.body);
    const response_wire = try sip.message.renderResponse(allocator, .{
        .status = 200,
        .reason = "OK",
        .headers = &.{
            .{ .name = "Via", .value = query.header("Via").? },
            .{ .name = "From", .value = query.header("From").? },
            .{ .name = "To", .value = query.header("To").? },
            .{ .name = "Call-ID", .value = query.header("Call-ID").? },
            .{ .name = "CSeq", .value = query.header("CSeq").? },
        },
    });
    defer allocator.free(response_wire);
    try client.send(io, server_address, response_wire);
    try std.testing.expect(!try server.receiveAndDispatchUdp(2_100_000));
    var stats = server.stats();
    try std.testing.expectEqual(@as(u64, 1), stats.endpoint.client_responses_received);
    try std.testing.expectEqual(
        transactions_before_query,
        stats.endpoint.active_transactions,
    );

    try std.testing.expectEqual(
        endpoint_mod.StartMessageResult.queued,
        try server.sendMessageToRegistered(
            "platform",
            "alice",
            "application/manscdp+xml",
            "<Query/>",
            3_000_000,
        ),
    );
    var retry_packet = try client.receive(io, allocator, 8_192);
    defer retry_packet.packet.release();
    const original_wire = try allocator.dupe(
        u8,
        retry_packet.packet.bytes(),
    );
    defer allocator.free(original_wire);
    try server.pollTimers(3_500_000);
    var retransmitted = try client.receive(io, allocator, 8_192);
    defer retransmitted.packet.release();
    try std.testing.expectEqualSlices(
        u8,
        original_wire,
        retransmitted.packet.bytes(),
    );
    try std.testing.expectEqual(
        @as(u64, 1),
        server.stats().endpoint.client_retransmissions_sent,
    );
    try server.pollTimers(35_000_000);
    stats = server.stats();
    try std.testing.expectEqual(@as(u64, 1), stats.endpoint.client_timeouts);
    try std.testing.expectEqual(@as(usize, 0), stats.endpoint.active_transactions);
}

test "SIP TCP server sends registered MESSAGE query and matches responses" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try SipServer.init(
        allocator,
        io,
        testServerConfig(false, true),
        @splat(0x88),
    );
    defer server.deinit();
    const tcp_address = server.tcpAddress() orelse
        return error.TestExpectedTcpAddress;
    var client = try net.TcpSession.connect(
        io,
        tcp_address,
        .{ .high = 0x5349, .low = 5 },
    );
    defer client.close(io);
    try std.testing.expect(try server.acceptTcpConnection());

    const first_wire = try testRegisterWire(
        allocator,
        "z9hG4bKtcp-query-reg-1",
        1,
        "TCP",
        null,
    );
    defer allocator.free(first_wire);
    try client.writeAll(io, first_wire);
    try std.testing.expect(try server.receiveAndDispatchTcp(0, 1_000_000));
    var challenge = try testReadTcpResponse(allocator, io, &client);
    defer challenge.deinit(allocator);
    const authorization = try testAuthorization(
        allocator,
        &challenge,
        "tcp-query-register",
    );
    defer allocator.free(authorization);
    const second_wire = try testRegisterWire(
        allocator,
        "z9hG4bKtcp-query-reg-2",
        2,
        "TCP",
        authorization,
    );
    defer allocator.free(second_wire);
    try client.writeAll(io, second_wire);
    try std.testing.expect(try server.receiveAndDispatchTcp(0, 1_100_000));
    var registered = try testReadTcpResponse(allocator, io, &client);
    defer registered.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), registered.status);

    try std.testing.expectEqual(
        endpoint_mod.StartMessageResult.queued,
        try server.sendMessageToRegistered(
            "platform",
            "alice",
            "application/manscdp+xml",
            "<Query/>",
            2_000_000,
        ),
    );
    var query = try testReadTcpRequest(allocator, io, &client);
    defer query.deinit(allocator);
    const response_wire = try sip.message.renderResponse(allocator, .{
        .status = 200,
        .reason = "OK",
        .headers = &.{
            .{ .name = "Via", .value = query.header("Via").? },
            .{ .name = "From", .value = query.header("From").? },
            .{ .name = "To", .value = query.header("To").? },
            .{ .name = "Call-ID", .value = query.header("Call-ID").? },
            .{ .name = "CSeq", .value = query.header("CSeq").? },
        },
    });
    defer allocator.free(response_wire);
    try client.writeAll(io, response_wire);
    try std.testing.expect(try server.receiveAndDispatchTcp(0, 2_100_000));
    const stats = server.stats();
    try std.testing.expectEqual(@as(u64, 1), stats.tcp_responses_received);
    try std.testing.expectEqual(@as(u64, 1), stats.endpoint.client_responses_received);
}
