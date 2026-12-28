const std = @import("std");
const builtin = @import("builtin");
const core = @import("rivulet-core");
const net = @import("rivulet-net");
const crypto = @import("rivulet-crypto-transport");
const stun = @import("rivulet_stun");
const turn = @import("rivulet_turn");
const turn_icmp = crypto.webrtc_turn_icmp;
const turn_server = @import("rivulet_turn").server;
const turn_udp_client = @import("turn_udp_client.zig");

pub const Address = net.Address;
pub const Error = turn_server.TurnServerError;

pub const maximum_relay_pool_sockets: usize = 256;
pub const maximum_tcp_connections: usize = 64;
pub const maximum_tcp_message_size: usize = turn.attributes.maximum_tcp_frame_length;
pub const raw_icmp_supported = builtin.target.os.tag == .linux or
    builtin.target.os.tag.isDarwin();
const maximum_datagram_size_limit: usize = 65_535;
const control_socket_id: core.StableId = .{
    .high = 0x5455_524e,
    .low = 0x0001,
};

/// `core` relay addresses must be locally bindable on this host; the adapter
/// pre-binds every port in `core.relay_port_start..core.relay_port_end`.
pub const Config = struct {
    listen: Address,
    core: turn_server.Config,
    raw_icmp: bool = false,
    maximum_datagram_size: usize = 65_535,
    tcp_listen: ?Address = null,
    maximum_tcp_connections: usize = 16,
    maximum_tcp_message_size: usize = 16_384,
};

pub const ControlOutcome = enum {
    responded,
    relayed_to_peer,
    ignored,
};

pub const RelayOutcome = enum {
    relayed_to_client,
    ignored,
};

pub const Stats = struct {
    control_datagrams_received: u64 = 0,
    control_responses_sent: u64 = 0,
    control_relays_sent: u64 = 0,
    control_datagrams_ignored: u64 = 0,
    relay_datagrams_received: u64 = 0,
    relay_client_messages_sent: u64 = 0,
    relay_datagrams_ignored: u64 = 0,
    icmp_errors_received: u64 = 0,
    icmp_errors_dispatched: u64 = 0,
    icmp_errors_ignored: u64 = 0,
    allocations_expired: u64 = 0,
    permissions_expired: u64 = 0,
    channels_expired: u64 = 0,
    reservations_expired: u64 = 0,
    dont_fragment_toggles: u64 = 0,
    tcp_connections_accepted: u64 = 0,
    tcp_connections_closed: u64 = 0,
    tcp_messages_received: u64 = 0,
    tcp_messages_sent: u64 = 0,
    tcp_protocol_errors: u64 = 0,
};

const RelaySocket = struct {
    socket: net.UdpSession,
    relayed_address: stun.Endpoint,
    dont_fragment_enabled: bool = false,
};

const RawIcmpSocket = struct {
    socket: std.Io.net.Socket,

    fn init(io: std.Io, family: stun.AddressFamily) !RawIcmpSocket {
        if (!raw_icmp_supported) return error.UnsupportedPlatform;
        var address: Address = switch (family) {
            .ipv4 => .{ .ip4 = std.Io.net.Ip4Address.unspecified(0) },
            .ipv6 => .{ .ip6 = std.Io.net.Ip6Address.unspecified(0) },
        };
        const socket = try address.bind(io, .{
            .mode = .raw,
            .protocol = switch (family) {
                .ipv4 => .icmp,
                .ipv6 => .icmpv6,
            },
        });
        return .{ .socket = socket };
    }

    fn close(self: *RawIcmpSocket, io: std.Io) void {
        self.socket.close(io);
        self.* = undefined;
    }

    fn fileDescriptor(self: RawIcmpSocket) std.posix.fd_t {
        return self.socket.handle;
    }

    fn receive(
        self: *const RawIcmpSocket,
        io: std.Io,
        buffer: []u8,
    ) ![]const u8 {
        const incoming = try self.socket.receive(io, buffer);
        if (incoming.flags.trunc) return error.MessageTooLarge;
        return incoming.data;
    }
};

const TcpConnection = struct {
    session: net.TcpSession,
    client: stun.Endpoint,
    read_buffer: []u8,
    read_used: usize = 0,
};

/// Server-layer TURN UDP adapter. The sans-I/O `TurnServer` owns TURN
/// protocol state; this adapter owns the control socket, a bounded pre-bound
/// relay UDP socket pool, optional raw ICMP sockets and event-loop readiness
/// descriptors.
pub const TurnUdpServer = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    control_socket: net.UdpSession,
    core: turn_server.TurnServer,
    relay_sockets: std.ArrayListUnmanaged(RelaySocket) = .empty,
    raw_icmp_ipv4: ?RawIcmpSocket = null,
    raw_icmp_ipv6: ?RawIcmpSocket = null,
    tcp_listener: ?net.TcpListener = null,
    tcp_connections: std.ArrayListUnmanaged(*TcpConnection) = .empty,
    maximum_tcp_connections: usize,
    maximum_tcp_message_size: usize,
    next_tcp_connection_id: u64 = 1,
    maximum_datagram_size: usize,
    stats_state: Stats = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
    ) !TurnUdpServer {
        try validateConfig(&config);
        var server_core = try turn_server.TurnServer.init(
            allocator,
            config.core,
        );
        errdefer server_core.deinit();
        var control_socket = try net.UdpSession.bind(
            io,
            config.listen,
            control_socket_id,
            .{
                .ip6_only = switch (config.listen) {
                    .ip4 => null,
                    .ip6 => false,
                },
            },
        );
        errdefer control_socket.close(io);

        var relay_sockets: std.ArrayListUnmanaged(RelaySocket) = .empty;
        errdefer {
            for (relay_sockets.items) |*relay| relay.socket.close(io);
            relay_sockets.deinit(allocator);
        }
        if (config.core.ipv4_relay_address) |address| {
            try appendRelayPool(
                allocator,
                io,
                &relay_sockets,
                address,
                config.core.relay_port_start,
                config.core.relay_port_end,
            );
        }
        if (config.core.ipv6_relay_address) |address| {
            try appendRelayPool(
                allocator,
                io,
                &relay_sockets,
                address,
                config.core.relay_port_start,
                config.core.relay_port_end,
            );
        }
        var raw_icmp_ipv4: ?RawIcmpSocket = null;
        var raw_icmp_ipv6: ?RawIcmpSocket = null;
        errdefer {
            if (raw_icmp_ipv4) |*raw| raw.close(io);
            if (raw_icmp_ipv6) |*raw| raw.close(io);
        }
        if (config.raw_icmp) {
            if (config.core.ipv4_relay_address != null) {
                raw_icmp_ipv4 = try RawIcmpSocket.init(io, .ipv4);
            }
            if (config.core.ipv6_relay_address != null) {
                raw_icmp_ipv6 = try RawIcmpSocket.init(io, .ipv6);
            }
        }
        var tcp_listener: ?net.TcpListener = null;
        errdefer if (tcp_listener) |*listener| listener.close(io);
        if (config.tcp_listen) |address| {
            tcp_listener = try net.TcpListener.listen(io, address, .{});
        }
        return .{
            .allocator = allocator,
            .io = io,
            .control_socket = control_socket,
            .core = server_core,
            .relay_sockets = relay_sockets,
            .raw_icmp_ipv4 = raw_icmp_ipv4,
            .raw_icmp_ipv6 = raw_icmp_ipv6,
            .tcp_listener = tcp_listener,
            .maximum_tcp_connections = config.maximum_tcp_connections,
            .maximum_tcp_message_size = config.maximum_tcp_message_size,
            .maximum_datagram_size = config.maximum_datagram_size,
        };
    }

    pub fn deinit(self: *TurnUdpServer) void {
        for (self.tcp_connections.items) |connection| {
            self.allocator.free(connection.read_buffer);
            connection.session.close(self.io);
            self.allocator.destroy(connection);
        }
        self.tcp_connections.deinit(self.allocator);
        if (self.tcp_listener) |*listener| listener.close(self.io);
        if (self.raw_icmp_ipv4) |*raw| raw.close(self.io);
        if (self.raw_icmp_ipv6) |*raw| raw.close(self.io);
        for (self.relay_sockets.items) |*relay| relay.socket.close(self.io);
        self.relay_sockets.deinit(self.allocator);
        self.control_socket.close(self.io);
        self.core.deinit();
        self.* = undefined;
    }

    pub fn controlAddress(self: *const TurnUdpServer) Address {
        return self.control_socket.localAddress();
    }

    pub fn controlFileDescriptor(self: *const TurnUdpServer) std.posix.fd_t {
        return self.control_socket.socket.handle;
    }

    pub fn tcpAddress(self: *const TurnUdpServer) ?Address {
        if (self.tcp_listener) |listener| return listener.localAddress();
        return null;
    }

    pub fn tcpListenerFileDescriptor(
        self: *const TurnUdpServer,
    ) ?std.posix.fd_t {
        if (self.tcp_listener) |listener| {
            return listener.server.socket.handle;
        }
        return null;
    }

    pub fn tcpConnectionCount(self: *const TurnUdpServer) usize {
        return self.tcp_connections.items.len;
    }

    pub fn tcpConnectionFileDescriptor(
        self: *const TurnUdpServer,
        index: usize,
    ) ?std.posix.fd_t {
        if (index >= self.tcp_connections.items.len) return null;
        return self.tcp_connections.items[index].session.stream.socket.handle;
    }

    pub fn closeTcpConnection(self: *TurnUdpServer, index: usize) void {
        if (index >= self.tcp_connections.items.len) return;
        self.closeTcpConnectionAt(index);
    }

    pub fn relayCount(self: *const TurnUdpServer) usize {
        return self.relay_sockets.items.len;
    }

    pub fn relayEndpoint(
        self: *const TurnUdpServer,
        index: usize,
    ) ?stun.Endpoint {
        if (index >= self.relay_sockets.items.len) return null;
        return self.relay_sockets.items[index].relayed_address;
    }

    pub fn relayFileDescriptor(
        self: *const TurnUdpServer,
        index: usize,
    ) ?std.posix.fd_t {
        if (index >= self.relay_sockets.items.len) return null;
        return self.relay_sockets.items[index].socket.socket.handle;
    }

    pub fn rawIcmpFileDescriptor(
        self: *const TurnUdpServer,
        family: stun.AddressFamily,
    ) ?std.posix.fd_t {
        return switch (family) {
            .ipv4 => if (self.raw_icmp_ipv4) |raw|
                raw.fileDescriptor()
            else
                null,
            .ipv6 => if (self.raw_icmp_ipv6) |raw|
                raw.fileDescriptor()
            else
                null,
        };
    }

    pub fn coreConst(self: *const TurnUdpServer) *const turn_server.TurnServer {
        return &self.core;
    }

    pub fn stats(self: *const TurnUdpServer) Stats {
        return self.stats_state;
    }

    /// Fills poll descriptors with the control socket at index 0, relay
    /// sockets in `relayEndpoint(index)` order, enabled raw ICMP sockets,
    /// the optional TCP listener and active TCP connections.
    pub fn fillPollDescriptors(
        self: *const TurnUdpServer,
        descriptors: []std.posix.pollfd,
    ) error{InvalidArgument}!usize {
        const raw_count: usize =
            @intFromBool(self.raw_icmp_ipv4 != null) +
            @intFromBool(self.raw_icmp_ipv6 != null);
        const tcp_listener_count: usize = @intFromBool(self.tcp_listener != null);
        const required = 1 +
            self.relay_sockets.items.len +
            raw_count +
            tcp_listener_count +
            self.tcp_connections.items.len;
        if (descriptors.len < required) return error.InvalidArgument;
        descriptors[0] = .{
            .fd = self.controlFileDescriptor(),
            .events = std.posix.POLL.IN,
            .revents = 0,
        };
        for (self.relay_sockets.items, 0..) |relay, index| {
            descriptors[index + 1] = .{
                .fd = relay.socket.socket.handle,
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
        }
        var cursor = 1 + self.relay_sockets.items.len;
        if (self.raw_icmp_ipv4) |raw| {
            descriptors[cursor] = .{
                .fd = raw.fileDescriptor(),
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
            cursor += 1;
        }
        if (self.raw_icmp_ipv6) |raw| {
            descriptors[cursor] = .{
                .fd = raw.fileDescriptor(),
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
            cursor += 1;
        }
        if (self.tcp_listener) |listener| {
            descriptors[cursor] = .{
                .fd = listener.server.socket.handle,
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
            cursor += 1;
        }
        for (self.tcp_connections.items) |connection| {
            descriptors[cursor] = .{
                .fd = connection.session.stream.socket.handle,
                .events = std.posix.POLL.IN,
                .revents = 0,
            };
            cursor += 1;
        }
        return required;
    }

    pub fn nextTimerDeadlineUs(self: *const TurnUdpServer) ?u64 {
        return self.core.nextExpiryDeadlineUs();
    }

    pub fn pollTimers(
        self: *TurnUdpServer,
        now_us: u64,
    ) turn_server.ExpiryOutcome {
        const outcome = self.core.pruneExpired(now_us);
        self.stats_state.allocations_expired += outcome.allocations_removed;
        self.stats_state.permissions_expired += outcome.permissions_removed;
        self.stats_state.channels_expired += outcome.channels_removed;
        self.stats_state.reservations_expired += outcome.reservations_removed;
        return outcome;
    }

    /// Receives one client datagram, runs the sans-I/O TURN server core and
    /// performs the resulting control response or outbound relay send.
    pub fn receiveAndDispatchControl(
        self: *TurnUdpServer,
        now_us: u64,
    ) !ControlOutcome {
        var received = try self.control_socket.receive(
            self.io,
            self.allocator,
            self.maximum_datagram_size,
        );
        defer received.packet.release();
        self.stats_state.control_datagrams_received += 1;
        const client = endpointFromAddress(received.source);
        var outcome = try self.core.handleClientDatagram(
            received.packet.bytes(),
            client,
            now_us,
        );
        defer outcome.deinit(self.allocator);
        switch (outcome) {
            .response => |wire| {
                try self.control_socket.send(self.io, received.source, wire);
                self.stats_state.control_responses_sent += 1;
                return .responded;
            },
            .relay_to_peer => |relay| {
                try self.sendRelayToPeer(relay);
                return .relayed_to_peer;
            },
            .ignored => {
                self.stats_state.control_datagrams_ignored += 1;
                return .ignored;
            },
        }
    }

    /// Accepts at most one pending TURN-over-TCP connection. Connections are
    /// bounded by `maximum_tcp_connections`; excess connections are closed.
    pub fn acceptTcpConnection(self: *TurnUdpServer) !bool {
        if (self.tcp_listener == null) return false;
        var session = try self.tcp_listener.?.accept(
            self.io,
            .{ .high = 0x5455_524e, .low = self.next_tcp_connection_id },
        );
        self.next_tcp_connection_id +%= 1;
        errdefer session.close(self.io);
        const peer = session.peerAddress() orelse return error.InvalidState;
        if (self.tcp_connections.items.len >= self.maximum_tcp_connections) {
            session.close(self.io);
            return false;
        }
        const read_buffer = try self.allocator.alloc(
            u8,
            self.maximum_tcp_message_size,
        );
        errdefer self.allocator.free(read_buffer);
        const connection = try self.allocator.create(TcpConnection);
        errdefer self.allocator.destroy(connection);
        connection.* = .{
            .session = session,
            .client = endpointFromAddress(peer),
            .read_buffer = read_buffer,
        };
        try self.tcp_connections.append(self.allocator, connection);
        self.stats_state.tcp_connections_accepted += 1;
        return true;
    }

    /// Reads available bytes from one TURN-over-TCP connection and dispatches
    /// every complete STUN or ChannelData frame. Returns false when the
    /// connection was closed.
    pub fn receiveAndDispatchTcp(
        self: *TurnUdpServer,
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
        while (connection.read_used >= 4) {
            const header = turn.framing.parseTcpFrameHeader(
                connection.read_buffer[0..connection.read_used],
            ) catch |err| switch (err) {
                error.Truncated => break,
                else => {
                    self.stats_state.tcp_protocol_errors += 1;
                    self.closeTcpConnectionAt(connection_index);
                    return false;
                },
            };
            if (header.total_length > self.maximum_tcp_message_size) {
                self.stats_state.tcp_protocol_errors += 1;
                self.closeTcpConnectionAt(connection_index);
                return false;
            }
            if (connection.read_used < header.total_length) break;
            const frame = connection.read_buffer[0..header.total_length];
            self.stats_state.control_datagrams_received += 1;
            self.stats_state.tcp_messages_received += 1;
            var outcome = try self.core.handleClientDatagramFrom(
                frame,
                connection.client,
                .tcp,
                now_us,
            );
            defer outcome.deinit(self.allocator);
            try self.dispatchTcpClientOutcome(connection, &outcome);
            const remaining = connection.read_used - header.total_length;
            if (remaining != 0) {
                std.mem.copyForwards(
                    u8,
                    connection.read_buffer[0..remaining],
                    connection.read_buffer[header.total_length..connection.read_used],
                );
            }
            connection.read_used = remaining;
        }
        return true;
    }

    /// Receives one peer datagram from a pre-bound relay socket and delivers
    /// the resulting Data indication or ChannelData wire to the client.
    pub fn receiveAndDispatchRelay(
        self: *TurnUdpServer,
        relay_index: usize,
        now_us: u64,
    ) !RelayOutcome {
        if (relay_index >= self.relay_sockets.items.len) {
            return error.InvalidArgument;
        }
        const relay_socket = &self.relay_sockets.items[relay_index];
        var received = try relay_socket.socket.receive(
            self.io,
            self.allocator,
            self.maximum_datagram_size,
        );
        defer received.packet.release();
        self.stats_state.relay_datagrams_received += 1;
        const peer = endpointFromAddress(received.source);
        var outcome = try self.core.handlePeerDatagram(
            relay_socket.relayed_address,
            peer,
            received.packet.bytes(),
            now_us,
        );
        defer outcome.deinit(self.allocator);
        return self.dispatchPeerOutcome(outcome, false);
    }

    /// Receives one privileged OS ICMP error and dispatches it to the matching
    /// pre-bound relay socket. Returns true when a TURN Data indication was
    /// sent to the client.
    pub fn receiveAndDispatchRawIcmp(
        self: *TurnUdpServer,
        family: stun.AddressFamily,
        now_us: u64,
    ) !bool {
        const raw: *RawIcmpSocket = switch (family) {
            .ipv4 => if (self.raw_icmp_ipv4) |*value|
                value
            else
                return false,
            .ipv6 => if (self.raw_icmp_ipv6) |*value|
                value
            else
                return false,
        };
        var buffer: [4096]u8 = undefined;
        const packet = try raw.receive(self.io, &buffer);
        if (packet.len == 0) return false;
        const outcome = if ((packet[0] >> 4) == 4 or
            (packet[0] >> 4) == 6)
            try self.dispatchRawIcmpPacket(packet, now_us)
        else
            try self.dispatchRawIcmpMessage(family, packet, now_us);
        return outcome == .relayed_to_client;
    }

    /// Relays an already-extracted ICMP error for the selected relay socket.
    /// Raw OS ICMP/UDP header extraction remains a host adapter concern.
    pub fn dispatchPeerIcmp(
        self: *TurnUdpServer,
        relay_index: usize,
        error_info: turn_server.PeerIcmp,
        now_us: u64,
    ) !RelayOutcome {
        if (relay_index >= self.relay_sockets.items.len) {
            return error.InvalidArgument;
        }
        self.stats_state.icmp_errors_received += 1;
        return self.dispatchIcmpOutcome(
            self.relay_sockets.items[relay_index].relayed_address,
            error_info,
            now_us,
        );
    }

    /// Extracts the embedded UDP source and destination endpoints from a raw
    /// IPv4/IPv6 ICMP error before dispatching it through the TURN core.
    pub fn dispatchRawIcmpError(
        self: *TurnUdpServer,
        relay_index: usize,
        packet: []const u8,
        now_us: u64,
    ) !RelayOutcome {
        if (relay_index >= self.relay_sockets.items.len) {
            return error.InvalidArgument;
        }
        self.stats_state.icmp_errors_received += 1;
        const parsed = turn_icmp.parseRawIpPacket(packet) catch {
            self.stats_state.icmp_errors_ignored += 1;
            return .ignored;
        };
        return self.dispatchParsedRawIcmp(relay_index, parsed, now_us);
    }

    /// Parses an OS raw packet and locates the matching relay socket
    /// automatically.
    pub fn dispatchRawIcmpPacket(
        self: *TurnUdpServer,
        packet: []const u8,
        now_us: u64,
    ) !RelayOutcome {
        self.stats_state.icmp_errors_received += 1;
        const parsed = turn_icmp.parseRawIpPacket(packet) catch {
            self.stats_state.icmp_errors_ignored += 1;
            return .ignored;
        };
        const relay_index = self.findRelayIndex(
            parsed.relayed_address,
        ) orelse {
            self.stats_state.icmp_errors_ignored += 1;
            return .ignored;
        };
        return self.dispatchParsedRawIcmp(relay_index, parsed, now_us);
    }

    /// Extracts embedded UDP endpoints from an OS-supplied ICMP message that
    /// begins at the ICMP type field.
    pub fn dispatchRawIcmpPayload(
        self: *TurnUdpServer,
        relay_index: usize,
        family: stun.AddressFamily,
        message: []const u8,
        now_us: u64,
    ) !RelayOutcome {
        if (relay_index >= self.relay_sockets.items.len) {
            return error.InvalidArgument;
        }
        self.stats_state.icmp_errors_received += 1;
        const parsed = turn_icmp.parseIcmpPayload(family, message) catch {
            self.stats_state.icmp_errors_ignored += 1;
            return .ignored;
        };
        return self.dispatchParsedRawIcmp(relay_index, parsed, now_us);
    }

    /// Parses an OS-supplied ICMP message payload and locates the matching
    /// relay socket automatically.
    pub fn dispatchRawIcmpMessage(
        self: *TurnUdpServer,
        family: stun.AddressFamily,
        message: []const u8,
        now_us: u64,
    ) !RelayOutcome {
        self.stats_state.icmp_errors_received += 1;
        const parsed = turn_icmp.parseIcmpPayload(
            family,
            message,
        ) catch {
            self.stats_state.icmp_errors_ignored += 1;
            return .ignored;
        };
        const relay_index = self.findRelayIndex(
            parsed.relayed_address,
        ) orelse {
            self.stats_state.icmp_errors_ignored += 1;
            return .ignored;
        };
        return self.dispatchParsedRawIcmp(relay_index, parsed, now_us);
    }

    fn dispatchParsedRawIcmp(
        self: *TurnUdpServer,
        relay_index: usize,
        parsed: turn_icmp.ParsedError,
        now_us: u64,
    ) !RelayOutcome {
        const relay_socket = &self.relay_sockets.items[relay_index];
        if (!endpointsEqual(relay_socket.relayed_address, parsed.relayed_address)) {
            self.stats_state.icmp_errors_ignored += 1;
            return .ignored;
        }
        return self.dispatchIcmpOutcome(
            relay_socket.relayed_address,
            .{
                .peer = parsed.peer,
                .icmp_type = parsed.icmp_type,
                .code = parsed.code,
                .error_data = parsed.error_data,
            },
            now_us,
        );
    }

    fn dispatchIcmpOutcome(
        self: *TurnUdpServer,
        relayed_address: stun.Endpoint,
        error_info: turn_server.PeerIcmp,
        now_us: u64,
    ) !RelayOutcome {
        var outcome = try self.core.handlePeerIcmp(
            relayed_address,
            error_info,
            now_us,
        );
        defer outcome.deinit(self.allocator);
        return self.dispatchPeerOutcome(outcome, true);
    }

    fn sendRelayToPeer(
        self: *TurnUdpServer,
        relay: turn_server.RelayToPeer,
    ) !void {
        const relay_index = self.findRelayIndex(relay.source) orelse
            return error.InvalidState;
        const relay_socket = &self.relay_sockets.items[relay_index];
        if (relay.dont_fragment != relay_socket.dont_fragment_enabled) {
            try relay_socket.socket.setDontFragment(relay.dont_fragment);
            relay_socket.dont_fragment_enabled = relay.dont_fragment;
            self.stats_state.dont_fragment_toggles += 1;
        }
        const destination = addressFromStunEndpoint(relay.destination);
        try relay_socket.socket.send(
            self.io,
            destination,
            relay.payload,
        );
        self.stats_state.control_relays_sent += 1;
    }

    fn dispatchTcpClientOutcome(
        self: *TurnUdpServer,
        connection: *TcpConnection,
        outcome: *const turn_server.ClientOutcome,
    ) !void {
        switch (outcome.*) {
            .response => |wire| {
                try self.writeTcpMessage(connection, wire);
                self.stats_state.control_responses_sent += 1;
            },
            .relay_to_peer => |relay| try self.sendRelayToPeer(relay),
            .ignored => self.stats_state.control_datagrams_ignored += 1,
        }
    }

    fn writeTcpMessage(
        self: *TurnUdpServer,
        connection: *TcpConnection,
        wire: []const u8,
    ) !void {
        if (wire.len == 0 or wire.len % 4 != 0 or
            wire.len > self.maximum_tcp_message_size)
        {
            return error.InvalidState;
        }
        try connection.session.writeAll(self.io, wire);
        self.stats_state.tcp_messages_sent += 1;
    }

    fn closeTcpConnectionAt(self: *TurnUdpServer, index: usize) void {
        const connection = self.tcp_connections.orderedRemove(index);
        _ = self.core.dropClient(connection.client, .tcp);
        self.allocator.free(connection.read_buffer);
        connection.session.close(self.io);
        self.allocator.destroy(connection);
        self.stats_state.tcp_connections_closed += 1;
    }

    fn findTcpConnection(
        self: *const TurnUdpServer,
        client: stun.Endpoint,
    ) ?*TcpConnection {
        for (self.tcp_connections.items) |connection| {
            if (endpointsEqual(connection.client, client)) return connection;
        }
        return null;
    }

    fn dispatchPeerOutcome(
        self: *TurnUdpServer,
        outcome: turn_server.PeerOutcome,
        is_icmp: bool,
    ) !RelayOutcome {
        switch (outcome) {
            .relay => |relay| {
                if (relay.transport == .tcp) {
                    const connection = self.findTcpConnection(
                        relay.destination,
                    ) orelse {
                        if (is_icmp) {
                            self.stats_state.icmp_errors_ignored += 1;
                        } else {
                            self.stats_state.relay_datagrams_ignored += 1;
                        }
                        return .ignored;
                    };
                    try self.writeTcpMessage(connection, relay.wire);
                } else {
                    const destination = addressFromStunEndpoint(relay.destination);
                    try self.control_socket.send(
                        self.io,
                        destination,
                        relay.wire,
                    );
                }
                if (is_icmp) {
                    self.stats_state.icmp_errors_dispatched += 1;
                } else {
                    self.stats_state.relay_client_messages_sent += 1;
                }
                return .relayed_to_client;
            },
            .ignored => {
                if (is_icmp) {
                    self.stats_state.icmp_errors_ignored += 1;
                } else {
                    self.stats_state.relay_datagrams_ignored += 1;
                }
                return .ignored;
            },
        }
    }

    fn findRelayIndex(
        self: *const TurnUdpServer,
        relayed_address: stun.Endpoint,
    ) ?usize {
        for (self.relay_sockets.items, 0..) |relay, index| {
            if (endpointsEqual(relay.relayed_address, relayed_address)) {
                return index;
            }
        }
        return null;
    }
};

fn validateConfig(config: *const Config) !void {
    try config.core.validate();
    if (config.core.supports_dont_fragment and !net.udp_dont_fragment_supported) {
        return error.UnsupportedPlatform;
    }
    if (config.raw_icmp and !raw_icmp_supported) {
        return error.UnsupportedPlatform;
    }
    if (config.maximum_datagram_size == 0 or
        config.maximum_datagram_size > maximum_datagram_size_limit)
    {
        return error.InvalidArgument;
    }
    if (config.maximum_tcp_connections == 0 or
        config.maximum_tcp_connections > maximum_tcp_connections)
    {
        return error.InvalidArgument;
    }
    if (config.maximum_tcp_message_size < stun.header_length or
        config.maximum_tcp_message_size > maximum_tcp_message_size)
    {
        return error.InvalidArgument;
    }
    var family_count: usize = 0;
    if (config.core.ipv4_relay_address) |address| {
        if (stunAddressUnspecified(address)) return error.InvalidArgument;
        family_count += 1;
    }
    if (config.core.ipv6_relay_address) |address| {
        if (stunAddressUnspecified(address)) return error.InvalidArgument;
        family_count += 1;
    }
    const port_count =
        @as(usize, config.core.relay_port_end - config.core.relay_port_start) + 1;
    if (port_count * family_count > maximum_relay_pool_sockets) {
        return error.InvalidArgument;
    }
}

fn appendRelayPool(
    allocator: std.mem.Allocator,
    io: std.Io,
    relay_sockets: *std.ArrayListUnmanaged(RelaySocket),
    relay_address: stun.Address,
    port_start: u16,
    port_end: u16,
) !void {
    var port: u32 = port_start;
    const end: u32 = port_end;
    while (port <= end) : (port += 1) {
        const relay_port: u16 = @intCast(port);
        const bind_address = addressFromStunAddress(relay_address, relay_port);
        var socket = try net.UdpSession.bind(
            io,
            bind_address,
            .{
                .high = 0x5455_524e,
                .low = 0x1000 +
                    (@as(u64, @backingInt(relay_address.family())) << 32) +
                    @as(u64, relay_port),
            },
            .{
                .ip6_only = switch (relay_address) {
                    .ipv4 => null,
                    .ipv6 => true,
                },
            },
        );
        errdefer socket.close(io);
        try relay_sockets.append(allocator, .{
            .socket = socket,
            .relayed_address = .{
                .address = relay_address,
                .port = relay_port,
            },
        });
    }
}

fn stunAddressUnspecified(address: stun.Address) bool {
    return switch (address) {
        .ipv4 => |bytes| std.mem.allEqual(u8, &bytes, 0),
        .ipv6 => |bytes| std.mem.allEqual(u8, &bytes, 0),
    };
}

fn endpointFromAddress(address: Address) stun.Endpoint {
    return .{
        .address = switch (address) {
            .ip4 => |ipv4| .{ .ipv4 = ipv4.bytes },
            .ip6 => |ipv6| .{ .ipv6 = ipv6.bytes },
        },
        .port = address.getPort(),
    };
}

fn addressFromStunAddress(address: stun.Address, port: u16) Address {
    return switch (address) {
        .ipv4 => |bytes| .{ .ip4 = .{ .bytes = bytes, .port = port } },
        .ipv6 => |bytes| .{ .ip6 = .{ .bytes = bytes, .port = port } },
    };
}

fn addressFromStunEndpoint(endpoint: stun.Endpoint) Address {
    return addressFromStunAddress(endpoint.address, endpoint.port);
}

fn endpointsEqual(left: stun.Endpoint, right: stun.Endpoint) bool {
    return left.port == right.port and left.address.eql(right.address);
}

const test_credentials = [_]turn_server.Credential{.{
    .username = "user",
    .password = "pass",
}};

const test_reservation_token_key: [16]u8 = .{
    0x72, 0x69, 0x76, 0x75, 0x6c, 0x65, 0x74, 0x2d,
    0x74, 0x75, 0x72, 0x6e, 0x2d, 0x6b, 0x65, 0x79,
};

fn testCoreConfig(
    relay_port_start: u16,
    supports_dont_fragment: bool,
) turn_server.Config {
    return .{
        .realm = "rivulet",
        .nonce = "nonce-1",
        .credentials = &test_credentials,
        .reservation_token_key = test_reservation_token_key,
        .ipv4_relay_address = .{ .ipv4 = .{ 127, 0, 0, 1 } },
        .relay_port_start = relay_port_start,
        .relay_port_end = relay_port_start + 3,
        .default_lifetime_seconds = 1_200,
        .maximum_lifetime_seconds = 3_600,
        .supports_dont_fragment = supports_dont_fragment,
    };
}

fn initTestServer(
    allocator: std.mem.Allocator,
    io: std.Io,
    supports_dont_fragment: bool,
) !TurnUdpServer {
    var attempt: usize = 0;
    while (attempt < 64) : (attempt += 1) {
        const start: u16 = @intCast(50_000 + attempt * 4);
        const result = TurnUdpServer.init(allocator, io, .{
            .listen = .{ .ip4 = .loopback(0) },
            .core = testCoreConfig(start, supports_dont_fragment),
        }) catch |err| {
            if (err == error.AddressInUse) continue;
            return err;
        };
        return result;
    }
    return error.AddressInUse;
}

fn testRawIpv4IcmpError(
    relayed: stun.Endpoint,
    peer: stun.Endpoint,
    icmp_type: u8,
    code: u8,
    mtu: u16,
) ![56]u8 {
    const relayed_ipv4 = switch (relayed.address) {
        .ipv4 => |bytes| bytes,
        .ipv6 => return error.TestExpectedIpv4,
    };
    const peer_ipv4 = switch (peer.address) {
        .ipv4 => |bytes| bytes,
        .ipv6 => return error.TestExpectedIpv4,
    };
    var packet: [56]u8 = @splat(0);
    packet[0] = 0x45;
    std.mem.writeInt(u16, packet[2..4], 56, .big);
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].* = .{ 127, 0, 0, 1 };
    packet[16..20].* = .{ 127, 0, 0, 1 };

    packet[20] = icmp_type;
    packet[21] = code;
    std.mem.writeInt(u16, packet[26..28], mtu, .big);

    const inner = packet[28..];
    inner[0] = 0x45;
    std.mem.writeInt(u16, inner[2..4], 28, .big);
    inner[8] = 64;
    inner[9] = 17;
    inner[12..16].* = relayed_ipv4;
    inner[16..20].* = peer_ipv4;
    std.mem.writeInt(u16, inner[20..22], relayed.port, .big);
    std.mem.writeInt(u16, inner[22..24], peer.port, .big);
    std.mem.writeInt(u16, inner[24..26], 8, .big);
    return packet;
}

fn testRelayIndex(
    server: *const TurnUdpServer,
    relayed: stun.Endpoint,
) !usize {
    for (0..server.relayCount()) |index| {
        const endpoint = server.relayEndpoint(index) orelse continue;
        if (endpointsEqual(endpoint, relayed)) return index;
    }
    return error.TestExpectedRelaySocket;
}

test "TURN UDP server relays allocations, permissions and channel data over loopback" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try initTestServer(allocator, io, true);
    defer server.deinit();
    try std.testing.expectEqual(@as(usize, 4), server.relayCount());
    try std.testing.expect(server.nextTimerDeadlineUs() == null);
    var poll_descriptors: [5]std.posix.pollfd = undefined;
    try std.testing.expectEqual(
        @as(usize, 5),
        try server.fillPollDescriptors(&poll_descriptors),
    );
    var small_descriptors: [4]std.posix.pollfd = undefined;
    try std.testing.expectError(
        error.InvalidArgument,
        server.fillPollDescriptors(&small_descriptors),
    );

    const client_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5455, .low = 1 },
        .{},
    );
    var client_random = std.Random.DefaultPrng.init(0x5455524e);
    var client = try turn_udp_client.TurnUdpClient.init(
        allocator,
        io,
        client_socket,
        client_random.random(),
        .{
            .server = endpointFromAddress(server.controlAddress()),
            .username = "user",
            .password = "pass",
            .requested_lifetime_seconds = 1_200,
            .dont_fragment = true,
        },
    );
    defer client.deinit();

    try client.startAllocate(1_000_000);
    try std.testing.expectEqual(
        ControlOutcome.responded,
        try server.receiveAndDispatchControl(1_000_000),
    );
    try std.testing.expectEqual(
        turn_udp_client.DispatchOutcome.challenge_retried,
        try client.receiveAndDispatch(1_000_100),
    );
    try std.testing.expectEqual(
        ControlOutcome.responded,
        try server.receiveAndDispatchControl(1_000_200),
    );
    try std.testing.expectEqual(
        turn_udp_client.DispatchOutcome.allocated,
        try client.receiveAndDispatch(1_000_300),
    );
    const allocation = client.turnClientConst().currentAllocation() orelse
        return error.TestExpectedAllocation;
    const relayed = allocation.relayed_address;
    const relay_index = try testRelayIndex(&server, relayed);
    try std.testing.expect(server.nextTimerDeadlineUs() != null);

    var peer_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5455, .low = 2 },
        .{},
    );
    defer peer_socket.close(io);
    const peer_endpoint = endpointFromAddress(peer_socket.localAddress());

    try client.createPermission(1_100_000, peer_endpoint);
    try std.testing.expectEqual(
        ControlOutcome.responded,
        try server.receiveAndDispatchControl(1_100_000),
    );
    try std.testing.expectEqual(
        turn_udp_client.DispatchOutcome.permission_created,
        try client.receiveAndDispatch(1_100_100),
    );

    try client.sendData(1_200_000, peer_endpoint, "ping");
    try std.testing.expectEqual(
        ControlOutcome.relayed_to_peer,
        try server.receiveAndDispatchControl(1_200_000),
    );
    var peer_packet = try peer_socket.receive(io, allocator, 65_535);
    defer peer_packet.packet.release();
    try std.testing.expectEqualStrings("ping", peer_packet.packet.bytes());
    try std.testing.expect(endpointsEqual(
        endpointFromAddress(peer_packet.source),
        relayed,
    ));

    try peer_socket.send(io, addressFromStunEndpoint(relayed), "pong");
    try std.testing.expectEqual(
        RelayOutcome.relayed_to_client,
        try server.receiveAndDispatchRelay(relay_index, 1_300_000),
    );
    try std.testing.expectEqual(
        turn_udp_client.DispatchOutcome.data,
        try client.receiveAndDispatch(1_300_100),
    );
    var received_data = client.takeReceivedData() orelse
        return error.TestExpectedReceivedData;
    defer received_data.deinit(allocator);
    try std.testing.expect(endpointsEqual(
        endpointFromAddress(peer_socket.localAddress()),
        received_data.peer,
    ));
    try std.testing.expectEqualStrings("pong", received_data.payload);

    try client.channelBind(1_400_000, 0x4001, peer_endpoint);
    try std.testing.expectEqual(
        ControlOutcome.responded,
        try server.receiveAndDispatchControl(1_400_000),
    );
    try std.testing.expectEqual(
        turn_udp_client.DispatchOutcome.channel_bound,
        try client.receiveAndDispatch(1_400_100),
    );

    try client.sendChannelData(1_500_000, 0x4001, "channel out");
    try std.testing.expectEqual(
        ControlOutcome.relayed_to_peer,
        try server.receiveAndDispatchControl(1_500_000),
    );
    var channel_packet = try peer_socket.receive(io, allocator, 65_535);
    defer channel_packet.packet.release();
    try std.testing.expectEqualStrings(
        "channel out",
        channel_packet.packet.bytes(),
    );
    try peer_socket.send(
        io,
        addressFromStunEndpoint(relayed),
        "channel in",
    );
    try std.testing.expectEqual(
        RelayOutcome.relayed_to_client,
        try server.receiveAndDispatchRelay(relay_index, 1_500_100),
    );
    try std.testing.expectEqual(
        turn_udp_client.DispatchOutcome.channel_data,
        try client.receiveAndDispatch(1_500_200),
    );
    var received_channel = client.takeReceivedData() orelse
        return error.TestExpectedReceivedData;
    defer received_channel.deinit(allocator);
    try std.testing.expectEqual(@as(?u16, 0x4001), received_channel.channel);
    try std.testing.expectEqualStrings("channel in", received_channel.payload);

    try client.refreshAllocation(1_600_000, 1_200);
    try std.testing.expectEqual(
        ControlOutcome.responded,
        try server.receiveAndDispatchControl(1_600_000),
    );
    try std.testing.expectEqual(
        turn_udp_client.DispatchOutcome.refreshed,
        try client.receiveAndDispatch(1_600_100),
    );

    try std.testing.expectEqual(
        RelayOutcome.relayed_to_client,
        try server.dispatchPeerIcmp(
            relay_index,
            .{ .peer = peer_endpoint, .icmp_type = 3, .code = 3 },
            1_700_000,
        ),
    );
    try std.testing.expectEqual(
        turn_udp_client.DispatchOutcome.data,
        try client.receiveAndDispatch(1_700_100),
    );
    var received_icmp = client.takeReceivedData() orelse
        return error.TestExpectedReceivedData;
    defer received_icmp.deinit(allocator);
    const icmp = received_icmp.icmp orelse return error.TestExpectedIcmp;
    try std.testing.expectEqual(@as(u8, 3), icmp.icmp_type);
    try std.testing.expectEqual(@as(u8, 3), icmp.code);
    try std.testing.expectEqual(@as(usize, 0), received_icmp.payload.len);

    const raw_icmp = try testRawIpv4IcmpError(
        relayed,
        peer_endpoint,
        3,
        4,
        1_280,
    );
    try std.testing.expectEqual(
        RelayOutcome.relayed_to_client,
        try server.dispatchRawIcmpError(relay_index, &raw_icmp, 1_800_000),
    );
    try std.testing.expectEqual(
        turn_udp_client.DispatchOutcome.data,
        try client.receiveAndDispatch(1_800_100),
    );
    var received_raw_icmp = client.takeReceivedData() orelse
        return error.TestExpectedReceivedData;
    defer received_raw_icmp.deinit(allocator);
    try std.testing.expect(endpointsEqual(
        peer_endpoint,
        received_raw_icmp.peer,
    ));
    const raw_icmp_value = received_raw_icmp.icmp orelse
        return error.TestExpectedIcmp;
    try std.testing.expectEqual(@as(u8, 3), raw_icmp_value.icmp_type);
    try std.testing.expectEqual(@as(u8, 4), raw_icmp_value.code);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0x05, 0x00 },
        &raw_icmp_value.error_data,
    );

    try std.testing.expectEqual(
        RelayOutcome.relayed_to_client,
        try server.dispatchRawIcmpPayload(
            relay_index,
            .ipv4,
            raw_icmp[20..],
            1_900_000,
        ),
    );
    try std.testing.expectEqual(
        turn_udp_client.DispatchOutcome.data,
        try client.receiveAndDispatch(1_900_100),
    );
    var received_payload_icmp = client.takeReceivedData() orelse
        return error.TestExpectedReceivedData;
    defer received_payload_icmp.deinit(allocator);

    var malformed_raw = raw_icmp;
    malformed_raw[0] = 0x55;
    try std.testing.expectEqual(
        RelayOutcome.ignored,
        try server.dispatchRawIcmpError(
            relay_index,
            &malformed_raw,
            2_000_000,
        ),
    );
    var mismatched_relayed = relayed;
    mismatched_relayed.port +%= 1;
    const mismatched_raw = try testRawIpv4IcmpError(
        mismatched_relayed,
        peer_endpoint,
        3,
        4,
        1_280,
    );
    try std.testing.expectEqual(
        RelayOutcome.ignored,
        try server.dispatchRawIcmpError(
            relay_index,
            &mismatched_raw,
            2_100_000,
        ),
    );
    const automatic_raw = try testRawIpv4IcmpError(
        relayed,
        peer_endpoint,
        3,
        4,
        1_280,
    );
    try std.testing.expectEqual(
        RelayOutcome.relayed_to_client,
        try server.dispatchRawIcmpPacket(&automatic_raw, 2_200_000),
    );
    try std.testing.expectEqual(
        turn_udp_client.DispatchOutcome.data,
        try client.receiveAndDispatch(2_200_100),
    );
    var automatic_icmp = client.takeReceivedData() orelse
        return error.TestExpectedReceivedData;
    defer automatic_icmp.deinit(allocator);
    try std.testing.expectEqual(
        RelayOutcome.ignored,
        try server.dispatchRawIcmpPacket(&mismatched_raw, 2_300_000),
    );

    const stats = server.stats();
    try std.testing.expect(stats.control_responses_sent >= 5);
    try std.testing.expect(stats.control_relays_sent >= 2);
    try std.testing.expect(stats.relay_datagrams_received >= 2);
    try std.testing.expectEqual(@as(u64, 4), stats.icmp_errors_dispatched);
    try std.testing.expectEqual(@as(u64, 3), stats.icmp_errors_ignored);
    try std.testing.expect(stats.dont_fragment_toggles >= 2);

    const expiry = server.pollTimers(1_202_000_000);
    try std.testing.expectEqual(@as(usize, 1), expiry.allocations_removed);
    try std.testing.expectEqual(@as(usize, 0), server.coreConst().allocationCount());
    try std.testing.expect(server.stats().allocations_expired >= 1);
}

test "TURN UDP server validates relay pool bounds and unspecified addresses" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var core_config = testCoreConfig(50_000, false);
    core_config.relay_port_end = 50_256;
    try std.testing.expectError(error.InvalidArgument, TurnUdpServer.init(
        allocator,
        io,
        .{
            .listen = .{ .ip4 = .loopback(0) },
            .core = core_config,
        },
    ));

    core_config = testCoreConfig(50_000, false);
    core_config.ipv4_relay_address = .{ .ipv4 = .{ 0, 0, 0, 0 } };
    try std.testing.expectError(error.InvalidArgument, TurnUdpServer.init(
        allocator,
        io,
        .{
            .listen = .{ .ip4 = .loopback(0) },
            .core = core_config,
        },
    ));

    if (!net.udp_dont_fragment_supported) {
        core_config = testCoreConfig(50_000, true);
        try std.testing.expectError(error.UnsupportedPlatform, TurnUdpServer.init(
            allocator,
            io,
            .{
                .listen = .{ .ip4 = .loopback(0) },
                .core = core_config,
            },
        ));
    }

    core_config = testCoreConfig(50_000, false);
    try std.testing.expectError(error.InvalidArgument, TurnUdpServer.init(
        allocator,
        io,
        .{
            .listen = .{ .ip4 = .loopback(0) },
            .core = core_config,
            .maximum_datagram_size = 0,
        },
    ));
}

fn initTestTcpServer(
    allocator: std.mem.Allocator,
    io: std.Io,
) !TurnUdpServer {
    var attempt: usize = 0;
    while (attempt < 64) : (attempt += 1) {
        const start: u16 = @intCast(51_000 + attempt * 4);
        const result = TurnUdpServer.init(allocator, io, .{
            .listen = .{ .ip4 = .loopback(0) },
            .core = testCoreConfig(start, false),
            .tcp_listen = .{ .ip4 = .loopback(0) },
            .maximum_tcp_connections = 4,
            .maximum_tcp_message_size = 16_384,
        }) catch |err| {
            if (err == error.AddressInUse) continue;
            return err;
        };
        return result;
    }
    return error.AddressInUse;
}

fn readTestTcpFrame(
    session: *net.TcpSession,
    io: std.Io,
    buffer: []u8,
) ![]const u8 {
    var used: usize = 0;
    while (used < buffer.len) {
        const header = turn.framing.parseTcpFrameHeader(buffer[0..used]) catch |err| switch (err) {
            error.Truncated => {
                const count = try session.readSome(io, buffer[used..]);
                used += count;
                continue;
            },
            else => return err,
        };
        if (used < header.total_length) {
            const count = try session.readSome(io, buffer[used..]);
            used += count;
            continue;
        }
        return buffer[0..header.total_length];
    }
    return error.TestExpectedTcpFrame;
}

fn tcpRoundTrip(
    allocator: std.mem.Allocator,
    io: std.Io,
    server: *TurnUdpServer,
    session: *net.TcpSession,
    client: *turn.client.TurnClient,
    server_endpoint: stun.Endpoint,
    request: []const u8,
    now_us: u64,
    response_buffer: []u8,
) !turn.client.IncomingOutcome {
    _ = allocator;
    try session.writeAll(io, request);
    _ = try server.receiveAndDispatchTcp(0, now_us);
    const frame = try readTestTcpFrame(session, io, response_buffer);
    return client.handleDatagram(frame, server_endpoint, now_us + 100);
}

fn testTcpTransaction(value: u8) [stun.transaction_id_length]u8 {
    var transaction_id: [stun.transaction_id_length]u8 = @splat(value);
    transaction_id[0] = value;
    transaction_id[stun.transaction_id_length - 1] = value +% 1;
    return transaction_id;
}

test "TURN TCP server dispatches STUN and ChannelData over loopback" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try initTestTcpServer(allocator, io);
    defer server.deinit();
    const tcp_address = server.tcpAddress() orelse
        return error.TestExpectedTcpAddress;
    const tcp_endpoint = endpointFromAddress(tcp_address);
    var poll_descriptors: [8]std.posix.pollfd = undefined;
    const filled = try server.fillPollDescriptors(&poll_descriptors);
    try std.testing.expectEqual(@as(usize, 6), filled);

    var session = try net.TcpSession.connect(
        io,
        tcp_address,
        .{ .high = 0x5455_4350, .low = 1 },
    );
    defer session.close(io);
    try std.testing.expect(try server.acceptTcpConnection());
    try std.testing.expectEqual(@as(usize, 1), server.tcpConnectionCount());
    try std.testing.expectEqual(
        @as(usize, 7),
        try server.fillPollDescriptors(&poll_descriptors),
    );

    var client = try turn.client.TurnClient.init(allocator, .{
        .server = tcp_endpoint,
        .username = "user",
        .password = "pass",
        .requested_lifetime_seconds = 1_200,
    });
    defer client.deinit();
    var response_buffer: [16_384]u8 = undefined;

    const first_allocate = try client.startAllocate(
        allocator,
        testTcpTransaction(1),
        1_000_000,
    );
    defer allocator.free(first_allocate);
    const challenge = try tcpRoundTrip(
        allocator,
        io,
        &server,
        &session,
        &client,
        tcp_endpoint,
        first_allocate,
        1_000_000,
        &response_buffer,
    );
    try std.testing.expect(challenge == .challenge);
    try std.testing.expectEqual(@as(u16, 401), challenge.challenge.error_code);

    const second_allocate = try client.startAllocate(
        allocator,
        testTcpTransaction(2),
        1_000_200,
    );
    defer allocator.free(second_allocate);
    const allocated = try tcpRoundTrip(
        allocator,
        io,
        &server,
        &session,
        &client,
        tcp_endpoint,
        second_allocate,
        1_000_200,
        &response_buffer,
    );
    try std.testing.expect(allocated == .allocated);
    const relayed = allocated.allocated.relayed_address;
    const relay_index = try testRelayIndex(&server, relayed);

    var peer_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 0x5455_4351, .low = 1 },
        .{},
    );
    defer peer_socket.close(io);
    const peer_address = peer_socket.localAddress();
    const peer = endpointFromAddress(peer_address);

    const permission = try client.startCreatePermission(
        allocator,
        testTcpTransaction(3),
        1_100_000,
        peer,
    );
    defer allocator.free(permission);
    const permission_created = try tcpRoundTrip(
        allocator,
        io,
        &server,
        &session,
        &client,
        tcp_endpoint,
        permission,
        1_100_000,
        &response_buffer,
    );
    try std.testing.expect(permission_created == .permission_created);

    const send_indication = try client.sendIndication(
        allocator,
        testTcpTransaction(4),
        peer,
        "tcp to peer",
        1_200_000,
    );
    defer allocator.free(send_indication);
    try session.writeAll(io, send_indication);
    _ = try server.receiveAndDispatchTcp(0, 1_200_000);
    var peer_receive = try peer_socket.receive(io, allocator, 1024);
    defer peer_receive.packet.release();
    try std.testing.expectEqualStrings("tcp to peer", peer_receive.packet.bytes());
    try std.testing.expectEqual(relayed.port, peer_receive.source.getPort());

    const channel_bind = try client.startChannelBind(
        allocator,
        testTcpTransaction(5),
        1_300_000,
        0x4000,
        peer,
    );
    defer allocator.free(channel_bind);
    const channel_bound = try tcpRoundTrip(
        allocator,
        io,
        &server,
        &session,
        &client,
        tcp_endpoint,
        channel_bind,
        1_300_000,
        &response_buffer,
    );
    try std.testing.expect(channel_bound == .channel_bound);

    const channel_data = try client.sendChannelData(
        allocator,
        0x4000,
        "tcp channel",
        1_400_000,
    );
    defer allocator.free(channel_data);
    try session.writeAll(io, channel_data);
    _ = try server.receiveAndDispatchTcp(0, 1_400_000);
    var channel_receive = try peer_socket.receive(io, allocator, 1024);
    defer channel_receive.packet.release();
    try std.testing.expectEqualStrings(
        "tcp channel",
        channel_receive.packet.bytes(),
    );

    try peer_socket.send(
        io,
        addressFromStunEndpoint(relayed),
        "peer channel",
    );
    var relay_poll = [1]std.posix.pollfd{.{
        .fd = server.relayFileDescriptor(relay_index).?,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    try std.testing.expect((try std.posix.poll(&relay_poll, 1_000)) > 0);
    try std.testing.expectEqual(
        RelayOutcome.relayed_to_client,
        try server.receiveAndDispatchRelay(relay_index, 1_500_000),
    );
    const channel_response = try readTestTcpFrame(
        &session,
        io,
        &response_buffer,
    );
    try std.testing.expectEqual(@as(usize, 0), channel_response.len % 4);
    const incoming = try client.handleDatagram(
        channel_response,
        tcp_endpoint,
        1_500_100,
    );
    try std.testing.expect(incoming == .channel_data);
    try std.testing.expectEqualStrings("peer channel", incoming.channel_data.data);
    try std.testing.expectEqual(turn.framing.TcpFrameKind.channel_data, blk: {
        const header = try turn.framing.parseTcpFrameHeader(channel_response);
        break :blk header.kind;
    });

    server.closeTcpConnection(0);
    try std.testing.expectEqual(@as(usize, 0), server.tcpConnectionCount());
    const stats = server.stats();
    try std.testing.expectEqual(@as(u64, 1), stats.tcp_connections_accepted);
    try std.testing.expectEqual(@as(u64, 1), stats.tcp_connections_closed);
    try std.testing.expect(stats.tcp_messages_received >= 5);
    try std.testing.expect(stats.tcp_messages_sent >= 5);
}
