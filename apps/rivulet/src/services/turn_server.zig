const std = @import("std");
const rivulet_config = @import("rivulet-config");
const rivulet_net = @import("rivulet-net");
const rivulet_server = @import("rivulet-server");
const rivulet_crypto_transport = @import("rivulet-crypto-transport");
const rivulet_observability = @import("rivulet-observability");

const webrtc_stun = rivulet_crypto_transport.webrtc_stun;
const webrtc_turn_server = rivulet_crypto_transport.webrtc_turn_server;

pub const TurnServerRuntime = struct {
    allocator: std.mem.Allocator,
    server: rivulet_server.TurnUdpServer,
    credentials: []webrtc_turn_server.Credential,
    nonce: []u8,

    pub fn init(
        self: *TurnServerRuntime,
        allocator: std.mem.Allocator,
        io: std.Io,
        config: rivulet_config.TurnServerConfig,
    ) !void {
        const listen = rivulet_net.Address.parseLiteral(config.listen) catch
            return error.InvalidTurnServerConfig;
        const tcp_listen: ?rivulet_net.Address = if (config.tcp_listen.len == 0)
            null
        else
            rivulet_net.Address.parseLiteral(config.tcp_listen) catch
                return error.InvalidTurnServerConfig;
        const ipv4_relay_address = try parseTurnServerRelayAddress(
            config.ipv4_relay_address,
            .ipv4,
        );
        const ipv6_relay_address = try parseTurnServerRelayAddress(
            config.ipv6_relay_address,
            .ipv6,
        );
        const credentials = try dupeTurnServerRuntimeCredentials(
            allocator,
            config.credentials,
        );
        errdefer freeTurnServerRuntimeCredentials(allocator, credentials);
        const nonce = try createTurnServerNonce(allocator, io, config.nonce);
        errdefer freeTurnServerRuntimeSecret(allocator, nonce);

        var reservation_token_key: [16]u8 = undefined;
        if (config.reservation_token_key_hex.len != 0) {
            const decoded = std.fmt.hexToBytes(
                &reservation_token_key,
                config.reservation_token_key_hex,
            ) catch return error.InvalidTurnServerConfig;
            if (decoded.len != reservation_token_key.len) {
                return error.InvalidTurnServerConfig;
            }
        } else {
            try io.randomSecure(&reservation_token_key);
        }
        defer std.crypto.secureZero(u8, &reservation_token_key);

        const core_config: webrtc_turn_server.Config = .{
            .realm = config.realm,
            .nonce = nonce,
            .software = config.software,
            .credentials = credentials,
            .ipv4_relay_address = ipv4_relay_address,
            .ipv6_relay_address = ipv6_relay_address,
            .relay_port_start = config.relay_port_start,
            .relay_port_end = config.relay_port_end,
            .default_lifetime_seconds = config.default_lifetime_seconds,
            .maximum_lifetime_seconds = config.maximum_lifetime_seconds,
            .maximum_allocations = config.maximum_allocations,
            .maximum_allocations_per_user = config.maximum_allocations_per_user,
            .maximum_permissions_per_allocation = config.maximum_permissions_per_allocation,
            .maximum_channels_per_allocation = config.maximum_channels_per_allocation,
            .reservation_lifetime_seconds = config.reservation_lifetime_seconds,
            .maximum_reservations = config.maximum_reservations,
            .reservation_token_key = reservation_token_key,
            .supports_dont_fragment = config.supports_dont_fragment,
        };
        var server = try rivulet_server.TurnUdpServer.init(
            allocator,
            io,
            .{
                .listen = listen,
                .core = core_config,
                .raw_icmp = config.raw_icmp,
                .maximum_datagram_size = config.maximum_datagram_size,
                .tcp_listen = tcp_listen,
                .maximum_tcp_connections = config.maximum_tcp_connections,
                .maximum_tcp_message_size = config.maximum_tcp_message_size,
            },
        );
        errdefer server.deinit();
        self.* = .{
            .allocator = allocator,
            .server = server,
            .credentials = credentials,
            .nonce = nonce,
        };
    }

    pub fn deinit(self: *TurnServerRuntime) void {
        self.server.deinit();
        freeTurnServerRuntimeCredentials(self.allocator, self.credentials);
        freeTurnServerRuntimeSecret(self.allocator, self.nonce);
        self.* = undefined;
    }
};

fn parseTurnServerRelayAddress(
    text: []const u8,
    expected_family: webrtc_stun.AddressFamily,
) !?webrtc_stun.Address {
    if (text.len == 0) return null;
    const address = rivulet_net.Address.parseLiteral(text) catch
        return error.InvalidTurnServerConfig;
    if (address.getPort() != 0) return error.InvalidTurnServerConfig;
    return switch (expected_family) {
        .ipv4 => switch (address) {
            .ip4 => |ipv4| blk: {
                if (std.mem.allEqual(u8, &ipv4.bytes, 0)) {
                    return error.InvalidTurnServerConfig;
                }
                break :blk .{ .ipv4 = ipv4.bytes };
            },
            .ip6 => error.InvalidTurnServerConfig,
        },
        .ipv6 => switch (address) {
            .ip6 => |ipv6| blk: {
                if (std.mem.allEqual(u8, &ipv6.bytes, 0)) {
                    return error.InvalidTurnServerConfig;
                }
                break :blk .{ .ipv6 = ipv6.bytes };
            },
            .ip4 => error.InvalidTurnServerConfig,
        },
    };
}

fn dupeTurnServerRuntimeCredentials(
    allocator: std.mem.Allocator,
    source: []const rivulet_config.TurnServerCredential,
) ![]webrtc_turn_server.Credential {
    const credentials = try allocator.alloc(
        webrtc_turn_server.Credential,
        source.len,
    );
    var copied: usize = 0;
    errdefer {
        freeTurnServerRuntimeCredentials(allocator, credentials[0..copied]);
        allocator.free(credentials);
    }
    for (source) |credential| {
        const username = try allocator.dupe(u8, credential.username);
        errdefer allocator.free(username);
        const password = try dupeTurnServerRuntimeSecret(
            allocator,
            credential.password,
        );
        credentials[copied] = .{
            .username = username,
            .password = password,
        };
        copied += 1;
    }
    return credentials;
}

fn dupeTurnServerRuntimeSecret(
    allocator: std.mem.Allocator,
    source: []const u8,
) ![]u8 {
    const copy = try allocator.dupe(u8, source);
    errdefer freeTurnServerRuntimeSecret(allocator, copy);
    return copy;
}

fn freeTurnServerRuntimeCredentials(
    allocator: std.mem.Allocator,
    credentials: []webrtc_turn_server.Credential,
) void {
    for (credentials) |credential| {
        if (credential.username.len != 0) {
            allocator.free(credential.username);
        }
        freeTurnServerRuntimeSecret(allocator, credential.password);
    }
    if (credentials.len != 0) allocator.free(credentials);
}

fn freeTurnServerRuntimeSecret(
    allocator: std.mem.Allocator,
    secret: []const u8,
) void {
    if (secret.len != 0) {
        std.crypto.secureZero(u8, @constCast(secret));
    }
    allocator.free(secret);
}

fn createTurnServerNonce(
    allocator: std.mem.Allocator,
    io: std.Io,
    configured: []const u8,
) ![]u8 {
    if (configured.len != 0) return allocator.dupe(u8, configured);
    var random_bytes: [16]u8 = undefined;
    try io.randomSecure(&random_bytes);
    defer std.crypto.secureZero(u8, &random_bytes);
    const encoded = std.fmt.bytesToHex(random_bytes, .lower);
    return allocator.dupe(u8, &encoded);
}

pub fn publishTurnServerMetrics(
    runtime: *TurnServerRuntime,
    metrics: *rivulet_observability.MetricRegistry,
) void {
    const server = &runtime.server;
    const stats = server.stats();
    metrics.setGauge(
        "rivulet_turn_server_relay_sockets",
        "Pre-bound TURN server relay UDP sockets.",
        @floatFromInt(server.relayCount()),
    ) catch |err| {
        std.debug.print("cannot publish TURN server relay-socket metric: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_turn_server_active_allocations",
        "Active TURN server allocations.",
        @floatFromInt(server.coreConst().allocationCount()),
    ) catch |err| {
        std.debug.print("cannot publish TURN server allocation metric: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_turn_server_active_reservations",
        "Active TURN server port reservations.",
        @floatFromInt(server.coreConst().reservationCount()),
    ) catch |err| {
        std.debug.print("cannot publish TURN server reservation metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_control_datagrams_received_total",
        "TURN server client control datagrams received.",
        stats.control_datagrams_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN server control receive metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_control_responses_sent_total",
        "TURN server client control responses sent.",
        stats.control_responses_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN server control response metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_control_relays_sent_total",
        "TURN server application datagrams relayed to peers.",
        stats.control_relays_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN server control relay metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_control_datagrams_ignored_total",
        "TURN server client datagrams ignored.",
        stats.control_datagrams_ignored,
    ) catch |err| {
        std.debug.print("cannot publish TURN server ignored-control metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_relay_datagrams_received_total",
        "TURN server peer datagrams received on relay sockets.",
        stats.relay_datagrams_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN server relay receive metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_relay_client_messages_sent_total",
        "TURN server relayed Data indications and ChannelData sent to clients.",
        stats.relay_client_messages_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN server relay send metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_relay_datagrams_ignored_total",
        "TURN server peer datagrams ignored.",
        stats.relay_datagrams_ignored,
    ) catch |err| {
        std.debug.print("cannot publish TURN server ignored-relay metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_icmp_errors_received_total",
        "TURN server ICMP error packets received.",
        stats.icmp_errors_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN server ICMP receive metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_icmp_errors_dispatched_total",
        "TURN server ICMP error Data indications dispatched to clients.",
        stats.icmp_errors_dispatched,
    ) catch |err| {
        std.debug.print("cannot publish TURN server ICMP dispatch metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_icmp_errors_ignored_total",
        "TURN server malformed or unauthorized ICMP errors ignored.",
        stats.icmp_errors_ignored,
    ) catch |err| {
        std.debug.print("cannot publish TURN server ignored-ICMP metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_allocations_expired_total",
        "TURN server allocations removed by expiry.",
        stats.allocations_expired,
    ) catch |err| {
        std.debug.print("cannot publish TURN server expired-allocation metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_permissions_expired_total",
        "TURN server permissions removed by expiry.",
        stats.permissions_expired,
    ) catch |err| {
        std.debug.print("cannot publish TURN server expired-permission metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_channels_expired_total",
        "TURN server channels removed by expiry.",
        stats.channels_expired,
    ) catch |err| {
        std.debug.print("cannot publish TURN server expired-channel metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_reservations_expired_total",
        "TURN server port reservations removed by expiry.",
        stats.reservations_expired,
    ) catch |err| {
        std.debug.print("cannot publish TURN server expired-reservation metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_dont_fragment_toggles_total",
        "TURN server relay socket DF flag transitions.",
        stats.dont_fragment_toggles,
    ) catch |err| {
        std.debug.print("cannot publish TURN server DF-toggle metric: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_turn_server_tcp_connections_active",
        "Active TURN server TCP connections.",
        @floatFromInt(server.tcpConnectionCount()),
    ) catch |err| {
        std.debug.print("cannot publish TURN server TCP active metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_tcp_connections_accepted_total",
        "TURN server TCP connections accepted.",
        stats.tcp_connections_accepted,
    ) catch |err| {
        std.debug.print("cannot publish TURN server TCP accept metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_tcp_connections_closed_total",
        "TURN server TCP connections closed.",
        stats.tcp_connections_closed,
    ) catch |err| {
        std.debug.print("cannot publish TURN server TCP close metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_tcp_messages_received_total",
        "TURN server framed TCP messages received.",
        stats.tcp_messages_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN server TCP receive metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_tcp_messages_sent_total",
        "TURN server framed TCP messages sent.",
        stats.tcp_messages_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN server TCP send metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_server_tcp_protocol_errors_total",
        "TURN server malformed TCP frames rejected.",
        stats.tcp_protocol_errors,
    ) catch |err| {
        std.debug.print("cannot publish TURN server TCP error metric: {t}\n", .{err});
    };
}
