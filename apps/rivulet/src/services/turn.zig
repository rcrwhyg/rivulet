const std = @import("std");
const rivulet_config = @import("rivulet-config");
const rivulet_net = @import("rivulet-net");
const rivulet_server = @import("rivulet-server");
const rivulet_crypto_transport = @import("rivulet-crypto-transport");
const rivulet_observability = @import("rivulet-observability");
const endpoints = @import("../endpoints.zig");

const webrtc_stun = rivulet_crypto_transport.webrtc_stun;
const stunEndpointFromAddress = endpoints.stunEndpointFromAddress;

pub const TurnRuntime = struct {
    client: rivulet_server.TurnUdpClient,

    pub fn init(
        self: *TurnRuntime,
        allocator: std.mem.Allocator,
        io: std.Io,
        config: rivulet_config.TurnConfig,
        random: std.Random,
    ) !void {
        const server_address = try rivulet_net.Address.parseLiteral(config.server);
        const server_endpoint = stunEndpointFromAddress(
            server_address,
            server_address.getPort(),
        ) orelse return error.InvalidTurnConfig;
        const requested_address_family: ?webrtc_stun.AddressFamily =
            if (config.address_family.len == 0)
                null
            else if (std.mem.eql(u8, config.address_family, "ipv4"))
                .ipv4
            else if (std.mem.eql(u8, config.address_family, "ipv6"))
                .ipv6
            else
                return error.InvalidTurnConfig;
        const additional_address_family: ?webrtc_stun.AddressFamily =
            if (config.additional_address_family.len == 0)
                null
            else if (std.mem.eql(u8, config.additional_address_family, "ipv6"))
                .ipv6
            else
                return error.InvalidTurnConfig;
        const bind_address: rivulet_net.Address = if (config.bind.len != 0)
            try rivulet_net.Address.parseLiteral(config.bind)
        else switch (server_address) {
            .ip4 => .{ .ip4 = .unspecified(0) },
            .ip6 => .{ .ip6 = .unspecified(0) },
        };
        var socket = try rivulet_net.UdpSession.bind(
            io,
            bind_address,
            .{ .high = 0x5455_524E, .low = 1 },
            .{
                .ip6_only = switch (bind_address) {
                    .ip4 => null,
                    .ip6 => false,
                },
            },
        );
        errdefer socket.close(io);
        var client = try rivulet_server.TurnUdpClient.initWithOptions(
            allocator,
            io,
            socket,
            random,
            .{
                .server = server_endpoint,
                .username = config.username,
                .password = config.password,
                .realm = if (config.realm.len != 0) config.realm else null,
                .nonce = if (config.nonce.len != 0) config.nonce else null,
                .software = config.software,
                .requested_lifetime_seconds = config.requested_lifetime_seconds,
                .requested_address_family = requested_address_family,
                .additional_address_family = additional_address_family,
                .dont_fragment = config.dont_fragment,
                .max_channels = config.maximum_channels,
                .max_permissions = config.maximum_permissions,
                .max_transactions = config.maximum_transactions,
            },
            .{
                .initial_retry_us = config.initial_retry_ms * std.time.us_per_ms,
                .maximum_retry_us = config.maximum_retry_ms * std.time.us_per_ms,
                .maximum_retransmits = config.maximum_retransmits,
                .automatic_allocation_refresh = config.automatic_allocation_refresh,
                .automatic_authentication_retry = config.automatic_authentication_retry,
                .max_inbox_messages = config.max_inbox_messages,
            },
        );
        errdefer client.deinit();
        self.* = .{
            .client = client,
        };
    }

    pub fn deinit(self: *TurnRuntime) void {
        self.client.deinit();
        self.* = undefined;
    }

    pub fn start(self: *TurnRuntime, now_us: u64) !void {
        try self.client.startAllocate(now_us);
    }

    pub fn shutdown(self: *TurnRuntime, now_us: u64) void {
        if (!self.allocationActive()) return;
        self.client.refreshAllocation(now_us, 0) catch {};
    }

    pub fn receiveAndDispatch(
        self: *TurnRuntime,
        now_us: u64,
    ) !?rivulet_server.TurnUdpReceivedData {
        _ = try self.client.receiveAndDispatch(now_us);
        return self.client.takeReceivedData();
    }

    pub fn pollTimers(
        self: *TurnRuntime,
        now_us: u64,
    ) !rivulet_server.TurnUdpTimerOutcome {
        return self.client.pollTimers(now_us);
    }

    pub fn nextTimerDeadlineUs(self: *const TurnRuntime) ?u64 {
        return self.client.nextTimerDeadlineUs();
    }

    pub fn fileDescriptor(self: *const TurnRuntime) std.posix.fd_t {
        return self.client.fileDescriptor();
    }

    pub fn allocationActive(self: *const TurnRuntime) bool {
        return self.client.turnClientConst().currentState() == .allocated;
    }

    pub fn relayedEndpoint(
        self: *const TurnRuntime,
    ) ?rivulet_crypto_transport.webrtc_stun.Endpoint {
        const allocation = self.client.turnClientConst().currentAllocation() orelse
            return null;
        return allocation.relayed_address;
    }

    pub fn additionalRelayedEndpoint(
        self: *const TurnRuntime,
    ) ?rivulet_crypto_transport.webrtc_stun.Endpoint {
        const allocation = self.client.turnClientConst().currentAllocation() orelse
            return null;
        return allocation.additional_relayed_address;
    }
};

pub fn publishTurnMetrics(
    runtime: *TurnRuntime,
    metrics: *rivulet_observability.MetricRegistry,
) void {
    const client = &runtime.client;
    const turn_client = client.turnClientConst();
    metrics.setGauge(
        "rivulet_turn_allocation_active",
        "Whether the configured TURN allocation is active.",
        @floatFromInt(@intFromBool(turn_client.currentState() == .allocated)),
    ) catch |err| {
        std.debug.print("cannot publish TURN allocation metric: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_turn_pending_requests",
        "TURN requests awaiting a response.",
        @floatFromInt(client.pendingCount()),
    ) catch |err| {
        std.debug.print("cannot publish TURN pending-request metric: {t}\n", .{err});
    };
    metrics.setGauge(
        "rivulet_turn_inbox_messages",
        "Relayed messages currently buffered by the TURN client adapter.",
        @floatFromInt(client.inboxCount()),
    ) catch |err| {
        std.debug.print("cannot publish TURN inbox metric: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_datagrams_received_total",
        "TURN UDP datagrams received.",
        client.datagrams_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN receive metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_datagrams_sent_total",
        "TURN UDP datagrams sent.",
        client.datagrams_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN send metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_requests_sent_total",
        "TURN requests sent, including authentication retries.",
        client.requests_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN request metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_retransmissions_total",
        "TURN request retransmissions sent.",
        client.retransmissions_sent,
    ) catch |err| {
        std.debug.print("cannot publish TURN retransmission metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_challenge_retries_total",
        "TURN requests retried after 401 or 438 challenges.",
        client.challenge_retries,
    ) catch |err| {
        std.debug.print("cannot publish TURN challenge metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_transactions_timed_out_total",
        "TURN requests retired after exhausting retransmissions.",
        client.transactions_timed_out,
    ) catch |err| {
        std.debug.print("cannot publish TURN timeout metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_data_indications_received_total",
        "TURN Data indications accepted into the adapter inbox.",
        client.data_indications_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN data metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_icmp_indications_received_total",
        "TURN ICMP Data indications accepted into the adapter inbox.",
        client.icmp_indications_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN ICMP metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_channel_data_received_total",
        "TURN ChannelData datagrams accepted into the adapter inbox.",
        client.channel_data_received,
    ) catch |err| {
        std.debug.print("cannot publish TURN channel-data metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_inbox_dropped_total",
        "TURN relayed payloads dropped by the bounded inbox.",
        client.inbox_dropped,
    ) catch |err| {
        std.debug.print("cannot publish TURN inbox-drop metrics: {t}\n", .{err});
    };
    metrics.setCounter(
        "rivulet_turn_unknown_datagrams_total",
        "TURN datagrams ignored from unexpected source endpoints.",
        client.unknown_datagrams,
    ) catch |err| {
        std.debug.print("cannot publish TURN unknown-source metrics: {t}\n", .{err});
    };
}
