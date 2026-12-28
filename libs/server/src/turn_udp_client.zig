const std = @import("std");
const net = @import("rivulet-net");
const stun = @import("rivulet_stun");
const turn = @import("rivulet_turn");

pub const Address = net.Address;

const default_initial_retry_us: u64 = 500_000;
const default_maximum_retry_us: u64 = 1_600_000;
const default_maximum_retransmits: u32 = 7;
const default_max_inbox_messages: usize = 64;
const maximum_inbox_messages_limit: usize = 1_024;

pub const Options = struct {
    initial_retry_us: u64 = default_initial_retry_us,
    maximum_retry_us: u64 = default_maximum_retry_us,
    maximum_retransmits: u32 = default_maximum_retransmits,
    automatic_allocation_refresh: bool = true,
    automatic_authentication_retry: bool = true,
    max_inbox_messages: usize = default_max_inbox_messages,

    pub fn validate(self: *const Options) error{InvalidArgument}!void {
        if (self.initial_retry_us == 0 or
            self.maximum_retry_us < self.initial_retry_us or
            self.maximum_retry_us > 60_000_000 or
            self.maximum_retransmits == 0 or
            self.maximum_retransmits > 32 or
            self.max_inbox_messages == 0 or
            self.max_inbox_messages > maximum_inbox_messages_limit)
        {
            return error.InvalidArgument;
        }
    }
};

pub const DispatchOutcome = enum {
    allocated,
    refreshed,
    permission_created,
    channel_bound,
    challenge_retried,
    challenge,
    error_response,
    data,
    channel_data,
    data_dropped,
    ignored,
};

pub const TimerOutcome = struct {
    retransmitted: bool = false,
    retransmission_exhausted: bool = false,
    allocation_refresh_sent: bool = false,
    allocation_expired: bool = false,
    permissions_expired: usize = 0,
    channels_expired: usize = 0,

    pub fn any(self: *const TimerOutcome) bool {
        return self.retransmitted or
            self.retransmission_exhausted or
            self.allocation_refresh_sent or
            self.allocation_expired or
            self.permissions_expired != 0 or
            self.channels_expired != 0;
    }
};

/// Owned relayed payload delivered by a TURN Data indication or ChannelData
/// message. Call `deinit` with the owning adapter allocator.
pub const ReceivedData = struct {
    peer: stun.Endpoint,
    channel: ?u16,
    payload: []u8,
    icmp: ?turn.attributes.Icmp = null,

    pub fn deinit(self: *ReceivedData, allocator: std.mem.Allocator) void {
        allocator.free(self.payload);
        self.* = undefined;
    }
};

const RequestKind = enum {
    allocate,
    refresh,
    create_permission,
    channel_bind,
};

const PendingRequest = struct {
    transaction_id: [stun.transaction_id_length]u8,
    kind: RequestKind,
    wire: []u8,
    next_retransmit_us: u64,
    retry_interval_us: u64,
    retransmits: u32 = 0,
    peer: ?stun.Endpoint = null,
    channel: ?u16 = null,
    lifetime_seconds: ?u32 = null,
};

/// A single-socket TURN UDP client adapter. The sans-I/O `TurnClient` owns
/// protocol state; this adapter owns the bound UDP socket, random transaction
/// IDs, bounded request retransmission scheduling, automatic allocation
/// refresh, authentication retry and a bounded received-data inbox. The
/// caller-supplied `std.Random` must remain valid for the adapter lifetime.
pub const TurnUdpClient = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    socket: net.UdpSession,
    random: std.Random,
    turn: turn.client.TurnClient,
    server_address: Address,
    options: Options = .{},
    pending: std.ArrayListUnmanaged(PendingRequest) = .empty,
    inbox: std.ArrayListUnmanaged(ReceivedData) = .empty,
    datagrams_received: u64 = 0,
    datagrams_sent: u64 = 0,
    requests_sent: u64 = 0,
    retransmissions_sent: u64 = 0,
    challenge_retries: u64 = 0,
    transactions_timed_out: u64 = 0,
    data_indications_received: u64 = 0,
    icmp_indications_received: u64 = 0,
    channel_data_received: u64 = 0,
    inbox_dropped: u64 = 0,
    unknown_datagrams: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        socket: net.UdpSession,
        random: std.Random,
        config: turn.client.Config,
    ) !TurnUdpClient {
        return initWithOptions(allocator, io, socket, random, config, .{});
    }

    pub fn initWithOptions(
        allocator: std.mem.Allocator,
        io: std.Io,
        socket: net.UdpSession,
        random: std.Random,
        config: turn.client.Config,
        options: Options,
    ) !TurnUdpClient {
        try options.validate();
        const server_address = addressFromEndpoint(config.server);
        var turn_client = try turn.client.TurnClient.init(allocator, config);
        errdefer turn_client.deinit();
        return .{
            .allocator = allocator,
            .io = io,
            .socket = socket,
            .random = random,
            .turn = turn_client,
            .server_address = server_address,
            .options = options,
        };
    }

    pub fn deinit(self: *TurnUdpClient) void {
        self.clearPending();
        self.clearInbox();
        self.pending.deinit(self.allocator);
        self.inbox.deinit(self.allocator);
        self.turn.deinit();
        self.socket.close(self.io);
        self.* = undefined;
    }

    pub fn localAddress(self: *const TurnUdpClient) Address {
        return self.socket.localAddress();
    }

    pub fn serverAddress(self: *const TurnUdpClient) Address {
        return self.server_address;
    }

    pub fn fileDescriptor(self: *const TurnUdpClient) std.posix.fd_t {
        return self.socket.socket.handle;
    }

    pub fn turnClientConst(self: *const TurnUdpClient) *const turn.client.TurnClient {
        return &self.turn;
    }

    pub fn pendingCount(self: *const TurnUdpClient) usize {
        return self.pending.items.len;
    }

    pub fn hasPendingChannelBind(
        self: *const TurnUdpClient,
        channel: u16,
        peer: stun.Endpoint,
    ) bool {
        for (self.pending.items) |pending| {
            if (pending.kind != .channel_bind) continue;
            if (pending.channel != channel) continue;
            const pending_peer = pending.peer orelse continue;
            if (endpointsEqual(pending_peer, peer)) return true;
        }
        return false;
    }

    pub fn inboxCount(self: *const TurnUdpClient) usize {
        return self.inbox.items.len;
    }

    pub fn takeReceivedData(self: *TurnUdpClient) ?ReceivedData {
        if (self.inbox.items.len == 0) return null;
        return self.inbox.orderedRemove(0);
    }

    pub fn setRetransmissionPolicy(
        self: *TurnUdpClient,
        initial_retry_us: u64,
        maximum_retry_us: u64,
        maximum_retransmits: u32,
    ) error{InvalidArgument}!void {
        var options = self.options;
        options.initial_retry_us = initial_retry_us;
        options.maximum_retry_us = maximum_retry_us;
        options.maximum_retransmits = maximum_retransmits;
        try options.validate();
        self.options = options;
    }

    pub fn startAllocate(self: *TurnUdpClient, now_us: u64) !void {
        const transaction_id = self.nextTransactionId();
        const wire = try self.turn.startAllocate(
            self.allocator,
            transaction_id,
            now_us,
        );
        try self.sendNewRequest(
            .allocate,
            transaction_id,
            wire,
            now_us,
            null,
            null,
            null,
        );
    }

    pub fn refreshAllocation(
        self: *TurnUdpClient,
        now_us: u64,
        lifetime_seconds: ?u32,
    ) !void {
        const transaction_id = self.nextTransactionId();
        const wire = try self.turn.startRefresh(
            self.allocator,
            transaction_id,
            now_us,
            lifetime_seconds,
        );
        try self.sendNewRequest(
            .refresh,
            transaction_id,
            wire,
            now_us,
            null,
            null,
            lifetime_seconds,
        );
    }

    pub fn createPermission(
        self: *TurnUdpClient,
        now_us: u64,
        peer: stun.Endpoint,
    ) !void {
        const transaction_id = self.nextTransactionId();
        const wire = try self.turn.startCreatePermission(
            self.allocator,
            transaction_id,
            now_us,
            peer,
        );
        try self.sendNewRequest(
            .create_permission,
            transaction_id,
            wire,
            now_us,
            peer,
            null,
            null,
        );
    }

    pub fn channelBind(
        self: *TurnUdpClient,
        now_us: u64,
        channel_number: u16,
        peer: stun.Endpoint,
    ) !void {
        const transaction_id = self.nextTransactionId();
        const wire = try self.turn.startChannelBind(
            self.allocator,
            transaction_id,
            now_us,
            channel_number,
            peer,
        );
        try self.sendNewRequest(
            .channel_bind,
            transaction_id,
            wire,
            now_us,
            peer,
            channel_number,
            null,
        );
    }

    pub fn sendData(
        self: *TurnUdpClient,
        now_us: u64,
        peer: stun.Endpoint,
        payload: []const u8,
    ) !void {
        const transaction_id = self.nextTransactionId();
        const wire = try self.turn.sendIndication(
            self.allocator,
            transaction_id,
            peer,
            payload,
            now_us,
        );
        defer self.allocator.free(wire);
        try self.sendToServer(wire);
    }

    pub fn sendChannelData(
        self: *TurnUdpClient,
        now_us: u64,
        channel_number: u16,
        payload: []const u8,
    ) !void {
        const wire = try self.turn.sendChannelData(
            self.allocator,
            channel_number,
            payload,
            now_us,
        );
        defer self.allocator.free(wire);
        try self.sendToServer(wire);
    }

    pub fn receiveAndDispatch(
        self: *TurnUdpClient,
        now_us: u64,
    ) !DispatchOutcome {
        var received = try self.socket.receive(
            self.io,
            self.allocator,
            65_535,
        );
        defer received.packet.release();
        return self.dispatchFromSource(
            received.packet.bytes(),
            received.source,
            now_us,
        );
    }

    pub fn dispatchFromSource(
        self: *TurnUdpClient,
        input: []const u8,
        source: Address,
        now_us: u64,
    ) !DispatchOutcome {
        self.datagrams_received += 1;
        const source_endpoint = endpointFromAddress(source);
        const incoming = self.turn.handleDatagram(
            input,
            source_endpoint,
            now_us,
        ) catch |err| switch (err) {
            error.UnknownServer => {
                self.unknown_datagrams += 1;
                return .ignored;
            },
            else => return err,
        };
        switch (incoming) {
            .allocated => |value| {
                self.completePending(value.transaction_id);
                return .allocated;
            },
            .refreshed => |value| {
                self.completePending(value.transaction_id);
                if (!value.active) self.clearPending();
                return .refreshed;
            },
            .permission_created => |value| {
                self.completePending(value.transaction_id);
                return .permission_created;
            },
            .channel_bound => |value| {
                self.completePending(value.transaction_id);
                return .channel_bound;
            },
            .challenge => |value| {
                const pending = self.takePending(value.transaction_id) orelse
                    return error.InvalidState;
                if (!self.options.automatic_authentication_retry) {
                    self.allocator.free(pending.wire);
                    return .challenge;
                }
                try self.retryPending(pending, now_us);
                self.challenge_retries += 1;
                return .challenge_retried;
            },
            .error_response => |value| {
                self.completePending(value.transaction_id);
                return .error_response;
            },
            .data_indication => |value| {
                if (value.icmp != null) {
                    self.icmp_indications_received += 1;
                }
                return self.captureReceived(
                    value.peer,
                    null,
                    value.data,
                    value.icmp,
                );
            },
            .channel_data => |value| {
                return self.captureReceived(
                    value.peer,
                    value.channel,
                    value.data,
                    null,
                );
            },
            .ignored => return .ignored,
        }
    }

    pub fn pollTimers(self: *TurnUdpClient, now_us: u64) !TimerOutcome {
        var outcome: TimerOutcome = .{};
        var index: usize = 0;
        while (index < self.pending.items.len) {
            const pending = &self.pending.items[index];
            if (pending.next_retransmit_us <= now_us) {
                if (pending.retransmits >= self.options.maximum_retransmits) {
                    const removed = self.pending.orderedRemove(index);
                    _ = self.turn.cancelTransaction(removed.transaction_id);
                    self.allocator.free(removed.wire);
                    self.transactions_timed_out += 1;
                    outcome.retransmission_exhausted = true;
                    continue;
                }
                try self.socket.send(
                    self.io,
                    self.server_address,
                    pending.wire,
                );
                self.datagrams_sent += 1;
                self.retransmissions_sent += 1;
                pending.retransmits += 1;
                const doubled = std.math.mul(
                    u64,
                    pending.retry_interval_us,
                    2,
                ) catch std.math.maxInt(u64);
                pending.retry_interval_us = @min(
                    self.options.maximum_retry_us,
                    doubled,
                );
                pending.next_retransmit_us = addSaturating(
                    now_us,
                    pending.retry_interval_us,
                );
                outcome.retransmitted = true;
            }
            index += 1;
        }

        const expired = self.turn.pruneExpired(now_us);
        outcome.allocation_expired = expired.allocation_expired;
        outcome.permissions_expired = expired.permissions_removed;
        outcome.channels_expired = expired.channels_removed;
        if (expired.allocation_expired) self.clearPending();

        if (self.options.automatic_allocation_refresh and
            self.turn.currentState() == .allocated and
            !self.hasPendingKind(.refresh))
        {
            if (self.turn.allocationRefreshAtUs()) |refresh_at_us| {
                if (refresh_at_us <= now_us) {
                    try self.refreshAllocation(now_us, null);
                    outcome.allocation_refresh_sent = true;
                }
            }
        }
        return outcome;
    }

    pub fn nextTimerDeadlineUs(self: *const TurnUdpClient) ?u64 {
        var earliest: ?u64 = null;
        for (self.pending.items) |pending| {
            if (earliest == null or pending.next_retransmit_us < earliest.?) {
                earliest = pending.next_retransmit_us;
            }
        }
        if (self.options.automatic_allocation_refresh and
            self.turn.currentState() == .allocated and
            !self.hasPendingKind(.refresh))
        {
            if (self.turn.allocationRefreshAtUs()) |refresh_at_us| {
                if (earliest == null or refresh_at_us < earliest.?) {
                    earliest = refresh_at_us;
                }
            }
        }
        if (self.turn.nextExpiryDeadlineUs()) |expiry_at_us| {
            if (earliest == null or expiry_at_us < earliest.?) {
                earliest = expiry_at_us;
            }
        }
        return earliest;
    }

    fn sendNewRequest(
        self: *TurnUdpClient,
        kind: RequestKind,
        transaction_id: [stun.transaction_id_length]u8,
        wire: []u8,
        now_us: u64,
        peer: ?stun.Endpoint,
        channel: ?u16,
        lifetime_seconds: ?u32,
    ) !void {
        self.pending.append(self.allocator, .{
            .transaction_id = transaction_id,
            .kind = kind,
            .wire = wire,
            .next_retransmit_us = addSaturating(
                now_us,
                self.options.initial_retry_us,
            ),
            .retry_interval_us = self.options.initial_retry_us,
            .peer = peer,
            .channel = channel,
            .lifetime_seconds = lifetime_seconds,
        }) catch |err| {
            _ = self.turn.cancelTransaction(transaction_id);
            self.allocator.free(wire);
            return err;
        };
        self.socket.send(self.io, self.server_address, wire) catch |err| {
            const removed = self.pending.orderedRemove(self.pending.items.len - 1);
            self.allocator.free(removed.wire);
            _ = self.turn.cancelTransaction(transaction_id);
            return err;
        };
        self.datagrams_sent += 1;
        self.requests_sent += 1;
    }

    fn retryPending(self: *TurnUdpClient, pending: PendingRequest, now_us: u64) !void {
        defer self.allocator.free(pending.wire);
        const transaction_id = self.nextTransactionId();
        const wire = switch (pending.kind) {
            .allocate => try self.turn.startAllocate(
                self.allocator,
                transaction_id,
                now_us,
            ),
            .refresh => try self.turn.startRefresh(
                self.allocator,
                transaction_id,
                now_us,
                pending.lifetime_seconds,
            ),
            .create_permission => try self.turn.startCreatePermission(
                self.allocator,
                transaction_id,
                now_us,
                pending.peer.?,
            ),
            .channel_bind => try self.turn.startChannelBind(
                self.allocator,
                transaction_id,
                now_us,
                pending.channel.?,
                pending.peer.?,
            ),
        };
        try self.sendNewRequest(
            pending.kind,
            transaction_id,
            wire,
            now_us,
            pending.peer,
            pending.channel,
            pending.lifetime_seconds,
        );
    }

    fn sendToServer(self: *TurnUdpClient, wire: []const u8) !void {
        try self.socket.send(self.io, self.server_address, wire);
        self.datagrams_sent += 1;
    }

    fn captureReceived(
        self: *TurnUdpClient,
        peer: stun.Endpoint,
        channel: ?u16,
        payload: []const u8,
        icmp: ?turn.attributes.Icmp,
    ) !DispatchOutcome {
        if (self.inbox.items.len >= self.options.max_inbox_messages) {
            self.inbox_dropped += 1;
            return .data_dropped;
        }
        const copy = try self.allocator.dupe(u8, payload);
        errdefer self.allocator.free(copy);
        try self.inbox.append(self.allocator, .{
            .peer = peer,
            .channel = channel,
            .payload = copy,
            .icmp = icmp,
        });
        if (channel == null) {
            self.data_indications_received += 1;
            return .data;
        }
        self.channel_data_received += 1;
        return .channel_data;
    }

    fn completePending(
        self: *TurnUdpClient,
        transaction_id: [stun.transaction_id_length]u8,
    ) void {
        if (self.takePending(transaction_id)) |pending| {
            self.allocator.free(pending.wire);
        }
    }

    fn takePending(
        self: *TurnUdpClient,
        transaction_id: [stun.transaction_id_length]u8,
    ) ?PendingRequest {
        const index = self.findPendingIndex(transaction_id) orelse return null;
        return self.pending.orderedRemove(index);
    }

    fn findPendingIndex(
        self: *const TurnUdpClient,
        transaction_id: [stun.transaction_id_length]u8,
    ) ?usize {
        for (self.pending.items, 0..) |pending, index| {
            if (std.mem.eql(u8, &pending.transaction_id, &transaction_id)) {
                return index;
            }
        }
        return null;
    }

    fn hasPendingKind(self: *const TurnUdpClient, kind: RequestKind) bool {
        for (self.pending.items) |pending| {
            if (pending.kind == kind) return true;
        }
        return false;
    }

    fn clearPending(self: *TurnUdpClient) void {
        for (self.pending.items) |pending| {
            self.allocator.free(pending.wire);
        }
        self.pending.clearRetainingCapacity();
    }

    fn clearInbox(self: *TurnUdpClient) void {
        for (self.inbox.items) |*item| item.deinit(self.allocator);
        self.inbox.clearRetainingCapacity();
    }

    fn nextTransactionId(self: *TurnUdpClient) [stun.transaction_id_length]u8 {
        var transaction_id: [stun.transaction_id_length]u8 = undefined;
        self.random.bytes(&transaction_id);
        transaction_id[0] |= 1;
        return transaction_id;
    }
};

fn endpointFromAddress(address: Address) stun.Endpoint {
    return .{
        .address = switch (address) {
            .ip4 => |ipv4| .{ .ipv4 = ipv4.bytes },
            .ip6 => |ipv6| .{ .ipv6 = ipv6.bytes },
        },
        .port = address.getPort(),
    };
}

fn addressFromEndpoint(endpoint: stun.Endpoint) Address {
    return switch (endpoint.address) {
        .ipv4 => |bytes| .{ .ip4 = .{ .bytes = bytes, .port = endpoint.port } },
        .ipv6 => |bytes| .{ .ip6 = .{ .bytes = bytes, .port = endpoint.port } },
    };
}

fn addSaturating(left: u64, right: u64) u64 {
    return std.math.add(u64, left, right) catch std.math.maxInt(u64);
}

fn endpointsEqual(left: stun.Endpoint, right: stun.Endpoint) bool {
    return left.port == right.port and left.address.eql(right.address);
}

fn testTransaction(value: u8) [stun.transaction_id_length]u8 {
    var transaction: [stun.transaction_id_length]u8 = @splat(value);
    transaction[0] = value;
    transaction[stun.transaction_id_length - 1] = value +% 1;
    return transaction;
}

fn testEndpoint(port: u16) stun.Endpoint {
    return .{
        .address = .{ .ipv4 = .{ 192, 0, 2, 10 } },
        .port = port,
    };
}

fn buildErrorResponse(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    method: stun.Method,
    code: u16,
    reason: []const u8,
    realm: ?[]const u8,
    nonce: ?[]const u8,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .error_response,
        method,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addErrorCode(code, reason);
    if (realm) |value| try builder.addText(stun.attribute_realm, value);
    if (nonce) |value| try builder.addText(stun.attribute_nonce, value);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildAllocateSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    key: []const u8,
    relayed: stun.Endpoint,
    lifetime: u32,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .allocate,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(turn.attributes.attribute_xor_relayed_address, relayed);
    const lifetime_value = turn.attributes.encodeLifetime(lifetime);
    try builder.addAttribute(turn.attributes.attribute_lifetime, &lifetime_value);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildRefreshSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    key: []const u8,
    lifetime: u32,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        .refresh,
        transaction_id,
    );
    defer builder.deinit();
    const lifetime_value = turn.attributes.encodeLifetime(lifetime);
    try builder.addAttribute(turn.attributes.attribute_lifetime, &lifetime_value);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildSimpleSuccess(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    method: stun.Method,
    key: []const u8,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .success_response,
        method,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

fn buildDataIndication(
    allocator: std.mem.Allocator,
    transaction_id: [stun.transaction_id_length]u8,
    peer: stun.Endpoint,
    data: []const u8,
    key: []const u8,
) ![]u8 {
    var builder = try stun.Builder.init(
        allocator,
        .indication,
        .data,
        transaction_id,
    );
    defer builder.deinit();
    try builder.addXorAddress(turn.attributes.attribute_xor_peer_address, peer);
    try builder.addAttribute(turn.attributes.attribute_data, data);
    try builder.addMessageIntegrity(key);
    try builder.addFingerprint();
    return builder.finish();
}

test "TURN UDP client authenticates, retransmits and relays over loopback UDP" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 1, .low = 1 },
        .{},
    );
    defer server_socket.close(io);
    const server_endpoint = endpointFromAddress(server_socket.localAddress());

    const client_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 2, .low = 2 },
        .{},
    );
    var random = std.Random.DefaultPrng.init(0x5455524e);
    var adapter = try TurnUdpClient.initWithOptions(
        allocator,
        io,
        client_socket,
        random.random(),
        .{
            .server = server_endpoint,
            .username = "user",
            .password = "pass",
            .requested_lifetime_seconds = 600,
        },
        .{
            .initial_retry_us = 100_000,
            .maximum_retry_us = 200_000,
            .maximum_retransmits = 2,
            .max_inbox_messages = 4,
        },
    );
    defer adapter.deinit();

    const key = turn.attributes.deriveLongTermCredentialKey("user", "realm", "pass");
    const peer = testEndpoint(50_000);
    const peer2: stun.Endpoint = .{
        .address = .{ .ipv4 = .{ 192, 0, 2, 11 } },
        .port = 50_001,
    };

    try adapter.startAllocate(1_000_000);
    var first_request = try server_socket.receive(io, allocator, 65_535);
    defer first_request.packet.release();
    const first_message = try stun.parseExact(first_request.packet.bytes());
    try std.testing.expectEqual(stun.Method.allocate, first_message.method);
    try std.testing.expect(!(try first_message.has(stun.attribute_message_integrity)));
    const unauthorized = try buildErrorResponse(
        allocator,
        first_message.transaction_id,
        .allocate,
        401,
        "Unauthorized",
        "realm",
        "nonce-1",
    );
    defer allocator.free(unauthorized);
    try server_socket.send(io, first_request.source, unauthorized);
    try std.testing.expectEqual(
        DispatchOutcome.challenge_retried,
        try adapter.receiveAndDispatch(1_100_000),
    );
    try std.testing.expectEqual(@as(u64, 1), adapter.challenge_retries);

    var authenticated_allocate = try server_socket.receive(io, allocator, 65_535);
    defer authenticated_allocate.packet.release();
    const allocate_message = try stun.parseExact(
        authenticated_allocate.packet.bytes(),
    );
    try allocate_message.validateMessageIntegrity(&key);
    try std.testing.expectEqualStrings(
        "nonce-1",
        (try allocate_message.find(stun.attribute_nonce)).?.value,
    );
    const relayed = testEndpoint(49_152);
    const allocate_success = try buildAllocateSuccess(
        allocator,
        allocate_message.transaction_id,
        &key,
        relayed,
        600,
    );
    defer allocator.free(allocate_success);
    try server_socket.send(
        io,
        authenticated_allocate.source,
        allocate_success,
    );
    try std.testing.expectEqual(
        DispatchOutcome.allocated,
        try adapter.receiveAndDispatch(1_200_000),
    );
    try std.testing.expectEqual(@as(usize, 0), adapter.pendingCount());
    try std.testing.expectEqual(
        @as(?u64, 1_200_000 + 300_000_000),
        adapter.nextTimerDeadlineUs(),
    );

    try adapter.createPermission(1_300_000, peer);
    var dropped_permission = try server_socket.receive(io, allocator, 65_535);
    defer dropped_permission.packet.release();
    const dropped_message = try stun.parseExact(
        dropped_permission.packet.bytes(),
    );
    try std.testing.expectEqual(
        @as(?u64, 1_400_000),
        adapter.nextTimerDeadlineUs(),
    );
    try std.testing.expect(
        !(try adapter.pollTimers(1_399_999)).retransmitted,
    );
    const permission_retry = try adapter.pollTimers(1_400_000);
    try std.testing.expect(permission_retry.retransmitted);
    try std.testing.expectEqual(@as(u64, 1), adapter.retransmissions_sent);

    var permission_retransmit = try server_socket.receive(io, allocator, 65_535);
    defer permission_retransmit.packet.release();
    const retransmitted_message = try stun.parseExact(
        permission_retransmit.packet.bytes(),
    );
    try std.testing.expectEqualSlices(
        u8,
        &dropped_message.transaction_id,
        &retransmitted_message.transaction_id,
    );
    const stale_nonce = try buildErrorResponse(
        allocator,
        retransmitted_message.transaction_id,
        .create_permission,
        438,
        "Stale Nonce",
        null,
        "nonce-2",
    );
    defer allocator.free(stale_nonce);
    try server_socket.send(
        io,
        permission_retransmit.source,
        stale_nonce,
    );
    try std.testing.expectEqual(
        DispatchOutcome.challenge_retried,
        try adapter.receiveAndDispatch(1_400_100),
    );

    var retried_permission = try server_socket.receive(io, allocator, 65_535);
    defer retried_permission.packet.release();
    const retried_message = try stun.parseExact(
        retried_permission.packet.bytes(),
    );
    try retried_message.validateMessageIntegrity(&key);
    try std.testing.expectEqualStrings(
        "nonce-2",
        (try retried_message.find(stun.attribute_nonce)).?.value,
    );
    const permission_success = try buildSimpleSuccess(
        allocator,
        retried_message.transaction_id,
        .create_permission,
        &key,
    );
    defer allocator.free(permission_success);
    try server_socket.send(
        io,
        retried_permission.source,
        permission_success,
    );
    try std.testing.expectEqual(
        DispatchOutcome.permission_created,
        try adapter.receiveAndDispatch(1_400_200),
    );
    try std.testing.expect(
        adapter.turnClientConst().permission(peer) != null,
    );

    try adapter.channelBind(1_500_000, 0x4001, peer);
    try std.testing.expect(adapter.hasPendingChannelBind(0x4001, peer));
    try std.testing.expect(!adapter.hasPendingChannelBind(0x4001, peer2));
    var channel_request = try server_socket.receive(io, allocator, 65_535);
    defer channel_request.packet.release();
    const channel_message = try stun.parseExact(
        channel_request.packet.bytes(),
    );
    try channel_message.validateMessageIntegrity(&key);
    try std.testing.expectEqual(
        @as(u16, 0x4001),
        try turn.attributes.parseChannelNumber(
            (try channel_message.find(turn.attributes.attribute_channel_number)).?.value,
        ),
    );
    const channel_success = try buildSimpleSuccess(
        allocator,
        channel_message.transaction_id,
        .channel_bind,
        &key,
    );
    defer allocator.free(channel_success);
    try server_socket.send(io, channel_request.source, channel_success);
    try std.testing.expectEqual(
        DispatchOutcome.channel_bound,
        try adapter.receiveAndDispatch(1_500_100),
    );
    try std.testing.expect(!adapter.hasPendingChannelBind(0x4001, peer));

    try adapter.sendData(1_600_000, peer, "hello relay");
    var send_indication = try server_socket.receive(io, allocator, 65_535);
    defer send_indication.packet.release();
    const send_message = try stun.parseExact(send_indication.packet.bytes());
    try std.testing.expectEqual(stun.Method.send, send_message.method);
    try std.testing.expectEqualStrings(
        "hello relay",
        (try send_message.find(turn.attributes.attribute_data)).?.value,
    );
    const data_indication = try buildDataIndication(
        allocator,
        testTransaction(77),
        peer,
        "relay reply",
        &key,
    );
    defer allocator.free(data_indication);
    try server_socket.send(io, send_indication.source, data_indication);
    try std.testing.expectEqual(
        DispatchOutcome.data,
        try adapter.receiveAndDispatch(1_600_100),
    );
    var received_data = adapter.takeReceivedData() orelse
        return error.TestExpectedReceivedData;
    defer received_data.deinit(allocator);
    try std.testing.expect(endpointsEqual(peer, received_data.peer));
    try std.testing.expect(received_data.channel == null);
    try std.testing.expectEqualStrings("relay reply", received_data.payload);

    var icmp_builder = try stun.Builder.init(
        allocator,
        .indication,
        .data,
        testTransaction(78),
    );
    defer icmp_builder.deinit();
    try icmp_builder.addXorAddress(turn.attributes.attribute_xor_peer_address, peer);
    const icmp_value = turn.attributes.encodeIcmp(3, 4, .{ 0, 0, 5, 0 });
    try icmp_builder.addAttribute(turn.attributes.attribute_icmp, &icmp_value);
    try icmp_builder.addMessageIntegrity(&key);
    try icmp_builder.addFingerprint();
    const icmp_indication = try icmp_builder.finish();
    defer allocator.free(icmp_indication);
    try server_socket.send(io, send_indication.source, icmp_indication);
    try std.testing.expectEqual(
        DispatchOutcome.data,
        try adapter.receiveAndDispatch(1_600_200),
    );
    var received_icmp = adapter.takeReceivedData() orelse
        return error.TestExpectedReceivedData;
    defer received_icmp.deinit(allocator);
    const icmp = received_icmp.icmp orelse return error.TestExpectedIcmp;
    try std.testing.expectEqual(@as(u8, 3), icmp.icmp_type);
    try std.testing.expectEqual(@as(u8, 4), icmp.code);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 5, 0 },
        &icmp.error_data,
    );
    try std.testing.expectEqual(@as(usize, 0), received_icmp.payload.len);
    try std.testing.expectEqual(@as(u64, 1), adapter.icmp_indications_received);

    try adapter.sendChannelData(1_700_000, 0x4001, "media out");
    var outgoing_channel_data = try server_socket.receive(io, allocator, 65_535);
    defer outgoing_channel_data.packet.release();
    const parsed_outgoing = try turn.framing.parseChannelDataExact(
        outgoing_channel_data.packet.bytes(),
    );
    try std.testing.expectEqual(@as(u16, 0x4001), parsed_outgoing.channel);
    try std.testing.expectEqualStrings("media out", parsed_outgoing.data);

    const incoming_channel_data = try turn.framing.encodeChannelData(
        allocator,
        0x4001,
        "media in",
    );
    defer allocator.free(incoming_channel_data);
    try server_socket.send(
        io,
        outgoing_channel_data.source,
        incoming_channel_data,
    );
    try std.testing.expectEqual(
        DispatchOutcome.channel_data,
        try adapter.receiveAndDispatch(1_700_100),
    );
    var received_channel_data = adapter.takeReceivedData() orelse
        return error.TestExpectedReceivedData;
    defer received_channel_data.deinit(allocator);
    try std.testing.expectEqual(@as(?u16, 0x4001), received_channel_data.channel);
    try std.testing.expect(endpointsEqual(peer, received_channel_data.peer));
    try std.testing.expectEqualStrings("media in", received_channel_data.payload);

    var stray_socket = try net.UdpSession.bind(
        io,
        .{ .ip4 = .loopback(0) },
        .{ .high = 3, .low = 3 },
        .{},
    );
    defer stray_socket.close(io);
    try stray_socket.send(
        io,
        adapter.localAddress(),
        incoming_channel_data,
    );
    try std.testing.expectEqual(
        DispatchOutcome.ignored,
        try adapter.receiveAndDispatch(1_700_200),
    );
    try std.testing.expectEqual(@as(u64, 1), adapter.unknown_datagrams);

    const refresh_at_us: u64 = 1_200_000 + 300_000_000;
    try std.testing.expectEqual(
        @as(?u64, refresh_at_us),
        adapter.nextTimerDeadlineUs(),
    );
    const refresh_timer = try adapter.pollTimers(refresh_at_us);
    try std.testing.expect(refresh_timer.allocation_refresh_sent);
    var refresh_request = try server_socket.receive(io, allocator, 65_535);
    defer refresh_request.packet.release();
    const refresh_message = try stun.parseExact(refresh_request.packet.bytes());
    try std.testing.expectEqual(stun.Method.refresh, refresh_message.method);
    try refresh_message.validateMessageIntegrity(&key);
    const refresh_success = try buildRefreshSuccess(
        allocator,
        refresh_message.transaction_id,
        &key,
        600,
    );
    defer allocator.free(refresh_success);
    try server_socket.send(io, refresh_request.source, refresh_success);
    try std.testing.expectEqual(
        DispatchOutcome.refreshed,
        try adapter.receiveAndDispatch(refresh_at_us + 100),
    );

    try adapter.createPermission(301_300_000, peer2);
    var exhausted_request = try server_socket.receive(io, allocator, 65_535);
    defer exhausted_request.packet.release();
    _ = try adapter.pollTimers(301_400_000);
    var exhausted_retry_one = try server_socket.receive(io, allocator, 65_535);
    defer exhausted_retry_one.packet.release();
    _ = try adapter.pollTimers(301_600_000);
    var exhausted_retry_two = try server_socket.receive(io, allocator, 65_535);
    defer exhausted_retry_two.packet.release();
    const exhausted = try adapter.pollTimers(301_800_000);
    try std.testing.expect(exhausted.retransmission_exhausted);
    try std.testing.expectEqual(@as(u64, 1), adapter.transactions_timed_out);
    try std.testing.expectEqual(@as(usize, 0), adapter.pendingCount());
}
