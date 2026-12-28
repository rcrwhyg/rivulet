const std = @import("std");
const stun = @import("rivulet_stun");
const errors = @import("errors.zig");
const attributes = @import("attributes.zig");
const framing = @import("framing.zig");
const client_mod = @import("client.zig");
const turn = struct {
    pub const AllocationAddressError = client_mod.AllocationAddressError;
    pub const ChannelBinding = client_mod.ChannelBinding;
    pub const Permission = client_mod.Permission;
    pub const TurnError = errors.TurnError;
    pub const attribute_additional_address_family = attributes.attribute_additional_address_family;
    pub const attribute_address_error_code = attributes.attribute_address_error_code;
    pub const attribute_channel_number = attributes.attribute_channel_number;
    pub const attribute_data = attributes.attribute_data;
    pub const attribute_dont_fragment = attributes.attribute_dont_fragment;
    pub const attribute_even_port = attributes.attribute_even_port;
    pub const attribute_icmp = attributes.attribute_icmp;
    pub const attribute_lifetime = attributes.attribute_lifetime;
    pub const attribute_requested_address_family = attributes.attribute_requested_address_family;
    pub const attribute_requested_transport = attributes.attribute_requested_transport;
    pub const attribute_reservation_token = attributes.attribute_reservation_token;
    pub const attribute_xor_peer_address = attributes.attribute_xor_peer_address;
    pub const attribute_xor_relayed_address = attributes.attribute_xor_relayed_address;
    pub const channel_lifetime_seconds = attributes.channel_lifetime_seconds;
    pub const default_lifetime_seconds = attributes.default_lifetime_seconds;
    pub const deriveLongTermCredentialKey = attributes.deriveLongTermCredentialKey;
    pub const encodeAddressErrorCode = attributes.encodeAddressErrorCode;
    pub const encodeChannelData = framing.encodeChannelData;
    pub const encodeIcmp = attributes.encodeIcmp;
    pub const encodeLifetime = attributes.encodeLifetime;
    pub const max_channels_limit = attributes.max_channels_limit;
    pub const max_nonce_length = attributes.max_nonce_length;
    pub const max_password_length = attributes.max_password_length;
    pub const max_permissions_limit = attributes.max_permissions_limit;
    pub const max_realm_length = attributes.max_realm_length;
    pub const max_software_length = attributes.max_software_length;
    pub const max_username_length = attributes.max_username_length;
    pub const maximum_lifetime_seconds = attributes.maximum_lifetime_seconds;
    pub const parseAddressFamily = attributes.parseAddressFamily;
    pub const parseChannelDataExact = framing.parseChannelDataExact;
    pub const parseChannelNumber = attributes.parseChannelNumber;
    pub const parseEvenPort = attributes.parseEvenPort;
    pub const parseLifetime = attributes.parseLifetime;
    pub const parseRequestedTransport = attributes.parseRequestedTransport;
    pub const parseReservationToken = attributes.parseReservationToken;
    pub const parseXorPeerAddress = attributes.parseXorPeerAddress;
    pub const permission_lifetime_seconds = attributes.permission_lifetime_seconds;
};

/// Sans-I/O TURN UDP server policy core covering the RFC 8656 subset used by
/// Rivulet: long-term credential challenges, allocation/refresh, IPv4/IPv6
/// single and dual allocation, permissions, channels and relayed data
/// routing. Sockets, port binding and event-loop timers remain adapter
/// concerns.
pub const TurnServerError = turn.TurnError;

pub const max_credentials: usize = 64;
pub const max_allocations_limit: usize = 1_024;

pub const error_code_bad_request: u16 = 400;
pub const error_code_unauthorized: u16 = 401;
pub const error_code_unknown_attribute: u16 = 420;
pub const error_code_allocation_mismatch: u16 = 437;
pub const error_code_stale_nonce: u16 = 438;
pub const error_code_address_family_not_supported: u16 = 440;
pub const error_code_unsupported_transport: u16 = 442;
pub const error_code_peer_address_family_mismatch: u16 = 443;
pub const error_code_allocation_quota_reached: u16 = 486;
pub const error_code_insufficient_capacity: u16 = 508;

const max_peers_per_request: usize = stun.max_message / 8;
const max_unknown_attributes: usize = stun.max_message / 4;

pub const Credential = struct {
    username: []const u8,
    password: []const u8,
};

pub const ClientTransport = enum(u8) {
    udp,
    tcp,
};

pub const Config = struct {
    realm: []const u8,
    nonce: []const u8,
    software: []const u8 = "Rivulet TURN",
    credentials: []const Credential,
    ipv4_relay_address: ?stun.Address = null,
    ipv6_relay_address: ?stun.Address = null,
    relay_port_start: u16 = 49_152,
    relay_port_end: u16 = 65_535,
    default_lifetime_seconds: u32 = turn.default_lifetime_seconds,
    maximum_lifetime_seconds: u32 = turn.maximum_lifetime_seconds,
    maximum_allocations: usize = 64,
    maximum_allocations_per_user: usize = 16,
    maximum_permissions_per_allocation: usize = 64,
    maximum_channels_per_allocation: usize = 64,
    reservation_lifetime_seconds: u32 = 30,
    maximum_reservations: usize = 64,
    reservation_token_key: [16]u8,
    supports_dont_fragment: bool = false,

    pub fn validate(self: *const Config) TurnServerError!void {
        if (self.realm.len == 0 or self.realm.len > turn.max_realm_length) {
            return error.InvalidConfig;
        }
        if (self.nonce.len == 0 or self.nonce.len > turn.max_nonce_length) {
            return error.InvalidConfig;
        }
        if (self.software.len == 0 or self.software.len > turn.max_software_length) {
            return error.InvalidConfig;
        }
        if (self.credentials.len == 0 or self.credentials.len > max_credentials) {
            return error.InvalidConfig;
        }
        for (self.credentials, 0..) |credential, index| {
            if (credential.username.len == 0 or
                credential.username.len > turn.max_username_length)
            {
                return error.InvalidConfig;
            }
            if (credential.password.len == 0 or
                credential.password.len > turn.max_password_length)
            {
                return error.InvalidConfig;
            }
            for (self.credentials[0..index]) |other| {
                if (std.mem.eql(u8, credential.username, other.username)) {
                    return error.InvalidConfig;
                }
            }
        }
        if (self.ipv4_relay_address) |address| {
            if (address.family() != .ipv4) return error.InvalidConfig;
        }
        if (self.ipv6_relay_address) |address| {
            if (address.family() != .ipv6) return error.InvalidConfig;
        }
        if (self.ipv4_relay_address == null and self.ipv6_relay_address == null) {
            return error.InvalidConfig;
        }
        if (self.relay_port_start < 1_024 or
            self.relay_port_start > self.relay_port_end)
        {
            return error.InvalidConfig;
        }
        if (self.default_lifetime_seconds == 0 or
            self.default_lifetime_seconds > self.maximum_lifetime_seconds or
            self.maximum_lifetime_seconds > turn.maximum_lifetime_seconds)
        {
            return error.InvalidConfig;
        }
        if (self.maximum_allocations == 0 or
            self.maximum_allocations > max_allocations_limit or
            self.maximum_allocations_per_user == 0 or
            self.maximum_allocations_per_user > max_allocations_limit)
        {
            return error.InvalidConfig;
        }
        if (self.maximum_permissions_per_allocation == 0 or
            self.maximum_permissions_per_allocation > turn.max_permissions_limit or
            self.maximum_channels_per_allocation == 0 or
            self.maximum_channels_per_allocation > turn.max_channels_limit)
        {
            return error.InvalidConfig;
        }
        if (self.reservation_lifetime_seconds < 30 or
            self.reservation_lifetime_seconds > 300)
        {
            return error.InvalidConfig;
        }
        if (self.maximum_reservations == 0 or
            self.maximum_reservations > max_allocations_limit)
        {
            return error.InvalidConfig;
        }
    }
};

pub const Reservation = struct {
    token: [8]u8,
    relayed_address: stun.Endpoint,
    expires_at_us: u64,
};

pub const Allocation = struct {
    client: stun.Endpoint,
    transport: ClientTransport = .udp,
    credential_index: usize,
    relayed_address: stun.Endpoint,
    address_error: ?turn.AllocationAddressError = null,
    reservation_token: ?[8]u8 = null,
    lifetime_seconds: u32,
    expires_at_us: u64,
    last_allocate_transaction: [stun.transaction_id_length]u8,
    permissions: std.ArrayListUnmanaged(turn.Permission) = .empty,
    channels: std.ArrayListUnmanaged(turn.ChannelBinding) = .empty,
};

pub const ExpiryOutcome = struct {
    allocations_removed: usize = 0,
    permissions_removed: usize = 0,
    channels_removed: usize = 0,
    reservations_removed: usize = 0,
};

/// Relayed client datagram action. `payload` borrows the caller's input
/// datagram and remains valid only until that input is reused or freed.
pub const RelayToPeer = struct {
    source: stun.Endpoint,
    destination: stun.Endpoint,
    payload: []const u8,
    dont_fragment: bool = false,
};

pub const RelayToClient = struct {
    destination: stun.Endpoint,
    transport: ClientTransport = .udp,
    wire: []u8,
};

pub const PeerIcmp = struct {
    peer: stun.Endpoint,
    icmp_type: u8,
    code: u8,
    error_data: [4]u8 = @splat(0),
};

/// Outcome of a client-facing datagram. A `response` wire is owned by the
/// caller and must be released with `deinit`; `relay_to_peer` borrows its
/// payload from the input datagram.
pub const ClientOutcome = union(enum) {
    response: []u8,
    relay_to_peer: RelayToPeer,
    ignored,

    pub fn deinit(self: *ClientOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .response => |wire| allocator.free(wire),
            .relay_to_peer, .ignored => {},
        }
        self.* = undefined;
    }
};

/// Outcome of a peer-facing datagram. A `relay` wire is owned by the caller
/// and must be released with `deinit`.
pub const PeerOutcome = union(enum) {
    relay: RelayToClient,
    ignored,

    pub fn deinit(self: *PeerOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .relay => |relay| allocator.free(relay.wire),
            .ignored => {},
        }
        self.* = undefined;
    }
};

pub const TurnServer = struct {
    allocator: std.mem.Allocator,
    config: Config,
    allocations: std.ArrayListUnmanaged(Allocation) = .empty,
    reservations: std.ArrayListUnmanaged(Reservation) = .empty,
    reservation_sequence: u64 = 1,
    next_indication_sequence: u64 = 1,

    pub fn init(
        allocator: std.mem.Allocator,
        config: Config,
    ) TurnServerError!TurnServer {
        try config.validate();
        return .{
            .allocator = allocator,
            .config = config,
        };
    }

    pub fn deinit(self: *TurnServer) void {
        for (self.allocations.items) |*allocation| {
            allocation.permissions.deinit(self.allocator);
            allocation.channels.deinit(self.allocator);
        }
        self.allocations.deinit(self.allocator);
        self.reservations.deinit(self.allocator);
        std.crypto.secureZero(u8, &self.config.reservation_token_key);
        self.* = undefined;
    }

    pub fn allocationCount(self: *const TurnServer) usize {
        return self.allocations.items.len;
    }

    pub fn reservationCount(self: *const TurnServer) usize {
        return self.reservations.items.len;
    }

    pub fn allocationAt(self: *const TurnServer, index: usize) ?*const Allocation {
        if (index >= self.allocations.items.len) return null;
        return &self.allocations.items[index];
    }

    pub fn allocationForClientFamily(
        self: *const TurnServer,
        client: stun.Endpoint,
        family: stun.AddressFamily,
    ) ?*const Allocation {
        return self.allocationForClientFamilyTransport(
            client,
            .udp,
            family,
        );
    }

    pub fn allocationForClientFamilyTransport(
        self: *const TurnServer,
        client: stun.Endpoint,
        transport: ClientTransport,
        family: stun.AddressFamily,
    ) ?*const Allocation {
        const index = self.findAllocationIndex(
            client,
            transport,
            family,
        ) orelse return null;
        return &self.allocations.items[index];
    }

    pub fn dropClient(
        self: *TurnServer,
        client: stun.Endpoint,
        transport: ClientTransport,
    ) usize {
        return self.removeAllocationsForClient(client, transport);
    }

    pub fn pruneExpired(self: *TurnServer, now_us: u64) ExpiryOutcome {
        var outcome: ExpiryOutcome = .{};
        var reservation_index: usize = 0;
        while (reservation_index < self.reservations.items.len) {
            if (self.reservations.items[reservation_index].expires_at_us <= now_us) {
                _ = self.reservations.swapRemove(reservation_index);
                outcome.reservations_removed += 1;
            } else {
                reservation_index += 1;
            }
        }
        var index: usize = 0;
        while (index < self.allocations.items.len) {
            const allocation = &self.allocations.items[index];
            var permission_index: usize = 0;
            while (permission_index < allocation.permissions.items.len) {
                if (allocation.permissions.items[permission_index].expires_at_us <= now_us) {
                    _ = allocation.permissions.swapRemove(permission_index);
                    outcome.permissions_removed += 1;
                } else {
                    permission_index += 1;
                }
            }
            var channel_index: usize = 0;
            while (channel_index < allocation.channels.items.len) {
                if (allocation.channels.items[channel_index].expires_at_us <= now_us) {
                    _ = allocation.channels.swapRemove(channel_index);
                    outcome.channels_removed += 1;
                } else {
                    channel_index += 1;
                }
            }
            if (allocation.expires_at_us <= now_us) {
                outcome.allocations_removed += 1;
                outcome.permissions_removed += allocation.permissions.items.len;
                outcome.channels_removed += allocation.channels.items.len;
                self.removeAllocationAt(index);
            } else {
                index += 1;
            }
        }
        return outcome;
    }

    pub fn nextExpiryDeadlineUs(self: *const TurnServer) ?u64 {
        var earliest: ?u64 = null;
        for (self.allocations.items) |allocation| {
            if (earliest == null or allocation.expires_at_us < earliest.?) {
                earliest = allocation.expires_at_us;
            }
            for (allocation.permissions.items) |permission| {
                if (earliest == null or permission.expires_at_us < earliest.?) {
                    earliest = permission.expires_at_us;
                }
            }
            for (allocation.channels.items) |channel| {
                if (earliest == null or channel.expires_at_us < earliest.?) {
                    earliest = channel.expires_at_us;
                }
            }
        }
        for (self.reservations.items) |reservation| {
            if (earliest == null or reservation.expires_at_us < earliest.?) {
                earliest = reservation.expires_at_us;
            }
        }
        return earliest;
    }

    pub fn handleClientDatagram(
        self: *TurnServer,
        input: []const u8,
        source: stun.Endpoint,
        now_us: u64,
    ) TurnServerError!ClientOutcome {
        return self.handleClientDatagramFrom(
            input,
            source,
            .udp,
            now_us,
        );
    }

    pub fn handleClientDatagramFrom(
        self: *TurnServer,
        input: []const u8,
        source: stun.Endpoint,
        transport: ClientTransport,
        now_us: u64,
    ) TurnServerError!ClientOutcome {
        _ = self.pruneExpired(now_us);
        if (input.len == 0) return .ignored;
        if ((input[0] & 0xC0) == 0x40) {
            return self.handleChannelData(
                input,
                source,
                transport,
                now_us,
            );
        }
        const message = stun.parseExact(input) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .ignored,
        };
        if (try message.has(stun.attribute_fingerprint)) {
            message.validateFingerprint() catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .ignored,
            };
        }
        switch (message.class) {
            .indication => {
                if (message.method == .send) {
                    return self.handleSendIndication(
                        &message,
                        source,
                        transport,
                        now_us,
                    );
                }
                return .ignored;
            },
            .request => {},
            else => return .ignored,
        }
        switch (message.method) {
            .allocate, .refresh, .create_permission, .channel_bind => {},
            else => return .ignored,
        }

        var key: [16]u8 = undefined;
        const auth = try self.authenticateRequest(&message, &key);
        switch (auth) {
            .challenge => |challenge| {
                const wire = try self.buildErrorResponse(
                    message.transaction_id,
                    message.method,
                    challenge.code,
                    reasonForCode(challenge.code),
                    null,
                    null,
                );
                return .{ .response = wire };
            },
            .authenticated => |credential_index| {
                defer std.crypto.secureZero(u8, &key);
                var unknown_types: [max_unknown_attributes]u16 = undefined;
                const unknown_count = try collectUnknownRequiredAttributes(
                    &message,
                    &unknown_types,
                );
                if (unknown_count != 0) {
                    const wire = try self.buildErrorResponse(
                        message.transaction_id,
                        message.method,
                        error_code_unknown_attribute,
                        reasonForCode(error_code_unknown_attribute),
                        &key,
                        unknown_types[0..unknown_count],
                    );
                    return .{ .response = wire };
                }
                const wire = switch (message.method) {
                    .allocate => try self.handleAllocate(
                        &message,
                        source,
                        transport,
                        credential_index,
                        &key,
                        now_us,
                    ),
                    .refresh => try self.handleRefresh(
                        &message,
                        source,
                        transport,
                        &key,
                        now_us,
                    ),
                    .create_permission => try self.handleCreatePermission(
                        &message,
                        source,
                        transport,
                        &key,
                        now_us,
                    ),
                    .channel_bind => try self.handleChannelBind(
                        &message,
                        source,
                        transport,
                        &key,
                        now_us,
                    ),
                    else => unreachable,
                };
                return .{ .response = wire };
            },
        }
    }

    pub fn handlePeerDatagram(
        self: *TurnServer,
        relayed_address: stun.Endpoint,
        peer: stun.Endpoint,
        payload: []const u8,
        now_us: u64,
    ) TurnServerError!PeerOutcome {
        _ = self.pruneExpired(now_us);
        const index = self.findAllocationIndexByRelayedAddress(relayed_address) orelse
            return .ignored;
        const allocation = &self.allocations.items[index];
        if (!self.permissionActive(allocation, peer.address, now_us)) {
            return .ignored;
        }
        if (self.channelForPeer(allocation, peer, now_us)) |channel| {
            const wire = try turn.encodeChannelData(self.allocator, channel, payload);
            return .{ .relay = .{
                .destination = allocation.client,
                .transport = allocation.transport,
                .wire = wire,
            } };
        }
        var builder = try stun.Builder.init(
            self.allocator,
            .indication,
            .data,
            self.nextIndicationTransactionId(),
        );
        defer builder.deinit();
        try builder.addXorAddress(turn.attribute_xor_peer_address, peer);
        try builder.addAttribute(turn.attribute_data, payload);
        var key = self.deriveCredentialKey(allocation.credential_index);
        defer std.crypto.secureZero(u8, &key);
        try builder.addText(stun.attribute_software, self.config.software);
        try builder.addMessageIntegrity(&key);
        try builder.addFingerprint();
        const wire = try builder.finish();
        return .{ .relay = .{
            .destination = allocation.client,
            .transport = allocation.transport,
            .wire = wire,
        } };
    }

    pub fn handlePeerIcmp(
        self: *TurnServer,
        relayed_address: stun.Endpoint,
        error_info: PeerIcmp,
        now_us: u64,
    ) TurnServerError!PeerOutcome {
        _ = self.pruneExpired(now_us);
        const index = self.findAllocationIndexByRelayedAddress(relayed_address) orelse
            return .ignored;
        const allocation = &self.allocations.items[index];
        const family = error_info.peer.address.family();
        const type_valid = switch (family) {
            .ipv4 => error_info.icmp_type == 3 or error_info.icmp_type == 11,
            .ipv6 => error_info.icmp_type >= 1 and error_info.icmp_type <= 3,
        };
        if (!type_valid) return .ignored;
        if (!self.permissionActive(allocation, error_info.peer.address, now_us)) {
            return .ignored;
        }
        const preserve_error_data =
            (family == .ipv4 and error_info.icmp_type == 3 and error_info.code == 4) or
            (family == .ipv6 and error_info.icmp_type == 2);
        const error_data: [4]u8 = if (preserve_error_data)
            error_info.error_data
        else
            @splat(0);
        var builder = try stun.Builder.init(
            self.allocator,
            .indication,
            .data,
            self.nextIndicationTransactionId(),
        );
        defer builder.deinit();
        try builder.addXorAddress(turn.attribute_xor_peer_address, error_info.peer);
        const icmp_value = turn.encodeIcmp(
            error_info.icmp_type,
            error_info.code,
            error_data,
        );
        try builder.addAttribute(turn.attribute_icmp, &icmp_value);
        var key = self.deriveCredentialKey(allocation.credential_index);
        defer std.crypto.secureZero(u8, &key);
        try builder.addText(stun.attribute_software, self.config.software);
        try builder.addMessageIntegrity(&key);
        try builder.addFingerprint();
        const wire = try builder.finish();
        return .{ .relay = .{
            .destination = allocation.client,
            .transport = allocation.transport,
            .wire = wire,
        } };
    }

    fn handleAllocate(
        self: *TurnServer,
        message: *const stun.Message,
        client: stun.Endpoint,
        transport: ClientTransport,
        credential_index: usize,
        key: *const [16]u8,
        now_us: u64,
    ) TurnServerError![]u8 {
        if (self.clientAllocationCount(client, transport) != 0) {
            if (self.clientHasAllocateTransaction(
                client,
                transport,
                message.transaction_id,
            )) {
                return self.buildAllocateReplayResponse(
                    message,
                    client,
                    transport,
                    key,
                    now_us,
                );
            }
            return self.errorResponse(
                message,
                error_code_allocation_mismatch,
                key,
            );
        }
        const singular_attributes = [_]u16{
            turn.attribute_requested_transport,
            turn.attribute_lifetime,
            turn.attribute_requested_address_family,
            turn.attribute_additional_address_family,
            turn.attribute_dont_fragment,
            turn.attribute_even_port,
            turn.attribute_reservation_token,
        };
        for (singular_attributes) |attribute_type| {
            if (try hasDuplicate(message, attribute_type)) {
                return self.errorResponse(message, error_code_bad_request, key);
            }
        }
        const transport_attribute = (try message.find(
            turn.attribute_requested_transport,
        )) orelse return self.errorResponse(message, error_code_bad_request, key);
        _ = turn.parseRequestedTransport(transport_attribute.value) catch |err|
            return self.responseForParseError(message, key, err);
        if (try message.find(turn.attribute_dont_fragment)) |attribute| {
            if (!self.config.supports_dont_fragment) {
                const unknown = [_]u16{turn.attribute_dont_fragment};
                return self.buildErrorResponse(
                    message.transaction_id,
                    message.method,
                    error_code_unknown_attribute,
                    reasonForCode(error_code_unknown_attribute),
                    key,
                    &unknown,
                );
            }
            if (attribute.value.len != 0) {
                return self.errorResponse(message, error_code_bad_request, key);
            }
        }

        var requested_family: ?stun.AddressFamily = null;
        if (try message.find(turn.attribute_requested_address_family)) |attribute| {
            requested_family = turn.parseAddressFamily(attribute.value) catch |err|
                return self.responseForParseError(message, key, err);
        }
        var additional_family: ?stun.AddressFamily = null;
        if (try message.find(turn.attribute_additional_address_family)) |attribute| {
            additional_family = turn.parseAddressFamily(attribute.value) catch |err|
                return self.responseForParseError(message, key, err);
        }
        if (requested_family != null and additional_family != null) {
            return self.errorResponse(message, error_code_bad_request, key);
        }

        var even_port_reserve: ?bool = null;
        if (try message.find(turn.attribute_even_port)) |attribute| {
            even_port_reserve = turn.parseEvenPort(attribute.value) catch |err|
                return self.responseForParseError(message, key, err);
        }
        var reservation_token: ?[8]u8 = null;
        if (try message.find(turn.attribute_reservation_token)) |attribute| {
            reservation_token = turn.parseReservationToken(attribute.value) catch |err|
                return self.responseForParseError(message, key, err);
        }
        if (reservation_token != null) {
            if (even_port_reserve != null or
                requested_family != null or
                additional_family != null)
            {
                return self.errorResponse(message, error_code_bad_request, key);
            }
        }
        if (even_port_reserve) |reserve| {
            if (reserve and additional_family != null) {
                return self.errorResponse(message, error_code_bad_request, key);
            }
        }
        if (additional_family) |family| {
            if (family != .ipv6) {
                return self.errorResponse(message, error_code_bad_request, key);
            }
        }

        const lifetime = self.desiredLifetime(message, false) catch |err|
            return self.responseForParseError(message, key, err);
        var forced_endpoint: ?stun.Endpoint = null;
        var consumed_reservation_index: ?usize = null;
        if (reservation_token) |token| {
            const index = self.findReservationIndex(token) orelse
                return self.errorResponse(
                    message,
                    error_code_insufficient_capacity,
                    key,
                );
            const reserved = self.reservations.items[index].relayed_address;
            if (self.relayPortAllocated(reserved.address.family(), reserved.port)) {
                return self.errorResponse(
                    message,
                    error_code_insufficient_capacity,
                    key,
                );
            }
            forced_endpoint = reserved;
            consumed_reservation_index = index;
        } else if (additional_family == null) {
            const family = requested_family orelse .ipv4;
            if (!self.supportsFamily(family)) {
                return self.errorResponse(
                    message,
                    error_code_address_family_not_supported,
                    key,
                );
            }
        }
        var quota_slots = self.remainingQuota(credential_index);
        if (quota_slots == 0) {
            return self.errorResponse(
                message,
                error_code_allocation_quota_reached,
                key,
            );
        }

        var endpoints: [2]stun.Endpoint = undefined;
        var endpoint_count: usize = 0;
        var address_error: ?turn.AllocationAddressError = null;
        var pending_reservation: ?Reservation = null;
        if (forced_endpoint) |endpoint| {
            endpoints[0] = endpoint;
            endpoint_count = 1;
        } else if (additional_family != null) {
            const policy: PortPolicy = if (even_port_reserve != null)
                .even
            else
                .any;
            var ipv4_error: ?u16 = null;
            var ipv6_error: ?u16 = null;
            switch (self.attemptRelayAllocation(.ipv4, &quota_slots, policy)) {
                .allocated => |endpoint| {
                    endpoints[endpoint_count] = endpoint;
                    endpoint_count += 1;
                },
                .unsupported => ipv4_error = error_code_address_family_not_supported,
                .capacity => ipv4_error = error_code_insufficient_capacity,
            }
            switch (self.attemptRelayAllocation(.ipv6, &quota_slots, policy)) {
                .allocated => |endpoint| {
                    endpoints[endpoint_count] = endpoint;
                    endpoint_count += 1;
                },
                .unsupported => ipv6_error = error_code_address_family_not_supported,
                .capacity => ipv6_error = error_code_insufficient_capacity,
            }
            if (endpoint_count == 0) {
                return self.errorResponse(message, error_code_insufficient_capacity, key);
            }
            if (ipv4_error) |code| {
                address_error = .{ .family = .ipv4, .code = code };
            }
            if (ipv6_error) |code| {
                address_error = .{ .family = .ipv6, .code = code };
            }
        } else {
            const family = requested_family orelse .ipv4;
            if (even_port_reserve != null and even_port_reserve.?) {
                if (self.reservations.items.len >= self.config.maximum_reservations) {
                    return self.errorResponse(
                        message,
                        error_code_insufficient_capacity,
                        key,
                    );
                }
                const even_port = self.findFreeEvenPortPair(family) orelse
                    return self.errorResponse(
                        message,
                        error_code_insufficient_capacity,
                        key,
                    );
                const relay_address = self.relayAddress(family) orelse
                    return self.errorResponse(
                        message,
                        error_code_address_family_not_supported,
                        key,
                    );
                quota_slots -= 1;
                endpoints[0] = .{ .address = relay_address, .port = even_port };
                endpoint_count = 1;
                pending_reservation = .{
                    .token = self.nextReservationToken(family, even_port + 1),
                    .relayed_address = .{
                        .address = relay_address,
                        .port = even_port + 1,
                    },
                    .expires_at_us = addSeconds(
                        now_us,
                        self.config.reservation_lifetime_seconds,
                    ),
                };
            } else {
                const policy: PortPolicy = if (even_port_reserve != null)
                    .even
                else
                    .any;
                switch (self.attemptRelayAllocation(family, &quota_slots, policy)) {
                    .allocated => |endpoint| {
                        endpoints[0] = endpoint;
                        endpoint_count = 1;
                    },
                    .unsupported => return self.errorResponse(
                        message,
                        error_code_address_family_not_supported,
                        key,
                    ),
                    .capacity => return self.errorResponse(
                        message,
                        error_code_insufficient_capacity,
                        key,
                    ),
                }
            }
        }

        const expires_at_us = addSeconds(now_us, lifetime);
        var created: usize = 0;
        var reservation_added = false;
        errdefer {
            if (reservation_added) {
                _ = self.reservations.swapRemove(self.reservations.items.len - 1);
            }
            var rollback_index: usize = 0;
            while (rollback_index < created) : (rollback_index += 1) {
                self.removeAllocationAt(0);
            }
        }
        for (endpoints[0..endpoint_count]) |endpoint| {
            try self.allocations.append(self.allocator, .{
                .client = client,
                .transport = transport,
                .credential_index = credential_index,
                .relayed_address = endpoint,
                .address_error = if (endpoint_count == 1) address_error else null,
                .reservation_token = if (pending_reservation) |reservation|
                    reservation.token
                else
                    null,
                .lifetime_seconds = lifetime,
                .expires_at_us = expires_at_us,
                .last_allocate_transaction = message.transaction_id,
            });
            created += 1;
        }
        if (pending_reservation) |reservation| {
            try self.reservations.append(self.allocator, reservation);
            reservation_added = true;
        }
        const response = try self.buildAllocateSuccessResponse(
            message,
            client,
            endpoints[0..endpoint_count],
            lifetime,
            address_error,
            if (pending_reservation) |reservation|
                reservation.token
            else
                null,
            key,
        );
        if (consumed_reservation_index) |index| {
            _ = self.reservations.swapRemove(index);
        }
        return response;
    }

    fn handleRefresh(
        self: *TurnServer,
        message: *const stun.Message,
        client: stun.Endpoint,
        transport: ClientTransport,
        key: *const [16]u8,
        now_us: u64,
    ) TurnServerError![]u8 {
        if ((try hasDuplicate(message, turn.attribute_lifetime)) or
            (try hasDuplicate(message, turn.attribute_requested_address_family)))
        {
            return self.errorResponse(message, error_code_bad_request, key);
        }
        if (self.clientAllocationCount(client, transport) == 0) {
            return self.errorResponse(
                message,
                error_code_allocation_mismatch,
                key,
            );
        }
        const lifetime = self.desiredLifetime(message, true) catch |err|
            return self.responseForParseError(message, key, err);
        var requested_family: ?stun.AddressFamily = null;
        if (try message.find(turn.attribute_requested_address_family)) |attribute| {
            requested_family = turn.parseAddressFamily(attribute.value) catch |err|
                return self.responseForParseError(message, key, err);
        }
        if (requested_family) |family| {
            const index = self.findAllocationIndex(client, transport, family) orelse
                return self.errorResponse(
                    message,
                    error_code_peer_address_family_mismatch,
                    key,
                );
            if (lifetime == 0) {
                self.removeAllocationAt(index);
            } else {
                const allocation = &self.allocations.items[index];
                allocation.lifetime_seconds = lifetime;
                allocation.expires_at_us = addSeconds(now_us, lifetime);
            }
        } else if (lifetime == 0) {
            _ = self.removeAllocationsForClient(client, transport);
        } else {
            for (self.allocations.items) |*allocation| {
                if (!endpointsEqual(allocation.client, client) or
                    allocation.transport != transport) continue;
                allocation.lifetime_seconds = lifetime;
                allocation.expires_at_us = addSeconds(now_us, lifetime);
            }
        }

        var builder = try stun.Builder.init(
            self.allocator,
            .success_response,
            .refresh,
            message.transaction_id,
        );
        defer builder.deinit();
        const lifetime_value = turn.encodeLifetime(lifetime);
        try builder.addAttribute(turn.attribute_lifetime, &lifetime_value);
        return self.finishResponse(&builder, key);
    }

    fn handleCreatePermission(
        self: *TurnServer,
        message: *const stun.Message,
        client: stun.Endpoint,
        transport: ClientTransport,
        key: *const [16]u8,
        now_us: u64,
    ) TurnServerError![]u8 {
        if (self.clientAllocationCount(client, transport) == 0) {
            return self.errorResponse(
                message,
                error_code_allocation_mismatch,
                key,
            );
        }
        var peer_addresses: [max_peers_per_request]stun.Address = undefined;
        var peer_count: usize = 0;
        var iterator = message.attributes();
        while (try iterator.next()) |attribute| {
            if (attribute.type != turn.attribute_xor_peer_address) continue;
            const endpoint = turn.parseXorPeerAddress(
                attribute.value,
                message.transaction_id,
            ) catch |err| return self.responseForParseError(message, key, err);
            var duplicate = false;
            for (peer_addresses[0..peer_count]) |existing| {
                if (existing.eql(endpoint.address)) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) continue;
            if (peer_count >= peer_addresses.len) {
                return self.errorResponse(message, error_code_bad_request, key);
            }
            peer_addresses[peer_count] = endpoint.address;
            peer_count += 1;
        }
        if (peer_count == 0) {
            return self.errorResponse(message, error_code_bad_request, key);
        }

        var new_permissions: [2]usize = .{ 0, 0 };
        for (peer_addresses[0..peer_count]) |address| {
            const index = self.findAllocationIndex(
                client,
                transport,
                address.family(),
            ) orelse
                return self.errorResponse(
                    message,
                    error_code_peer_address_family_mismatch,
                    key,
                );
            const allocation = &self.allocations.items[index];
            if (self.permissionActive(allocation, address, now_us)) continue;
            const family_index: usize = if (address.family() == .ipv4) 0 else 1;
            new_permissions[family_index] += 1;
            if (allocation.permissions.items.len + new_permissions[family_index] >
                self.config.maximum_permissions_per_allocation)
            {
                return self.errorResponse(
                    message,
                    error_code_insufficient_capacity,
                    key,
                );
            }
        }
        if (new_permissions[0] != 0) {
            const index = self.findAllocationIndex(client, transport, .ipv4) orelse
                return error.InvalidState;
            try self.allocations.items[index].permissions.ensureUnusedCapacity(
                self.allocator,
                new_permissions[0],
            );
        }
        if (new_permissions[1] != 0) {
            const index = self.findAllocationIndex(client, transport, .ipv6) orelse
                return error.InvalidState;
            try self.allocations.items[index].permissions.ensureUnusedCapacity(
                self.allocator,
                new_permissions[1],
            );
        }
        const expires_at_us = addSeconds(now_us, turn.permission_lifetime_seconds);
        for (peer_addresses[0..peer_count]) |address| {
            const index = self.findAllocationIndex(
                client,
                transport,
                address.family(),
            ) orelse
                return error.InvalidState;
            try self.upsertPermission(
                &self.allocations.items[index],
                address,
                expires_at_us,
            );
        }

        var builder = try stun.Builder.init(
            self.allocator,
            .success_response,
            .create_permission,
            message.transaction_id,
        );
        defer builder.deinit();
        return self.finishResponse(&builder, key);
    }

    fn handleChannelBind(
        self: *TurnServer,
        message: *const stun.Message,
        client: stun.Endpoint,
        transport: ClientTransport,
        key: *const [16]u8,
        now_us: u64,
    ) TurnServerError![]u8 {
        if ((try hasDuplicate(message, turn.attribute_channel_number)) or
            (try hasDuplicate(message, turn.attribute_xor_peer_address)))
        {
            return self.errorResponse(message, error_code_bad_request, key);
        }
        if (self.clientAllocationCount(client, transport) == 0) {
            return self.errorResponse(
                message,
                error_code_allocation_mismatch,
                key,
            );
        }
        const channel_attribute = (try message.find(
            turn.attribute_channel_number,
        )) orelse return self.errorResponse(message, error_code_bad_request, key);
        const peer_attribute = (try message.find(
            turn.attribute_xor_peer_address,
        )) orelse return self.errorResponse(message, error_code_bad_request, key);
        const channel = turn.parseChannelNumber(channel_attribute.value) catch |err|
            return self.responseForParseError(message, key, err);
        const peer = turn.parseXorPeerAddress(
            peer_attribute.value,
            message.transaction_id,
        ) catch |err| return self.responseForParseError(message, key, err);

        const target_index = self.findAllocationIndex(
            client,
            transport,
            peer.address.family(),
        ) orelse
            return self.errorResponse(
                message,
                error_code_peer_address_family_mismatch,
                key,
            );
        for (self.allocations.items) |allocation| {
            if (!endpointsEqual(allocation.client, client) or
                allocation.transport != transport) continue;
            for (allocation.channels.items) |binding| {
                if (binding.channel == channel and !endpointsEqual(binding.peer, peer)) {
                    return self.errorResponse(message, error_code_bad_request, key);
                }
                if (endpointsEqual(binding.peer, peer) and binding.channel != channel) {
                    return self.errorResponse(message, error_code_bad_request, key);
                }
            }
        }

        const target = &self.allocations.items[target_index];
        const channel_exists = self.channelForPeer(target, peer, now_us) != null;
        const permission_exists = self.permissionActive(target, peer.address, now_us);
        if (!channel_exists and
            target.channels.items.len >= self.config.maximum_channels_per_allocation)
        {
            return self.errorResponse(
                message,
                error_code_insufficient_capacity,
                key,
            );
        }
        if (!permission_exists and
            target.permissions.items.len >= self.config.maximum_permissions_per_allocation)
        {
            return self.errorResponse(
                message,
                error_code_insufficient_capacity,
                key,
            );
        }
        if (!channel_exists) {
            try target.channels.ensureUnusedCapacity(self.allocator, 1);
        }
        if (!permission_exists) {
            try target.permissions.ensureUnusedCapacity(self.allocator, 1);
        }
        try self.upsertChannel(
            target,
            channel,
            peer,
            addSeconds(now_us, turn.channel_lifetime_seconds),
        );
        try self.upsertPermission(
            target,
            peer.address,
            addSeconds(now_us, turn.permission_lifetime_seconds),
        );

        var builder = try stun.Builder.init(
            self.allocator,
            .success_response,
            .channel_bind,
            message.transaction_id,
        );
        defer builder.deinit();
        return self.finishResponse(&builder, key);
    }

    fn handleSendIndication(
        self: *TurnServer,
        message: *const stun.Message,
        client: stun.Endpoint,
        transport: ClientTransport,
        now_us: u64,
    ) TurnServerError!ClientOutcome {
        if ((try message.count(turn.attribute_xor_peer_address)) != 1 or
            (try message.count(turn.attribute_data)) != 1 or
            (try message.count(turn.attribute_dont_fragment)) > 1)
        {
            return .ignored;
        }
        const peer_attribute = (try message.find(
            turn.attribute_xor_peer_address,
        )) orelse return .ignored;
        const data_attribute = (try message.find(turn.attribute_data)) orelse
            return .ignored;
        const peer = turn.parseXorPeerAddress(
            peer_attribute.value,
            message.transaction_id,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .ignored,
        };
        var dont_fragment = false;
        if (try message.find(turn.attribute_dont_fragment)) |attribute| {
            if (!self.config.supports_dont_fragment) return .ignored;
            if (attribute.value.len != 0) return .ignored;
            dont_fragment = true;
        }
        const index = self.findAllocationIndex(
            client,
            transport,
            peer.address.family(),
        ) orelse
            return .ignored;
        const allocation = &self.allocations.items[index];
        if (!self.permissionActive(allocation, peer.address, now_us)) {
            return .ignored;
        }
        if (try message.has(stun.attribute_message_integrity)) {
            var key = self.deriveCredentialKey(allocation.credential_index);
            defer std.crypto.secureZero(u8, &key);
            message.validateMessageIntegrity(&key) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .ignored,
            };
        }
        return .{ .relay_to_peer = .{
            .source = allocation.relayed_address,
            .destination = peer,
            .payload = data_attribute.value,
            .dont_fragment = dont_fragment,
        } };
    }

    fn handleChannelData(
        self: *TurnServer,
        input: []const u8,
        client: stun.Endpoint,
        transport: ClientTransport,
        now_us: u64,
    ) TurnServerError!ClientOutcome {
        const parsed = turn.parseChannelDataExact(input) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .ignored,
        };
        for (self.allocations.items) |*allocation| {
            if (!endpointsEqual(allocation.client, client) or
                allocation.transport != transport) continue;
            for (allocation.channels.items) |binding| {
                if (binding.channel != parsed.channel) continue;
                if (binding.expires_at_us <= now_us) continue;
                return .{ .relay_to_peer = .{
                    .source = allocation.relayed_address,
                    .destination = binding.peer,
                    .payload = parsed.data,
                    .dont_fragment = false,
                } };
            }
        }
        return .ignored;
    }

    fn buildAllocateReplayResponse(
        self: *const TurnServer,
        message: *const stun.Message,
        client: stun.Endpoint,
        transport: ClientTransport,
        key: *const [16]u8,
        now_us: u64,
    ) TurnServerError![]u8 {
        var endpoints: [2]stun.Endpoint = undefined;
        var endpoint_count: usize = 0;
        var lifetime: u32 = self.config.maximum_lifetime_seconds;
        var address_error: ?turn.AllocationAddressError = null;
        var reservation_token: ?[8]u8 = null;
        for (self.allocations.items) |allocation| {
            if (!endpointsEqual(allocation.client, client) or
                allocation.transport != transport) continue;
            if (!std.mem.eql(
                u8,
                &allocation.last_allocate_transaction,
                &message.transaction_id,
            )) continue;
            if (endpoint_count >= endpoints.len) break;
            endpoints[endpoint_count] = allocation.relayed_address;
            endpoint_count += 1;
            const remaining = remainingLifetimeSeconds(
                allocation.expires_at_us,
                now_us,
            );
            lifetime = if (endpoint_count == 1)
                remaining
            else
                @min(lifetime, remaining);
            if (allocation.address_error) |error_info| {
                address_error = error_info;
            }
            if (allocation.reservation_token) |token| {
                reservation_token = token;
            }
        }
        if (endpoint_count == 2) {
            address_error = null;
            reservation_token = null;
        }
        if (endpoint_count == 0) {
            return self.errorResponse(
                message,
                error_code_allocation_mismatch,
                key,
            );
        }
        return self.buildAllocateSuccessResponse(
            message,
            client,
            endpoints[0..endpoint_count],
            lifetime,
            address_error,
            reservation_token,
            key,
        );
    }

    fn buildAllocateSuccessResponse(
        self: *const TurnServer,
        message: *const stun.Message,
        client: stun.Endpoint,
        endpoints: []const stun.Endpoint,
        lifetime: u32,
        address_error: ?turn.AllocationAddressError,
        reservation_token: ?[8]u8,
        key: *const [16]u8,
    ) TurnServerError![]u8 {
        var builder = try stun.Builder.init(
            self.allocator,
            .success_response,
            .allocate,
            message.transaction_id,
        );
        defer builder.deinit();
        for (endpoints) |endpoint| {
            try builder.addXorAddress(turn.attribute_xor_relayed_address, endpoint);
        }
        if (address_error) |error_info| {
            const error_value = try turn.encodeAddressErrorCode(
                self.allocator,
                error_info.family,
                error_info.code,
                reasonForCode(error_info.code),
            );
            defer self.allocator.free(error_value);
            try builder.addAttribute(turn.attribute_address_error_code, error_value);
        }
        if (reservation_token) |token| {
            try builder.addAttribute(turn.attribute_reservation_token, &token);
        }
        const lifetime_value = turn.encodeLifetime(lifetime);
        try builder.addAttribute(turn.attribute_lifetime, &lifetime_value);
        try builder.addXorAddress(stun.attribute_xor_mapped_address, client);
        return self.finishResponse(&builder, key);
    }

    fn finishResponse(
        self: *const TurnServer,
        builder: *stun.Builder,
        key: ?*const [16]u8,
    ) TurnServerError![]u8 {
        try builder.addText(stun.attribute_software, self.config.software);
        if (key) |value| try builder.addMessageIntegrity(value[0..]);
        try builder.addFingerprint();
        return builder.finish();
    }

    fn buildErrorResponse(
        self: *const TurnServer,
        transaction_id: [stun.transaction_id_length]u8,
        method: stun.Method,
        code: u16,
        reason: []const u8,
        key: ?*const [16]u8,
        unknown_attributes: ?[]const u16,
    ) TurnServerError![]u8 {
        var builder = try stun.Builder.init(
            self.allocator,
            .error_response,
            method,
            transaction_id,
        );
        defer builder.deinit();
        try builder.addErrorCode(code, reason);
        if (unknown_attributes) |types| {
            try builder.addUnknownAttributes(types);
        }
        if (code == error_code_unauthorized or code == error_code_stale_nonce) {
            try builder.addText(stun.attribute_realm, self.config.realm);
            try builder.addText(stun.attribute_nonce, self.config.nonce);
        }
        return self.finishResponse(&builder, key);
    }

    fn errorResponse(
        self: *const TurnServer,
        message: *const stun.Message,
        code: u16,
        key: ?*const [16]u8,
    ) TurnServerError![]u8 {
        return self.buildErrorResponse(
            message.transaction_id,
            message.method,
            code,
            reasonForCode(code),
            key,
            null,
        );
    }

    fn responseForParseError(
        self: *const TurnServer,
        message: *const stun.Message,
        key: ?*const [16]u8,
        err: anyerror,
    ) TurnServerError![]u8 {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.UnsupportedTransport => try self.errorResponse(
                message,
                error_code_unsupported_transport,
                key,
            ),
            else => try self.errorResponse(
                message,
                error_code_bad_request,
                key,
            ),
        };
    }

    const AuthOutcome = union(enum) {
        authenticated: usize,
        challenge: struct { code: u16 },
    };

    fn authenticateRequest(
        self: *const TurnServer,
        message: *const stun.Message,
        key_out: *[16]u8,
    ) TurnServerError!AuthOutcome {
        const username_attribute = try message.find(stun.attribute_username);
        const realm_attribute = try message.find(stun.attribute_realm);
        const nonce_attribute = try message.find(stun.attribute_nonce);
        const integrity_attribute = try message.find(
            stun.attribute_message_integrity,
        );
        if (username_attribute == null or
            realm_attribute == null or
            nonce_attribute == null or
            integrity_attribute == null)
        {
            return .{ .challenge = .{ .code = error_code_unauthorized } };
        }
        if ((try message.count(stun.attribute_username)) != 1 or
            (try message.count(stun.attribute_realm)) != 1 or
            (try message.count(stun.attribute_nonce)) != 1 or
            (try message.count(stun.attribute_message_integrity)) != 1)
        {
            return .{ .challenge = .{ .code = error_code_unauthorized } };
        }
        const credential_index = self.findCredentialIndex(
            username_attribute.?.value,
        ) orelse return .{ .challenge = .{ .code = error_code_unauthorized } };
        if (!std.mem.eql(
            u8,
            realm_attribute.?.value,
            self.config.realm,
        )) {
            return .{ .challenge = .{ .code = error_code_unauthorized } };
        }
        if (!std.mem.eql(
            u8,
            nonce_attribute.?.value,
            self.config.nonce,
        )) {
            return .{ .challenge = .{ .code = error_code_stale_nonce } };
        }
        key_out.* = self.deriveCredentialKey(credential_index);
        message.validateMessageIntegrity(key_out[0..]) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                std.crypto.secureZero(u8, key_out);
                return .{ .challenge = .{ .code = error_code_unauthorized } };
            },
        };
        return .{ .authenticated = credential_index };
    }

    fn findCredentialIndex(
        self: *const TurnServer,
        username: []const u8,
    ) ?usize {
        for (self.config.credentials, 0..) |credential, index| {
            if (std.mem.eql(u8, credential.username, username)) return index;
        }
        return null;
    }

    fn deriveCredentialKey(self: *const TurnServer, index: usize) [16]u8 {
        const credential = self.config.credentials[index];
        return turn.deriveLongTermCredentialKey(
            credential.username,
            self.config.realm,
            credential.password,
        );
    }

    fn desiredLifetime(
        self: *const TurnServer,
        message: *const stun.Message,
        allow_zero: bool,
    ) TurnServerError!u32 {
        const attribute = (try message.find(turn.attribute_lifetime)) orelse
            return self.config.default_lifetime_seconds;
        const requested = try turn.parseLifetime(attribute.value);
        if (requested == 0) {
            return if (allow_zero) 0 else self.config.default_lifetime_seconds;
        }
        const clamped = @min(requested, self.config.maximum_lifetime_seconds);
        return if (clamped > self.config.default_lifetime_seconds)
            clamped
        else
            self.config.default_lifetime_seconds;
    }

    fn remainingQuota(
        self: *const TurnServer,
        credential_index: usize,
    ) usize {
        const total_remaining =
            self.config.maximum_allocations -| self.allocations.items.len;
        var user_allocations: usize = 0;
        for (self.allocations.items) |allocation| {
            if (allocation.credential_index == credential_index) {
                user_allocations += 1;
            }
        }
        const user_remaining =
            self.config.maximum_allocations_per_user -| user_allocations;
        return @min(total_remaining, user_remaining);
    }

    fn supportsFamily(
        self: *const TurnServer,
        family: stun.AddressFamily,
    ) bool {
        return self.relayAddress(family) != null;
    }

    fn relayAddress(
        self: *const TurnServer,
        family: stun.AddressFamily,
    ) ?stun.Address {
        return switch (family) {
            .ipv4 => self.config.ipv4_relay_address,
            .ipv6 => self.config.ipv6_relay_address,
        };
    }

    const PortPolicy = enum {
        any,
        even,
    };

    const RelayAttempt = union(enum) {
        allocated: stun.Endpoint,
        unsupported,
        capacity,
    };

    fn attemptRelayAllocation(
        self: *const TurnServer,
        family: stun.AddressFamily,
        slots: *usize,
        policy: PortPolicy,
    ) RelayAttempt {
        const relay_address = self.relayAddress(family) orelse return .unsupported;
        if (slots.* == 0) return .capacity;
        const port = self.findFreeRelayPort(family, policy) orelse return .capacity;
        slots.* -= 1;
        return .{ .allocated = .{
            .address = relay_address,
            .port = port,
        } };
    }

    fn findFreeRelayPort(
        self: *const TurnServer,
        family: stun.AddressFamily,
        policy: PortPolicy,
    ) ?u16 {
        var port: u32 = self.config.relay_port_start;
        const end: u32 = self.config.relay_port_end;
        while (port <= end) : (port += 1) {
            if (policy == .even and (port & 1) != 0) continue;
            const candidate: u16 = @intCast(port);
            if (!self.relayPortOccupied(family, candidate)) return candidate;
        }
        return null;
    }

    fn findFreeEvenPortPair(
        self: *const TurnServer,
        family: stun.AddressFamily,
    ) ?u16 {
        if (self.relayAddress(family) == null) return null;
        var port: u32 = self.config.relay_port_start;
        const end: u32 = self.config.relay_port_end;
        while (port < end) : (port += 1) {
            if ((port & 1) != 0) continue;
            const low: u16 = @intCast(port);
            const high: u16 = @intCast(port + 1);
            if (!self.relayPortOccupied(family, low) and
                !self.relayPortOccupied(family, high))
            {
                return low;
            }
        }
        return null;
    }

    fn relayPortAllocated(
        self: *const TurnServer,
        family: stun.AddressFamily,
        port: u16,
    ) bool {
        for (self.allocations.items) |allocation| {
            if (allocation.relayed_address.address.family() != family) continue;
            if (allocation.relayed_address.port == port) return true;
        }
        return false;
    }

    fn relayPortOccupied(
        self: *const TurnServer,
        family: stun.AddressFamily,
        port: u16,
    ) bool {
        if (self.relayPortAllocated(family, port)) return true;
        for (self.reservations.items) |reservation| {
            if (reservation.relayed_address.address.family() != family) continue;
            if (reservation.relayed_address.port == port) return true;
        }
        return false;
    }

    fn findReservationIndex(
        self: *const TurnServer,
        token: [8]u8,
    ) ?usize {
        for (self.reservations.items, 0..) |reservation, index| {
            if (std.crypto.timing_safe.eql([8]u8, reservation.token, token)) {
                return index;
            }
        }
        return null;
    }

    fn nextReservationToken(
        self: *TurnServer,
        family: stun.AddressFamily,
        port: u16,
    ) [8]u8 {
        var input: [11]u8 = undefined;
        std.mem.writeInt(u64, input[0..8], self.reservation_sequence, .big);
        std.mem.writeInt(u16, input[8..10], port, .big);
        input[10] = @backingInt(family);
        var digest: [32]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(
            &digest,
            &input,
            &self.config.reservation_token_key,
        );
        self.reservation_sequence +%= 1;
        const token: [8]u8 = digest[0..8].*;
        std.crypto.secureZero(u8, &digest);
        return token;
    }

    fn removeReservationAt(self: *TurnServer, index: usize) void {
        _ = self.reservations.swapRemove(index);
    }

    fn clientAllocationCount(
        self: *const TurnServer,
        client: stun.Endpoint,
        transport: ClientTransport,
    ) usize {
        var count: usize = 0;
        for (self.allocations.items) |allocation| {
            if (endpointsEqual(allocation.client, client) and
                allocation.transport == transport) count += 1;
        }
        return count;
    }

    fn clientHasAllocateTransaction(
        self: *const TurnServer,
        client: stun.Endpoint,
        transport: ClientTransport,
        transaction_id: [stun.transaction_id_length]u8,
    ) bool {
        for (self.allocations.items) |allocation| {
            if (!endpointsEqual(allocation.client, client) or
                allocation.transport != transport) continue;
            if (std.mem.eql(
                u8,
                &allocation.last_allocate_transaction,
                &transaction_id,
            )) return true;
        }
        return false;
    }

    fn findAllocationIndex(
        self: *const TurnServer,
        client: stun.Endpoint,
        transport: ClientTransport,
        family: stun.AddressFamily,
    ) ?usize {
        for (self.allocations.items, 0..) |allocation, index| {
            if (!endpointsEqual(allocation.client, client) or
                allocation.transport != transport) continue;
            if (allocation.relayed_address.address.family() != family) continue;
            return index;
        }
        return null;
    }

    fn findAllocationIndexByRelayedAddress(
        self: *const TurnServer,
        relayed_address: stun.Endpoint,
    ) ?usize {
        for (self.allocations.items, 0..) |allocation, index| {
            if (endpointsEqual(allocation.relayed_address, relayed_address)) {
                return index;
            }
        }
        return null;
    }

    fn removeAllocationAt(self: *TurnServer, index: usize) void {
        var removed = self.allocations.swapRemove(index);
        removed.permissions.deinit(self.allocator);
        removed.channels.deinit(self.allocator);
    }

    fn removeAllocationsForClient(
        self: *TurnServer,
        client: stun.Endpoint,
        transport: ClientTransport,
    ) usize {
        var removed_count: usize = 0;
        var index: usize = 0;
        while (index < self.allocations.items.len) {
            if (endpointsEqual(self.allocations.items[index].client, client) and
                self.allocations.items[index].transport == transport)
            {
                self.removeAllocationAt(index);
                removed_count += 1;
            } else {
                index += 1;
            }
        }
        return removed_count;
    }

    fn permissionActive(
        self: *const TurnServer,
        allocation: *const Allocation,
        address: stun.Address,
        now_us: u64,
    ) bool {
        _ = self;
        for (allocation.permissions.items) |permission| {
            if (!permission.peer_address.eql(address)) continue;
            if (permission.expires_at_us > now_us) return true;
        }
        return false;
    }

    fn upsertPermission(
        self: *TurnServer,
        allocation: *Allocation,
        address: stun.Address,
        expires_at_us: u64,
    ) TurnServerError!void {
        for (allocation.permissions.items) |*permission| {
            if (permission.peer_address.eql(address)) {
                permission.expires_at_us = expires_at_us;
                return;
            }
        }
        if (allocation.permissions.items.len >=
            self.config.maximum_permissions_per_allocation)
        {
            return error.OutOfCapacity;
        }
        try allocation.permissions.append(self.allocator, .{
            .peer_address = address,
            .expires_at_us = expires_at_us,
        });
    }

    fn channelForPeer(
        self: *const TurnServer,
        allocation: *const Allocation,
        peer: stun.Endpoint,
        now_us: u64,
    ) ?u16 {
        _ = self;
        for (allocation.channels.items) |binding| {
            if (binding.expires_at_us <= now_us) continue;
            if (endpointsEqual(binding.peer, peer)) return binding.channel;
        }
        return null;
    }

    fn upsertChannel(
        self: *TurnServer,
        allocation: *Allocation,
        channel: u16,
        peer: stun.Endpoint,
        expires_at_us: u64,
    ) TurnServerError!void {
        for (allocation.channels.items) |*binding| {
            if (binding.channel != channel) continue;
            if (!endpointsEqual(binding.peer, peer)) return error.InvalidState;
            binding.expires_at_us = expires_at_us;
            return;
        }
        if (allocation.channels.items.len >=
            self.config.maximum_channels_per_allocation)
        {
            return error.OutOfCapacity;
        }
        try allocation.channels.append(self.allocator, .{
            .channel = channel,
            .peer = peer,
            .expires_at_us = expires_at_us,
        });
    }

    fn nextIndicationTransactionId(
        self: *TurnServer,
    ) [stun.transaction_id_length]u8 {
        var transaction_id: [stun.transaction_id_length]u8 = @splat(0);
        transaction_id[0] = 0x80;
        std.mem.writeInt(
            u64,
            transaction_id[4..12],
            self.next_indication_sequence,
            .big,
        );
        self.next_indication_sequence +%= 1;
        return transaction_id;
    }
};

fn hasDuplicate(message: *const stun.Message, attribute_type: u16) stun.StunError!bool {
    return (try message.count(attribute_type)) > 1;
}

fn endpointsEqual(left: stun.Endpoint, right: stun.Endpoint) bool {
    return left.port == right.port and left.address.eql(right.address);
}

fn addSeconds(now_us: u64, seconds: u32) u64 {
    const delta = @as(u64, seconds) * 1_000_000;
    return std.math.add(u64, now_us, delta) catch std.math.maxInt(u64);
}

fn remainingLifetimeSeconds(expires_at_us: u64, now_us: u64) u32 {
    if (expires_at_us <= now_us) return 0;
    const remaining_us = expires_at_us - now_us;
    const seconds = remaining_us / 1_000_000;
    return @intCast(@max(@as(u64, 1), seconds));
}

fn reasonForCode(code: u16) []const u8 {
    return switch (code) {
        error_code_bad_request => "Bad Request",
        error_code_unauthorized => "Unauthorized",
        error_code_unknown_attribute => "Unknown Attribute",
        error_code_allocation_mismatch => "Allocation Mismatch",
        error_code_stale_nonce => "Stale Nonce",
        error_code_address_family_not_supported => "Address Family not Supported",
        error_code_unsupported_transport => "Unsupported Transport Protocol",
        error_code_peer_address_family_mismatch => "Peer Address Family Mismatch",
        error_code_allocation_quota_reached => "Allocation Quota Reached",
        error_code_insufficient_capacity => "Insufficient Capacity",
        else => "Server Error",
    };
}

fn isKnownRequiredAttribute(attribute_type: u16) bool {
    return switch (attribute_type) {
        stun.attribute_mapped_address,
        stun.attribute_username,
        stun.attribute_message_integrity,
        stun.attribute_error_code,
        stun.attribute_unknown_attributes,
        turn.attribute_channel_number,
        turn.attribute_lifetime,
        turn.attribute_xor_peer_address,
        turn.attribute_data,
        stun.attribute_realm,
        stun.attribute_nonce,
        turn.attribute_xor_relayed_address,
        turn.attribute_requested_address_family,
        turn.attribute_even_port,
        turn.attribute_requested_transport,
        turn.attribute_dont_fragment,
        stun.attribute_xor_mapped_address,
        turn.attribute_reservation_token,
        => true,
        else => false,
    };
}

fn collectUnknownRequiredAttributes(
    message: *const stun.Message,
    output: *[max_unknown_attributes]u16,
) TurnServerError!usize {
    var count: usize = 0;
    var iterator = message.attributes();
    while (try iterator.next()) |attribute| {
        if (attribute.type >= 0x8000) continue;
        if (isKnownRequiredAttribute(attribute.type)) continue;
        var seen = false;
        for (output[0..count]) |existing| {
            if (existing == attribute.type) {
                seen = true;
                break;
            }
        }
        if (seen) continue;
        if (count >= output.len) return error.OutOfCapacity;
        output[count] = attribute.type;
        count += 1;
    }
    return count;
}
