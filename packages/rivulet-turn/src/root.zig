const std = @import("std");
const stun = @import("rivulet_stun");

/// Sans-I/O TURN UDP client control core covering the RFC 5766 method and
/// attribute subset retained by RFC 8656. It validates long-term credentials,
/// tracks allocation/permission/channel lifetimes and encodes/decodes relayed
/// data. Sockets, retransmission timers and transport adapters remain outside
/// this module; server-side allocation policy lives in `webrtc_turn_server`.
pub const TurnError = stun.StunError || error{
    InvalidConfig,
    InvalidChannel,
    InvalidLifetime,
    UnsupportedTransport,
    AllocationAlreadyActive,
    AllocationNotActive,
    PermissionMissing,
    ChannelNotBound,
    ChannelAlreadyBound,
    UnknownServer,
    DuplicateTransaction,
    InvalidCredential,
    MissingAttribute,
    UnexpectedMessage,
    OutOfCapacity,
};

pub const default_lifetime_seconds: u32 = 600;
pub const maximum_lifetime_seconds: u32 = 3600;
pub const permission_lifetime_seconds: u32 = 300;
pub const channel_lifetime_seconds: u32 = 600;
pub const channel_number_min: u16 = 0x4000;
pub const channel_number_max: u16 = 0x4FFF;
pub const maximum_channel_data_length: usize = 65_535;
pub const maximum_tcp_frame_length: usize =
    4 + ((maximum_channel_data_length + 3) & ~@as(usize, 3));

pub const max_username_length: usize = 512;
pub const max_password_length: usize = 1024;
pub const max_realm_length: usize = 256;
pub const max_nonce_length: usize = 256;
pub const max_software_length: usize = 128;
pub const max_permissions_limit: usize = 1_024;
pub const max_channels_limit: usize = 1_024;
pub const max_transactions_limit: usize = 256;

pub const attribute_channel_number: u16 = 0x000C;
pub const attribute_lifetime: u16 = 0x000D;
pub const attribute_xor_peer_address: u16 = 0x0012;
pub const attribute_data: u16 = 0x0013;
pub const attribute_xor_relayed_address: u16 = 0x0016;
pub const attribute_requested_address_family: u16 = 0x0017;
pub const attribute_even_port: u16 = 0x0018;
pub const attribute_requested_transport: u16 = 0x0019;
pub const attribute_dont_fragment: u16 = 0x001A;
pub const attribute_reservation_token: u16 = 0x0022;
pub const attribute_additional_address_family: u16 = 0x8000;
pub const attribute_address_error_code: u16 = 0x8001;
pub const attribute_icmp: u16 = 0x8004;
const max_address_error_reason_bytes: usize = 509;

pub const Transport = enum(u8) {
    udp = 17,
};

pub const Config = struct {
    server: stun.Endpoint,
    username: []const u8,
    password: []const u8,
    realm: ?[]const u8 = null,
    nonce: ?[]const u8 = null,
    software: []const u8 = "Rivulet",
    requested_transport: Transport = .udp,
    requested_address_family: ?stun.AddressFamily = null,
    additional_address_family: ?stun.AddressFamily = null,
    requested_lifetime_seconds: u32 = default_lifetime_seconds,
    dont_fragment: bool = false,
    max_channels: usize = 16,
    max_permissions: usize = 32,
    max_transactions: usize = 32,

    pub fn validate(self: *const Config) TurnError!void {
        if (self.server.port == 0) return error.InvalidConfig;
        if (self.username.len == 0 or self.username.len > max_username_length) {
            return error.InvalidConfig;
        }
        if (self.password.len == 0 or self.password.len > max_password_length) {
            return error.InvalidConfig;
        }
        if (self.realm) |realm| {
            if (realm.len == 0 or realm.len > max_realm_length) return error.InvalidConfig;
        }
        if (self.nonce) |nonce| {
            if (nonce.len == 0 or nonce.len > max_nonce_length) return error.InvalidConfig;
            if (self.realm == null) return error.InvalidConfig;
        }
        if (self.software.len == 0 or self.software.len > max_software_length) {
            return error.InvalidConfig;
        }
        if (self.requested_address_family != null and
            self.additional_address_family != null)
        {
            return error.InvalidConfig;
        }
        if (self.additional_address_family) |family| {
            if (family != .ipv6) return error.InvalidConfig;
        }
        try validateLifetime(self.requested_lifetime_seconds, false);
        if (self.max_channels == 0 or self.max_channels > max_channels_limit) {
            return error.InvalidConfig;
        }
        if (self.max_permissions == 0 or self.max_permissions > max_permissions_limit) {
            return error.InvalidConfig;
        }
        if (self.max_transactions == 0 or self.max_transactions > max_transactions_limit) {
            return error.InvalidConfig;
        }
    }
};

pub const ClientState = enum(u8) {
    idle,
    allocating,
    allocated,
};

pub const Allocation = struct {
    relayed_address: stun.Endpoint,
    additional_relayed_address: ?stun.Endpoint = null,
    address_error: ?AllocationAddressError = null,
    reservation_token: ?[8]u8 = null,
    lifetime_seconds: u32,
    expires_at_us: u64,
};

pub const Permission = struct {
    peer_address: stun.Address,
    expires_at_us: u64,
};

pub const ChannelBinding = struct {
    channel: u16,
    peer: stun.Endpoint,
    expires_at_us: u64,
};

pub const AllocationAddressError = struct {
    family: stun.AddressFamily,
    code: u16,
};

pub const AddressErrorCode = struct {
    family: stun.AddressFamily,
    code: u16,
    reason: []const u8,
};

pub const Icmp = struct {
    icmp_type: u8,
    code: u8,
    error_data: [4]u8,
};

pub const ExpiryOutcome = struct {
    allocation_expired: bool = false,
    permissions_removed: usize = 0,
    channels_removed: usize = 0,
};

pub const AllocationOutcome = struct {
    transaction_id: [stun.transaction_id_length]u8,
    relayed_address: stun.Endpoint,
    additional_relayed_address: ?stun.Endpoint = null,
    address_error: ?AllocationAddressError = null,
    reservation_token: ?[8]u8 = null,
    lifetime_seconds: u32,
    expires_at_us: u64,
};

pub const RefreshOutcome = struct {
    transaction_id: [stun.transaction_id_length]u8,
    lifetime_seconds: u32,
    active: bool,
    expires_at_us: ?u64,
};

pub const PermissionOutcome = struct {
    transaction_id: [stun.transaction_id_length]u8,
    peer: stun.Endpoint,
    expires_at_us: u64,
};

pub const ChannelOutcome = struct {
    transaction_id: [stun.transaction_id_length]u8,
    channel: u16,
    peer: stun.Endpoint,
    expires_at_us: u64,
};

pub const ChallengeOutcome = struct {
    transaction_id: [stun.transaction_id_length]u8,
    method: stun.Method,
    error_code: u16,
    stale_nonce: bool,
    realm: []const u8,
    nonce: []const u8,
};

pub const ErrorResponseOutcome = struct {
    transaction_id: [stun.transaction_id_length]u8,
    method: stun.Method,
    code: u16,
    reason: []const u8,
};

pub const DataOutcome = struct {
    peer: stun.Endpoint,
    data: []const u8,
    icmp: ?Icmp = null,
};

pub const ChannelDataOutcome = struct {
    channel: u16,
    peer: stun.Endpoint,
    data: []const u8,
};

pub const TcpFrameKind = enum {
    stun,
    channel_data,
};

pub const TcpFrameHeader = struct {
    kind: TcpFrameKind,
    total_length: usize,
};

/// Determines the complete framing length for one message carried over a TURN
/// TCP or TLS-over-TCP connection. STUN messages are self-delimiting through
/// their 16-bit length field; ChannelData frames use their own 4-byte header
/// and are padded to a four-byte boundary on stream transports.
pub fn parseTcpFrameHeader(prefix: []const u8) TurnError!TcpFrameHeader {
    if (prefix.len < 4) return error.Truncated;
    const first = prefix[0];
    if ((first & 0xC0) == 0) {
        if (prefix.len < stun.header_length) return error.Truncated;
        const payload_length = std.mem.readInt(u16, prefix[2..4], .big);
        if (payload_length % 4 != 0) return error.ProtocolViolation;
        const total: usize = stun.header_length + payload_length;
        if (total > stun.max_message) return error.PacketTooLarge;
        return .{ .kind = .stun, .total_length = total };
    }
    if ((first & 0xC0) == 0x40) {
        const channel_number = std.mem.readInt(u16, prefix[0..2], .big);
        if (!isValidChannel(channel_number)) return error.InvalidChannel;
        const payload_length: usize = std.mem.readInt(u16, prefix[2..4], .big);
        const padded_payload = (payload_length + 3) & ~@as(usize, 3);
        const total = 4 + padded_payload;
        if (total > maximum_tcp_frame_length) return error.PacketTooLarge;
        return .{ .kind = .channel_data, .total_length = total };
    }
    return error.ProtocolViolation;
}

pub const IncomingOutcome = union(enum) {
    allocated: AllocationOutcome,
    refreshed: RefreshOutcome,
    permission_created: PermissionOutcome,
    channel_bound: ChannelOutcome,
    challenge: ChallengeOutcome,
    error_response: ErrorResponseOutcome,
    /// `data` borrows the caller's input datagram.
    data_indication: DataOutcome,
    /// `data` borrows the caller's input datagram.
    channel_data: ChannelDataOutcome,
    ignored,
};

pub const ChannelData = struct {
    channel: u16,
    data: []const u8,
};

const TransactionKind = enum(u8) {
    allocate,
    refresh,
    create_permission,
    channel_bind,
};

const Transaction = struct {
    id: [stun.transaction_id_length]u8,
    kind: TransactionKind,
    sent_at_us: u64,
    peer: ?stun.Endpoint = null,
    channel: ?u16 = null,
    authenticated: bool = false,
};

pub const TurnClient = struct {
    allocator: std.mem.Allocator,
    server: stun.Endpoint,
    username: []u8,
    password: []u8,
    realm: ?[]u8,
    nonce: ?[]u8,
    software: []u8,
    requested_transport: Transport,
    requested_address_family: ?stun.AddressFamily,
    additional_address_family: ?stun.AddressFamily,
    requested_lifetime_seconds: u32,
    dont_fragment: bool,
    max_channels: usize,
    max_permissions: usize,
    max_transactions: usize,
    credential_key: ?[16]u8 = null,
    state: ClientState = .idle,
    allocation: ?Allocation = null,
    permissions: std.ArrayListUnmanaged(Permission) = .empty,
    channels: std.ArrayListUnmanaged(ChannelBinding) = .empty,
    transactions: std.ArrayListUnmanaged(Transaction) = .empty,

    pub fn init(allocator: std.mem.Allocator, config: Config) TurnError!TurnClient {
        try config.validate();
        const username = try allocator.dupe(u8, config.username);
        errdefer allocator.free(username);
        const password = try allocator.dupe(u8, config.password);
        errdefer {
            std.crypto.secureZero(u8, password);
            allocator.free(password);
        }
        const software = try allocator.dupe(u8, config.software);
        errdefer allocator.free(software);
        var realm: ?[]u8 = null;
        if (config.realm) |value| {
            realm = try allocator.dupe(u8, value);
        }
        errdefer {
            if (realm) |value| allocator.free(value);
        }
        var nonce: ?[]u8 = null;
        if (config.nonce) |value| {
            nonce = try allocator.dupe(u8, value);
        }
        errdefer {
            if (nonce) |value| allocator.free(value);
        }
        var client: TurnClient = .{
            .allocator = allocator,
            .server = config.server,
            .username = username,
            .password = password,
            .realm = realm,
            .nonce = nonce,
            .software = software,
            .requested_transport = config.requested_transport,
            .requested_address_family = config.requested_address_family,
            .additional_address_family = config.additional_address_family,
            .requested_lifetime_seconds = config.requested_lifetime_seconds,
            .dont_fragment = config.dont_fragment,
            .max_channels = config.max_channels,
            .max_permissions = config.max_permissions,
            .max_transactions = config.max_transactions,
        };
        if (client.realm) |value| {
            client.credential_key = deriveLongTermCredentialKey(
                client.username,
                value,
                client.password,
            );
        }
        return client;
    }

    pub fn deinit(self: *TurnClient) void {
        self.permissions.deinit(self.allocator);
        self.channels.deinit(self.allocator);
        self.transactions.deinit(self.allocator);
        if (self.credential_key) |*key| std.crypto.secureZero(u8, key);
        std.crypto.secureZero(u8, self.password);
        self.allocator.free(self.password);
        self.allocator.free(self.username);
        self.allocator.free(self.software);
        if (self.realm) |value| self.allocator.free(value);
        if (self.nonce) |value| self.allocator.free(value);
        self.* = undefined;
    }

    pub fn currentState(self: *const TurnClient) ClientState {
        return self.state;
    }

    pub fn currentAllocation(self: *const TurnClient) ?*const Allocation {
        if (self.allocation) |*value| return value;
        return null;
    }

    pub fn permission(self: *const TurnClient, peer: stun.Endpoint) ?*const Permission {
        return self.permissionForAddress(peer.address);
    }

    pub fn permissionForAddress(self: *const TurnClient, address: stun.Address) ?*const Permission {
        for (self.permissions.items) |*entry| {
            if (entry.peer_address.eql(address)) return entry;
        }
        return null;
    }

    pub fn channel(self: *const TurnClient, channel_number: u16) ?*const ChannelBinding {
        for (self.channels.items) |*entry| {
            if (entry.channel == channel_number) return entry;
        }
        return null;
    }

    pub fn permissionCount(self: *const TurnClient) usize {
        return self.permissions.items.len;
    }

    pub fn channelCount(self: *const TurnClient) usize {
        return self.channels.items.len;
    }

    pub fn channelLimit(self: *const TurnClient) usize {
        return self.max_channels;
    }

    pub fn transactionCount(self: *const TurnClient) usize {
        return self.transactions.items.len;
    }

    pub fn allocationRefreshAtUs(self: *const TurnClient) ?u64 {
        const allocation = self.allocation orelse return null;
        const half_lifetime = @as(u64, allocation.lifetime_seconds) * 500_000;
        return allocation.expires_at_us -| half_lifetime;
    }

    pub fn nextTimerDeadlineUs(self: *const TurnClient) ?u64 {
        var earliest = self.allocationRefreshAtUs();
        if (self.nextExpiryDeadlineUs()) |deadline| {
            if (earliest == null or deadline < earliest.?) earliest = deadline;
        }
        return earliest;
    }

    pub fn nextExpiryDeadlineUs(self: *const TurnClient) ?u64 {
        var earliest: ?u64 = if (self.allocation) |allocation|
            allocation.expires_at_us
        else
            null;
        for (self.permissions.items) |entry| {
            if (earliest == null or entry.expires_at_us < earliest.?) {
                earliest = entry.expires_at_us;
            }
        }
        for (self.channels.items) |entry| {
            if (earliest == null or entry.expires_at_us < earliest.?) {
                earliest = entry.expires_at_us;
            }
        }
        return earliest;
    }

    pub fn pruneExpired(self: *TurnClient, now_us: u64) ExpiryOutcome {
        var outcome: ExpiryOutcome = .{};
        if (self.allocation) |allocation| {
            if (allocation.expires_at_us <= now_us) {
                outcome.allocation_expired = true;
                outcome.permissions_removed = self.permissions.items.len;
                outcome.channels_removed = self.channels.items.len;
                self.clearAllocationState();
                return outcome;
            }
        }
        outcome.permissions_removed = self.removeExpiredPermissions(now_us);
        outcome.channels_removed = self.removeExpiredChannels(now_us);
        return outcome;
    }

    pub fn startAllocate(
        self: *TurnClient,
        allocator: std.mem.Allocator,
        transaction_id: [stun.transaction_id_length]u8,
        now_us: u64,
    ) TurnError![]u8 {
        _ = self.pruneExpired(now_us);
        if (self.state != .idle or self.allocation != null) {
            return error.AllocationAlreadyActive;
        }
        if (self.requested_address_family != null and
            self.additional_address_family != null)
        {
            return error.InvalidConfig;
        }
        try self.ensureTransactionAvailable(transaction_id);

        var builder = try stun.Builder.init(
            allocator,
            .request,
            .allocate,
            transaction_id,
        );
        defer builder.deinit();
        const transport_value = encodeRequestedTransport(self.requested_transport);
        try builder.addAttribute(attribute_requested_transport, &transport_value);
        if (self.requested_address_family) |family| {
            const family_value = encodeAddressFamily(family);
            try builder.addAttribute(
                attribute_requested_address_family,
                &family_value,
            );
        }
        if (self.additional_address_family) |family| {
            if (family != .ipv6) return error.InvalidConfig;
            const family_value = encodeAddressFamily(family);
            try builder.addAttribute(
                attribute_additional_address_family,
                &family_value,
            );
        }
        const lifetime_value = encodeLifetime(self.requested_lifetime_seconds);
        try builder.addAttribute(attribute_lifetime, &lifetime_value);
        if (self.dont_fragment) {
            try builder.addAttribute(attribute_dont_fragment, &.{});
        }
        const authenticated = self.canAuthenticate();
        if (authenticated) try self.appendAuthentication(&builder);
        const wire = try self.finishRequest(&builder, authenticated);
        errdefer allocator.free(wire);
        try self.rememberTransaction(.{
            .id = transaction_id,
            .kind = .allocate,
            .sent_at_us = now_us,
            .authenticated = authenticated,
        });
        self.state = .allocating;
        return wire;
    }

    pub fn startRefresh(
        self: *TurnClient,
        allocator: std.mem.Allocator,
        transaction_id: [stun.transaction_id_length]u8,
        now_us: u64,
        lifetime_seconds: ?u32,
    ) TurnError![]u8 {
        _ = self.pruneExpired(now_us);
        try self.requireAllocation();
        const lifetime = lifetime_seconds orelse self.requested_lifetime_seconds;
        try validateLifetime(lifetime, true);
        try self.ensureTransactionAvailable(transaction_id);

        var builder = try stun.Builder.init(
            allocator,
            .request,
            .refresh,
            transaction_id,
        );
        defer builder.deinit();
        const lifetime_value = encodeLifetime(lifetime);
        try builder.addAttribute(attribute_lifetime, &lifetime_value);
        const authenticated = self.canAuthenticate();
        if (authenticated) try self.appendAuthentication(&builder);
        const wire = try self.finishRequest(&builder, authenticated);
        errdefer allocator.free(wire);
        try self.rememberTransaction(.{
            .id = transaction_id,
            .kind = .refresh,
            .sent_at_us = now_us,
            .authenticated = authenticated,
        });
        return wire;
    }

    pub fn startCreatePermission(
        self: *TurnClient,
        allocator: std.mem.Allocator,
        transaction_id: [stun.transaction_id_length]u8,
        now_us: u64,
        peer: stun.Endpoint,
    ) TurnError![]u8 {
        _ = self.pruneExpired(now_us);
        try self.requireAllocation();
        try self.ensureTransactionAvailable(transaction_id);
        try self.ensurePermissionCapacity(peer.address, now_us);

        var builder = try stun.Builder.init(
            allocator,
            .request,
            .create_permission,
            transaction_id,
        );
        defer builder.deinit();
        try builder.addXorAddress(attribute_xor_peer_address, peer);
        const authenticated = self.canAuthenticate();
        if (authenticated) try self.appendAuthentication(&builder);
        const wire = try self.finishRequest(&builder, authenticated);
        errdefer allocator.free(wire);
        try self.rememberTransaction(.{
            .id = transaction_id,
            .kind = .create_permission,
            .sent_at_us = now_us,
            .peer = peer,
            .authenticated = authenticated,
        });
        return wire;
    }

    pub fn startChannelBind(
        self: *TurnClient,
        allocator: std.mem.Allocator,
        transaction_id: [stun.transaction_id_length]u8,
        now_us: u64,
        channel_number: u16,
        peer: stun.Endpoint,
    ) TurnError![]u8 {
        _ = self.pruneExpired(now_us);
        try self.requireAllocation();
        if (!isValidChannel(channel_number)) return error.InvalidChannel;
        try self.ensureTransactionAvailable(transaction_id);
        if (self.channel(channel_number)) |existing| {
            if (!endpointsEqual(existing.peer, peer)) return error.ChannelAlreadyBound;
        } else if (self.channels.items.len >= self.max_channels) {
            _ = self.removeExpiredChannels(now_us);
            if (self.channels.items.len >= self.max_channels) return error.OutOfCapacity;
        }
        try self.ensurePermissionCapacity(peer.address, now_us);

        var builder = try stun.Builder.init(
            allocator,
            .request,
            .channel_bind,
            transaction_id,
        );
        defer builder.deinit();
        const channel_value = try encodeChannelNumber(channel_number);
        try builder.addAttribute(attribute_channel_number, &channel_value);
        try builder.addXorAddress(attribute_xor_peer_address, peer);
        const authenticated = self.canAuthenticate();
        if (authenticated) try self.appendAuthentication(&builder);
        const wire = try self.finishRequest(&builder, authenticated);
        errdefer allocator.free(wire);
        try self.rememberTransaction(.{
            .id = transaction_id,
            .kind = .channel_bind,
            .sent_at_us = now_us,
            .peer = peer,
            .channel = channel_number,
            .authenticated = authenticated,
        });
        return wire;
    }

    pub fn sendIndication(
        self: *TurnClient,
        allocator: std.mem.Allocator,
        transaction_id: [stun.transaction_id_length]u8,
        peer: stun.Endpoint,
        data: []const u8,
        now_us: u64,
    ) TurnError![]u8 {
        _ = self.pruneExpired(now_us);
        try self.requireAllocation();
        if (self.permissionForAddress(peer.address) == null) {
            return error.PermissionMissing;
        }

        var builder = try stun.Builder.init(
            allocator,
            .indication,
            .send,
            transaction_id,
        );
        defer builder.deinit();
        try builder.addXorAddress(attribute_xor_peer_address, peer);
        try builder.addAttribute(attribute_data, data);
        if (self.dont_fragment) {
            try builder.addAttribute(attribute_dont_fragment, &.{});
        }
        try builder.addText(stun.attribute_software, self.software);
        try builder.addFingerprint();
        return builder.finish();
    }

    pub fn sendChannelData(
        self: *TurnClient,
        allocator: std.mem.Allocator,
        channel_number: u16,
        data: []const u8,
        now_us: u64,
    ) TurnError![]u8 {
        _ = self.pruneExpired(now_us);
        try self.requireAllocation();
        const binding = self.channel(channel_number) orelse return error.ChannelNotBound;
        if (binding.expires_at_us <= now_us) return error.ChannelNotBound;
        return encodeChannelData(allocator, channel_number, data);
    }

    pub fn cancelTransaction(
        self: *TurnClient,
        transaction_id: [stun.transaction_id_length]u8,
    ) bool {
        const transaction = self.removeTransaction(transaction_id) orelse return false;
        if (transaction.kind == .allocate and self.state == .allocating) {
            self.state = .idle;
        }
        return true;
    }

    pub fn handleDatagram(
        self: *TurnClient,
        input: []const u8,
        source: stun.Endpoint,
        now_us: u64,
    ) TurnError!IncomingOutcome {
        if (!endpointsEqual(source, self.server)) return error.UnknownServer;
        if (input.len == 0) return error.Truncated;
        if ((input[0] & 0xC0) == 0x40) {
            const parsed = try parseChannelDataExact(input);
            const binding = self.channel(parsed.channel) orelse return error.ChannelNotBound;
            if (binding.expires_at_us <= now_us) return error.ChannelNotBound;
            return .{ .channel_data = .{
                .channel = parsed.channel,
                .peer = binding.peer,
                .data = parsed.data,
            } };
        }

        const message = try stun.parseExact(input);
        try self.validateOptionalFingerprint(&message);
        return switch (message.class) {
            .indication => try self.handleIndication(&message),
            .success_response, .error_response => try self.handleResponse(&message, now_us),
            .request => error.UnexpectedMessage,
        };
    }

    fn handleIndication(
        self: *const TurnClient,
        message: *const stun.Message,
    ) TurnError!IncomingOutcome {
        if (message.method != .data) {
            if (message.method == .send) return error.UnexpectedMessage;
            return .ignored;
        }
        try self.validateOptionalIntegrity(message);
        const peer_attribute = (try message.find(attribute_xor_peer_address)) orelse
            return error.MissingAttribute;
        const peer = try stun.parseXorMappedAddress(
            peer_attribute.value,
            message.transaction_id,
        );
        const data_attribute = try message.find(attribute_data);
        const icmp_attribute = try message.find(attribute_icmp);
        if ((data_attribute == null) == (icmp_attribute == null)) {
            return error.InvalidAttribute;
        }
        if (data_attribute) |attribute| {
            if ((try message.count(attribute_data)) != 1) {
                return error.InvalidAttribute;
            }
            return .{ .data_indication = .{
                .peer = peer,
                .data = attribute.value,
            } };
        }
        if ((try message.count(attribute_icmp)) != 1) {
            return error.InvalidAttribute;
        }
        return .{ .data_indication = .{
            .peer = peer,
            .data = &.{},
            .icmp = try parseIcmp(icmp_attribute.?.value),
        } };
    }

    fn handleResponse(
        self: *TurnClient,
        message: *const stun.Message,
        now_us: u64,
    ) TurnError!IncomingOutcome {
        const index = self.findTransactionIndex(message.transaction_id) orelse
            return .ignored;
        const transaction = self.transactions.items[index];
        if (message.method != methodForKind(transaction.kind)) {
            return error.UnexpectedMessage;
        }

        switch (message.class) {
            .success_response => {
                try self.validateResponseIntegrity(message, transaction.authenticated);
                const outcome = try self.applySuccess(transaction, message, now_us);
                _ = self.removeTransaction(transaction.id);
                return outcome;
            },
            .error_response => {
                const error_attribute = (try message.find(stun.attribute_error_code)) orelse
                    return error.MissingAttribute;
                const parsed_error = try stun.parseErrorCode(error_attribute.value);
                if (parsed_error.code == 401 or parsed_error.code == 438) {
                    const realm_attribute = try message.find(stun.attribute_realm);
                    const nonce_attribute = try message.find(stun.attribute_nonce);
                    if (parsed_error.code == 401 and
                        (realm_attribute == null or nonce_attribute == null))
                    {
                        return error.MissingAttribute;
                    }
                    if (parsed_error.code == 438 and nonce_attribute == null) {
                        return error.MissingAttribute;
                    }
                    try self.updateChallenge(realm_attribute, nonce_attribute);
                    _ = self.transactions.orderedRemove(index);
                    if (transaction.kind == .allocate) self.state = .idle;
                    return .{ .challenge = .{
                        .transaction_id = transaction.id,
                        .method = message.method,
                        .error_code = parsed_error.code,
                        .stale_nonce = parsed_error.code == 438,
                        .realm = self.realm.?,
                        .nonce = self.nonce.?,
                    } };
                }
                try self.validateResponseIntegrity(message, transaction.authenticated);
                _ = self.transactions.orderedRemove(index);
                if (transaction.kind == .allocate) self.state = .idle;
                return .{ .error_response = .{
                    .transaction_id = transaction.id,
                    .method = message.method,
                    .code = parsed_error.code,
                    .reason = parsed_error.reason,
                } };
            },
            else => return error.UnexpectedMessage,
        }
    }

    fn applySuccess(
        self: *TurnClient,
        transaction: Transaction,
        message: *const stun.Message,
        now_us: u64,
    ) TurnError!IncomingOutcome {
        switch (transaction.kind) {
            .allocate => {
                if (self.state != .allocating) return error.InvalidState;
                const addresses = try parseAllocateAddresses(
                    message,
                    message.transaction_id,
                    self.requested_address_family,
                    self.additional_address_family != null,
                );
                var reservation_token: ?[8]u8 = null;
                if (try message.find(attribute_reservation_token)) |attribute| {
                    if ((try message.count(attribute_reservation_token)) != 1) {
                        return error.InvalidAttribute;
                    }
                    reservation_token = try parseReservationToken(attribute.value);
                }
                const lifetime = try responseLifetime(message, false);
                const expires_at_us = addSeconds(now_us, lifetime);
                self.allocation = .{
                    .relayed_address = addresses.primary,
                    .additional_relayed_address = addresses.additional,
                    .address_error = addresses.address_error,
                    .reservation_token = reservation_token,
                    .lifetime_seconds = lifetime,
                    .expires_at_us = expires_at_us,
                };
                self.state = .allocated;
                self.permissions.clearRetainingCapacity();
                self.channels.clearRetainingCapacity();
                return .{ .allocated = .{
                    .transaction_id = transaction.id,
                    .relayed_address = addresses.primary,
                    .additional_relayed_address = addresses.additional,
                    .address_error = addresses.address_error,
                    .reservation_token = reservation_token,
                    .lifetime_seconds = lifetime,
                    .expires_at_us = expires_at_us,
                } };
            },
            .refresh => {
                const lifetime = try responseLifetime(message, true);
                if (lifetime == 0) {
                    self.clearAllocationState();
                    return .{ .refreshed = .{
                        .transaction_id = transaction.id,
                        .lifetime_seconds = 0,
                        .active = false,
                        .expires_at_us = null,
                    } };
                }
                if (self.state != .allocated or self.allocation == null) {
                    return error.AllocationNotActive;
                }
                const expires_at_us = addSeconds(now_us, lifetime);
                self.allocation.?.lifetime_seconds = lifetime;
                self.allocation.?.expires_at_us = expires_at_us;
                return .{ .refreshed = .{
                    .transaction_id = transaction.id,
                    .lifetime_seconds = lifetime,
                    .active = true,
                    .expires_at_us = expires_at_us,
                } };
            },
            .create_permission => {
                try self.requireAllocation();
                const peer = transaction.peer orelse return error.InvalidState;
                const expires_at_us = addSeconds(now_us, permission_lifetime_seconds);
                try self.upsertPermission(peer.address, expires_at_us, now_us);
                return .{ .permission_created = .{
                    .transaction_id = transaction.id,
                    .peer = peer,
                    .expires_at_us = expires_at_us,
                } };
            },
            .channel_bind => {
                try self.requireAllocation();
                const channel_number = transaction.channel orelse return error.InvalidState;
                const peer = transaction.peer orelse return error.InvalidState;
                const permission_expires_at_us =
                    addSeconds(now_us, permission_lifetime_seconds);
                try self.ensurePermissionCapacity(peer.address, now_us);
                const channel_expires_at_us =
                    addSeconds(now_us, channel_lifetime_seconds);
                try self.upsertChannel(
                    channel_number,
                    peer,
                    channel_expires_at_us,
                    now_us,
                );
                try self.upsertPermission(
                    peer.address,
                    permission_expires_at_us,
                    now_us,
                );
                return .{ .channel_bound = .{
                    .transaction_id = transaction.id,
                    .channel = channel_number,
                    .peer = peer,
                    .expires_at_us = channel_expires_at_us,
                } };
            },
        }
    }

    fn requireAllocation(self: *const TurnClient) TurnError!void {
        if (self.state != .allocated or self.allocation == null) {
            return error.AllocationNotActive;
        }
    }

    fn canAuthenticate(self: *const TurnClient) bool {
        return self.realm != null and self.nonce != null and self.credential_key != null;
    }

    fn appendAuthentication(
        self: *const TurnClient,
        builder: *stun.Builder,
    ) TurnError!void {
        try builder.addText(stun.attribute_username, self.username);
        try builder.addText(stun.attribute_realm, self.realm.?);
        try builder.addText(stun.attribute_nonce, self.nonce.?);
    }

    fn finishRequest(
        self: *const TurnClient,
        builder: *stun.Builder,
        authenticated: bool,
    ) TurnError![]u8 {
        try builder.addText(stun.attribute_software, self.software);
        if (authenticated) {
            const key = if (self.credential_key) |*value| value else return error.InvalidCredential;
            try builder.addMessageIntegrity(key[0..]);
        }
        try builder.addFingerprint();
        return builder.finish();
    }

    fn ensureTransactionAvailable(
        self: *const TurnClient,
        transaction_id: [stun.transaction_id_length]u8,
    ) TurnError!void {
        const zero: [stun.transaction_id_length]u8 = @splat(0);
        if (std.mem.eql(u8, &transaction_id, &zero)) return error.InvalidTransaction;
        for (self.transactions.items) |transaction| {
            if (std.mem.eql(u8, &transaction.id, &transaction_id)) {
                return error.DuplicateTransaction;
            }
        }
        if (self.transactions.items.len >= self.max_transactions) {
            return error.OutOfCapacity;
        }
    }

    fn rememberTransaction(self: *TurnClient, transaction: Transaction) TurnError!void {
        try self.transactions.append(self.allocator, transaction);
    }

    fn findTransactionIndex(
        self: *const TurnClient,
        transaction_id: [stun.transaction_id_length]u8,
    ) ?usize {
        for (self.transactions.items, 0..) |transaction, index| {
            if (std.mem.eql(u8, &transaction.id, &transaction_id)) return index;
        }
        return null;
    }

    fn removeTransaction(
        self: *TurnClient,
        transaction_id: [stun.transaction_id_length]u8,
    ) ?Transaction {
        const index = self.findTransactionIndex(transaction_id) orelse return null;
        return self.transactions.orderedRemove(index);
    }

    fn validateOptionalFingerprint(
        self: *const TurnClient,
        message: *const stun.Message,
    ) TurnError!void {
        _ = self;
        if (try message.has(stun.attribute_fingerprint)) {
            try message.validateFingerprint();
        }
    }

    fn validateOptionalIntegrity(
        self: *const TurnClient,
        message: *const stun.Message,
    ) TurnError!void {
        if (!try message.has(stun.attribute_message_integrity)) return;
        const key = if (self.credential_key) |*value|
            value
        else
            return error.InvalidMessageIntegrity;
        try message.validateMessageIntegrity(key[0..]);
    }

    fn validateResponseIntegrity(
        self: *const TurnClient,
        message: *const stun.Message,
        required: bool,
    ) TurnError!void {
        const has_integrity = try message.has(stun.attribute_message_integrity);
        if (required and !has_integrity) return error.InvalidMessageIntegrity;
        if (has_integrity) {
            const key = if (self.credential_key) |*value|
                value
            else
                return error.InvalidMessageIntegrity;
            try message.validateMessageIntegrity(key[0..]);
        }
    }

    fn updateChallenge(
        self: *TurnClient,
        realm_attribute: ?stun.Attribute,
        nonce_attribute: ?stun.Attribute,
    ) TurnError!void {
        const nonce_value = nonce_attribute orelse return error.MissingAttribute;
        if (nonce_value.value.len == 0 or nonce_value.value.len > max_nonce_length) {
            return error.InvalidAttribute;
        }
        var realm_copy: ?[]u8 = null;
        errdefer {
            if (realm_copy) |value| self.allocator.free(value);
        }
        if (realm_attribute) |attribute| {
            if (attribute.value.len == 0 or attribute.value.len > max_realm_length) {
                return error.InvalidAttribute;
            }
            realm_copy = try self.allocator.dupe(u8, attribute.value);
        }
        const effective_realm = realm_copy orelse self.realm orelse
            return error.MissingAttribute;
        const nonce_copy = try self.allocator.dupe(u8, nonce_value.value);
        errdefer self.allocator.free(nonce_copy);

        var replacement_key: ?[16]u8 = null;
        if (realm_copy != null or self.credential_key == null) {
            replacement_key = deriveLongTermCredentialKey(
                self.username,
                effective_realm,
                self.password,
            );
        }
        if (realm_copy) |copy| {
            if (self.realm) |old| self.allocator.free(old);
            self.realm = copy;
            realm_copy = null;
        }
        if (self.nonce) |old| self.allocator.free(old);
        self.nonce = nonce_copy;
        if (replacement_key) |*key| {
            if (self.credential_key) |*old_key| std.crypto.secureZero(u8, old_key);
            self.credential_key = key.*;
            std.crypto.secureZero(u8, key);
        }
    }

    fn ensurePermissionCapacity(
        self: *TurnClient,
        address: stun.Address,
        now_us: u64,
    ) TurnError!void {
        if (self.permissionForAddress(address) != null) return;
        _ = self.removeExpiredPermissions(now_us);
        if (self.permissions.items.len >= self.max_permissions) {
            return error.OutOfCapacity;
        }
    }

    fn upsertPermission(
        self: *TurnClient,
        address: stun.Address,
        expires_at_us: u64,
        now_us: u64,
    ) TurnError!void {
        for (self.permissions.items) |*entry| {
            if (entry.peer_address.eql(address)) {
                entry.expires_at_us = expires_at_us;
                return;
            }
        }
        try self.ensurePermissionCapacity(address, now_us);
        try self.permissions.append(self.allocator, .{
            .peer_address = address,
            .expires_at_us = expires_at_us,
        });
    }

    fn upsertChannel(
        self: *TurnClient,
        channel_number: u16,
        peer: stun.Endpoint,
        expires_at_us: u64,
        now_us: u64,
    ) TurnError!void {
        for (self.channels.items) |*entry| {
            if (entry.channel == channel_number) {
                if (!endpointsEqual(entry.peer, peer)) {
                    return error.ChannelAlreadyBound;
                }
                entry.expires_at_us = expires_at_us;
                return;
            }
        }
        if (self.channels.items.len >= self.max_channels) {
            _ = self.removeExpiredChannels(now_us);
            if (self.channels.items.len >= self.max_channels) {
                return error.OutOfCapacity;
            }
        }
        try self.channels.append(self.allocator, .{
            .channel = channel_number,
            .peer = peer,
            .expires_at_us = expires_at_us,
        });
    }

    fn removeExpiredPermissions(self: *TurnClient, now_us: u64) usize {
        var removed: usize = 0;
        var index: usize = 0;
        while (index < self.permissions.items.len) {
            if (self.permissions.items[index].expires_at_us <= now_us) {
                _ = self.permissions.swapRemove(index);
                removed += 1;
            } else {
                index += 1;
            }
        }
        return removed;
    }

    fn removeExpiredChannels(self: *TurnClient, now_us: u64) usize {
        var removed: usize = 0;
        var index: usize = 0;
        while (index < self.channels.items.len) {
            if (self.channels.items[index].expires_at_us <= now_us) {
                _ = self.channels.swapRemove(index);
                removed += 1;
            } else {
                index += 1;
            }
        }
        return removed;
    }

    fn clearAllocationState(self: *TurnClient) void {
        self.allocation = null;
        self.state = .idle;
        self.permissions.clearRetainingCapacity();
        self.channels.clearRetainingCapacity();
        self.transactions.clearRetainingCapacity();
    }
};

pub fn encodeChannelNumber(channel_number: u16) TurnError![4]u8 {
    if (!isValidChannel(channel_number)) return error.InvalidChannel;
    return .{
        @truncate(channel_number >> 8),
        @truncate(channel_number),
        0,
        0,
    };
}

pub fn parseChannelNumber(value: []const u8) TurnError!u16 {
    if (value.len != 4 or value[2] != 0 or value[3] != 0) {
        return error.InvalidAttribute;
    }
    const channel_number = std.mem.readInt(u16, value[0..2], .big);
    if (!isValidChannel(channel_number)) return error.InvalidChannel;
    return channel_number;
}

pub fn isValidChannel(channel_number: u16) bool {
    return channel_number >= channel_number_min and
        channel_number <= channel_number_max;
}

pub fn encodeLifetime(seconds: u32) [4]u8 {
    var value: [4]u8 = undefined;
    std.mem.writeInt(u32, &value, seconds, .big);
    return value;
}

pub fn parseLifetime(value: []const u8) TurnError!u32 {
    if (value.len != 4) return error.InvalidAttribute;
    return std.mem.readInt(u32, value[0..4], .big);
}

pub fn encodeRequestedTransport(transport: Transport) [4]u8 {
    return .{ @backingInt(transport), 0, 0, 0 };
}

pub fn parseRequestedTransport(value: []const u8) TurnError!Transport {
    if (value.len != 4 or value[1] != 0 or value[2] != 0 or value[3] != 0) {
        return error.InvalidAttribute;
    }
    if (value[0] != @backingInt(Transport.udp)) return error.UnsupportedTransport;
    return .udp;
}

pub fn encodeAddressFamily(family: stun.AddressFamily) [4]u8 {
    return .{ @backingInt(family), 0, 0, 0 };
}

pub fn parseAddressFamily(value: []const u8) TurnError!stun.AddressFamily {
    if (value.len != 4 or value[1] != 0 or value[2] != 0 or value[3] != 0) {
        return error.InvalidAttribute;
    }
    return std.enums.fromInt(stun.AddressFamily, value[0]) orelse
        error.InvalidAttribute;
}

pub fn encodeAddressErrorCode(
    allocator: std.mem.Allocator,
    family: stun.AddressFamily,
    code: u16,
    reason: []const u8,
) TurnError![]u8 {
    if (code < 300 or code > 699) return error.InvalidErrorCode;
    if (reason.len > max_address_error_reason_bytes) return error.InvalidAttribute;
    const output = try allocator.alloc(u8, 4 + reason.len);
    errdefer allocator.free(output);
    output[0] = @backingInt(family);
    output[1] = 0;
    output[2] = @truncate(code / 100);
    output[3] = @truncate(code % 100);
    @memcpy(output[4..], reason);
    return output;
}

pub fn parseAddressErrorCode(value: []const u8) TurnError!AddressErrorCode {
    if (value.len < 4 or value.len > 4 + max_address_error_reason_bytes) {
        return error.InvalidErrorCode;
    }
    const family = std.enums.fromInt(stun.AddressFamily, value[0]) orelse
        return error.InvalidAddress;
    const error_class = value[2] & 0x07;
    const error_number = value[3];
    if (error_class < 3 or error_class > 6 or error_number > 99) {
        return error.InvalidErrorCode;
    }
    return .{
        .family = family,
        .code = @as(u16, error_class) * 100 + error_number,
        .reason = value[4..],
    };
}

pub fn encodeIcmp(
    icmp_type: u8,
    code: u8,
    error_data: [4]u8,
) [8]u8 {
    return .{
        0,
        0,
        icmp_type,
        code,
        error_data[0],
        error_data[1],
        error_data[2],
        error_data[3],
    };
}

pub fn parseIcmp(value: []const u8) TurnError!Icmp {
    if (value.len != 8) return error.InvalidAttribute;
    return .{
        .icmp_type = value[2],
        .code = value[3],
        .error_data = value[4..8].*,
    };
}

pub fn parseEvenPort(value: []const u8) TurnError!bool {
    if (value.len != 1 or (value[0] & 0x7F) != 0) return error.InvalidAttribute;
    return (value[0] & 0x80) != 0;
}

pub fn parseReservationToken(value: []const u8) TurnError![8]u8 {
    if (value.len != 8) return error.InvalidAttribute;
    return value[0..8].*;
}

pub fn parseXorPeerAddress(
    value: []const u8,
    transaction_id: [stun.transaction_id_length]u8,
) TurnError!stun.Endpoint {
    return stun.parseXorMappedAddress(value, transaction_id);
}

pub fn parseXorRelayedAddress(
    value: []const u8,
    transaction_id: [stun.transaction_id_length]u8,
) TurnError!stun.Endpoint {
    return stun.parseXorMappedAddress(value, transaction_id);
}

pub fn encodeChannelData(
    allocator: std.mem.Allocator,
    channel_number: u16,
    data: []const u8,
) TurnError![]u8 {
    if (!isValidChannel(channel_number)) return error.InvalidChannel;
    if (data.len > maximum_channel_data_length) return error.PacketTooLarge;
    const padded_length = (data.len + 3) & ~@as(usize, 3);
    const output = try allocator.alloc(u8, 4 + padded_length);
    errdefer allocator.free(output);
    std.mem.writeInt(u16, output[0..2], channel_number, .big);
    std.mem.writeInt(u16, output[2..4], @intCast(data.len), .big);
    @memcpy(output[4..][0..data.len], data);
    if (padded_length > data.len) {
        @memset(output[4 + data.len ..], 0);
    }
    return output;
}

pub fn parseChannelDataExact(input: []const u8) TurnError!ChannelData {
    if (input.len < 4) return error.Truncated;
    const channel_number = std.mem.readInt(u16, input[0..2], .big);
    if (!isValidChannel(channel_number)) return error.InvalidChannel;
    const data_length = std.mem.readInt(u16, input[2..4], .big);
    const padded_length = (@as(usize, data_length) + 3) & ~@as(usize, 3);
    if (input.len < 4 + padded_length) return error.Truncated;
    if (input.len > 4 + padded_length) return error.TrailingData;
    return .{
        .channel = channel_number,
        .data = input[4..][0..@as(usize, data_length)],
    };
}

pub fn deriveLongTermCredentialKey(
    username: []const u8,
    realm: []const u8,
    password: []const u8,
) [16]u8 {
    var hasher = std.crypto.hash.Md5.init(.{});
    hasher.update(username);
    hasher.update(":");
    hasher.update(realm);
    hasher.update(":");
    hasher.update(password);
    var key: [16]u8 = undefined;
    hasher.final(&key);
    std.crypto.secureZero(u8, std.mem.asBytes(&hasher));
    return key;
}

fn validateLifetime(seconds: u32, allow_zero: bool) TurnError!void {
    if (allow_zero and seconds == 0) return;
    if (seconds == 0 or seconds > maximum_lifetime_seconds) {
        return error.InvalidLifetime;
    }
}

const ParsedAllocateAddresses = struct {
    primary: stun.Endpoint,
    additional: ?stun.Endpoint = null,
    address_error: ?AllocationAddressError = null,
};

fn parseAllocateAddresses(
    message: *const stun.Message,
    transaction_id: [stun.transaction_id_length]u8,
    requested_family: ?stun.AddressFamily,
    dual_allocation: bool,
) TurnError!ParsedAllocateAddresses {
    var single: ?stun.Endpoint = null;
    var ipv4: ?stun.Endpoint = null;
    var ipv6: ?stun.Endpoint = null;
    var relayed_count: usize = 0;
    var address_error: ?AllocationAddressError = null;
    var iterator = message.attributes();
    while (try iterator.next()) |attribute| {
        switch (attribute.type) {
            attribute_xor_relayed_address => {
                const endpoint = try stun.parseXorMappedAddress(
                    attribute.value,
                    transaction_id,
                );
                relayed_count += 1;
                if (!dual_allocation) {
                    if (relayed_count > 1) return error.InvalidAddress;
                    single = endpoint;
                } else {
                    switch (endpoint.address.family()) {
                        .ipv4 => {
                            if (ipv4 != null) return error.InvalidAddress;
                            ipv4 = endpoint;
                        },
                        .ipv6 => {
                            if (ipv6 != null) return error.InvalidAddress;
                            ipv6 = endpoint;
                        },
                    }
                }
            },
            attribute_address_error_code => {
                if (!dual_allocation) return error.InvalidAttribute;
                if (address_error != null) return error.InvalidAttribute;
                const parsed = try parseAddressErrorCode(attribute.value);
                if (parsed.code != 440 and parsed.code != 508) {
                    return error.InvalidErrorCode;
                }
                address_error = .{
                    .family = parsed.family,
                    .code = parsed.code,
                };
            },
            else => {},
        }
    }
    if (!dual_allocation) {
        const relayed = single orelse return error.MissingAttribute;
        if (requested_family) |requested| {
            if (relayed.address.family() != requested) {
                return error.InvalidAddress;
            }
        }
        return .{ .primary = relayed };
    }
    if (relayed_count == 0) return error.MissingAttribute;
    if (relayed_count > 2) return error.InvalidAddress;
    if (ipv4 != null and ipv6 != null) {
        if (address_error != null) return error.InvalidAttribute;
        return .{
            .primary = ipv4.?,
            .additional = ipv6.?,
        };
    }
    const relayed = ipv4 orelse ipv6 orelse return error.MissingAttribute;
    if (address_error) |error_info| {
        if (error_info.family == relayed.address.family()) {
            return error.InvalidAddress;
        }
    }
    return .{
        .primary = relayed,
        .address_error = address_error,
    };
}

fn responseLifetime(message: *const stun.Message, allow_zero: bool) TurnError!u32 {
    const attribute = (try message.find(attribute_lifetime)) orelse
        return default_lifetime_seconds;
    const seconds = try parseLifetime(attribute.value);
    try validateLifetime(seconds, allow_zero);
    return seconds;
}

fn addSeconds(now_us: u64, seconds: u32) u64 {
    const delta = @as(u64, seconds) * 1_000_000;
    return std.math.add(u64, now_us, delta) catch std.math.maxInt(u64);
}

fn methodForKind(kind: TransactionKind) stun.Method {
    return switch (kind) {
        .allocate => .allocate,
        .refresh => .refresh,
        .create_permission => .create_permission,
        .channel_bind => .channel_bind,
    };
}

fn endpointsEqual(left: stun.Endpoint, right: stun.Endpoint) bool {
    return left.port == right.port and left.address.eql(right.address);
}
