const std = @import("std");
const stun = @import("rivulet_stun");

/// A server-side ICE-lite binding state machine. The caller supplies the source
/// endpoint observed by UDP, owns all timers/retransmissions and sockets, and
/// the session owns only bounded candidate-pair state.
pub const IceError = stun.StunError || error{
    InvalidCredential,
    InvalidConfig,
    UnknownPeer,
    RoleConflict,
    TooManyPairs,
};

pub const max_ufrag = 64;
pub const max_password = 128;
pub const max_remote_ufrag = 128;
pub const max_pairs = 64;
pub const max_transactions = 512;
const max_unknown_attributes = stun.max_message / 4;

pub const PairState = enum(u8) {
    checking,
    succeeded,
    failed,
};

pub const Pair = struct {
    endpoint: stun.Endpoint,
    remote_ufrag: []u8,
    state: PairState,
    nominated: bool,
    checks: u32,
    consent_expires_at_us: ?u64 = null,
};

pub const BindingKind = enum(u8) {
    success,
    role_conflict,
    unknown_attributes,
};

pub const BindingOutcome = struct {
    kind: BindingKind,
    pair_index: ?usize,
    nominated: bool,
    wire: []u8,

    pub fn deinit(self: *BindingOutcome, allocator: std.mem.Allocator) void {
        allocator.free(self.wire);
        self.* = undefined;
    }
};

pub const Config = struct {
    local_ufrag: []const u8,
    local_password: []const u8,
    software: []const u8 = "Rivulet",
    consent_timeout_us: u32 = 30_000_000,

    pub fn validate(self: *const Config) IceError!void {
        try validateCredential(self.local_ufrag, max_ufrag);
        try validateCredential(self.local_password, max_password);
        if (self.software.len == 0 or self.software.len > 128) return error.InvalidCredential;
        if (self.consent_timeout_us < 1_000_000 or
            self.consent_timeout_us > 60_000_000) return error.InvalidConfig;
    }
};

const Transaction = struct {
    id: [stun.transaction_id_length]u8,
    endpoint: stun.Endpoint,
};

pub const IceLiteSession = struct {
    allocator: std.mem.Allocator,
    config: Config,
    pairs: std.ArrayListUnmanaged(Pair) = .empty,
    transactions: std.ArrayListUnmanaged(Transaction) = .empty,
    accepted_pair_index: ?usize = null,

    pub fn init(allocator: std.mem.Allocator, config: Config) IceError!IceLiteSession {
        try config.validate();
        return .{ .allocator = allocator, .config = config };
    }

    pub fn deinit(self: *IceLiteSession) void {
        for (self.pairs.items) |*candidate| {
            self.allocator.free(candidate.remote_ufrag);
        }
        self.pairs.deinit(self.allocator);
        self.transactions.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn pair(self: *const IceLiteSession, index: usize) ?*const Pair {
        if (index >= self.pairs.items.len) return null;
        return &self.pairs.items[index];
    }

    pub fn nominatedPair(self: *const IceLiteSession) ?usize {
        for (self.pairs.items, 0..) |*candidate, index| {
            if (candidate.nominated) return index;
        }
        return null;
    }

    pub fn handleBindingRequest(
        self: *IceLiteSession,
        input: []const u8,
        source: stun.Endpoint,
    ) IceError!BindingOutcome {
        return self.handleBindingRequestInternal(input, source, null);
    }

    /// Handles a Binding request while tracking RFC 7675-style consent
    /// freshness for the nominated pair. Callers that need consent expiry must
    /// use this timestamped entry point.
    pub fn handleBindingRequestAt(
        self: *IceLiteSession,
        input: []const u8,
        source: stun.Endpoint,
        now_us: u64,
    ) IceError!BindingOutcome {
        return self.handleBindingRequestInternal(input, source, now_us);
    }

    fn handleBindingRequestInternal(
        self: *IceLiteSession,
        input: []const u8,
        source: stun.Endpoint,
        now_us: ?u64,
    ) IceError!BindingOutcome {
        const message = try stun.parseExact(input);
        if (message.class != .request or message.method != .binding) return error.ProtocolViolation;
        if (!try message.has(stun.attribute_fingerprint)) return error.InvalidFingerprint;
        try message.validateFingerprint();

        const username = (try message.find(stun.attribute_username)) orelse
            return error.InvalidCredential;
        const credentials = try parseUsername(username.value);
        if (!std.mem.eql(u8, credentials.local_ufrag, self.config.local_ufrag)) {
            return error.UnknownPeer;
        }
        try message.validateMessageIntegrity(self.config.local_password);
        try validateUniqueBindingAttributes(&message);

        var unknown_types: [max_unknown_attributes]u16 = undefined;
        const unknown_count = try collectUnknownBindingAttributes(&message, &unknown_types);
        if (unknown_count != 0) {
            const wire = try self.renderUnknownAttributes(
                message.transaction_id,
                unknown_types[0..unknown_count],
            );
            return .{
                .kind = .unknown_attributes,
                .pair_index = null,
                .nominated = false,
                .wire = wire,
            };
        }

        const priority = (try message.find(stun.attribute_priority)) orelse
            return error.InvalidAttribute;
        if (priority.value.len != 4) return error.InvalidAttribute;
        const controlling = try message.find(stun.attribute_ice_controlling);
        const controlled = try message.find(stun.attribute_ice_controlled);
        if (controlling != null and controlled != null) return error.InvalidAttribute;
        if (controlling == null and controlled == null) return error.InvalidAttribute;
        if (controlling) |attribute| {
            if (attribute.value.len != 8) return error.InvalidAttribute;
        }
        if (controlled) |attribute| {
            if (attribute.value.len != 8) return error.InvalidAttribute;
            const wire = try self.renderRoleConflict(message.transaction_id);
            return .{
                .kind = .role_conflict,
                .pair_index = null,
                .nominated = false,
                .wire = wire,
            };
        }
        if (try message.find(stun.attribute_use_candidate)) |attribute| {
            if (attribute.value.len != 0) return error.InvalidAttribute;
        }

        const replay = try self.isTransactionReplay(message.transaction_id, source);
        var pair_index: ?usize = self.findPair(source);
        var created_pair = false;
        var nominated = false;
        if (replay) {
            pair_index = pair_index orelse return error.UnknownPeer;
        } else {
            if (pair_index == null) {
                if (self.pairs.items.len >= max_pairs) {
                    if (now_us) |timestamp| {
                        if (self.consentExpiredAt(timestamp)) {
                            _ = self.expireConsent(timestamp);
                        }
                    }
                    if (!self.pruneFailedPair()) return error.TooManyPairs;
                }
                const remote_ufrag = try self.allocator.dupe(u8, credentials.remote_ufrag);
                errdefer self.allocator.free(remote_ufrag);
                try self.pairs.append(self.allocator, .{
                    .endpoint = source,
                    .remote_ufrag = remote_ufrag,
                    .state = .checking,
                    .nominated = false,
                    .checks = 0,
                });
                created_pair = true;
                pair_index = self.pairs.items.len - 1;
            }
            try self.rememberTransaction(message.transaction_id, source);
            const selected_index = pair_index.?;
            self.pairs.items[selected_index].checks += 1;
            self.pairs.items[selected_index].state = .succeeded;
            nominated = try message.has(stun.attribute_use_candidate);
            if (nominated) {
                for (self.pairs.items, 0..) |*candidate, index| {
                    if (index == selected_index) continue;
                    candidate.nominated = false;
                    candidate.consent_expires_at_us = null;
                }
                self.pairs.items[selected_index].nominated = true;
                self.accepted_pair_index = selected_index;
            } else if (self.accepted_pair_index == null) {
                self.accepted_pair_index = selected_index;
            }
            if (now_us) |timestamp| {
                self.pairs.items[selected_index].consent_expires_at_us =
                    if (self.pairs.items[selected_index].nominated)
                        std.math.add(
                            u64,
                            timestamp,
                            @as(u64, self.config.consent_timeout_us),
                        ) catch std.math.maxInt(u64)
                    else
                        null;
            }
        }

        const wire = try self.renderSuccess(message.transaction_id, source);
        return .{
            .kind = .success,
            .pair_index = pair_index,
            .nominated = nominated or (replay and self.pairs.items[pair_index.?].nominated),
            .wire = wire,
        };
    }

    pub fn consentExpiresAtUs(self: *const IceLiteSession) ?u64 {
        const index = self.nominatedPair() orelse return null;
        return self.pairs.items[index].consent_expires_at_us;
    }

    pub fn consentExpiredAt(self: *const IceLiteSession, now_us: u64) bool {
        const expires_at = self.consentExpiresAtUs() orelse return false;
        return now_us >= expires_at;
    }

    pub fn expireConsent(self: *IceLiteSession, now_us: u64) bool {
        const index = self.nominatedPair() orelse return false;
        const candidate = &self.pairs.items[index];
        const expires_at = candidate.consent_expires_at_us orelse return false;
        if (now_us < expires_at) return false;
        candidate.state = .failed;
        candidate.nominated = false;
        self.accepted_pair_index = null;
        return true;
    }

    fn pruneFailedPair(self: *IceLiteSession) bool {
        for (self.pairs.items, 0..) |candidate, index| {
            if (candidate.state != .failed) continue;
            const removed = self.pairs.orderedRemove(index);
            self.allocator.free(removed.remote_ufrag);
            if (self.accepted_pair_index) |accepted| {
                if (accepted == index) {
                    self.accepted_pair_index = null;
                } else if (accepted > index) {
                    self.accepted_pair_index = accepted - 1;
                }
            }
            return true;
        }
        return false;
    }

    fn renderSuccess(
        self: *IceLiteSession,
        transaction_id: [stun.transaction_id_length]u8,
        source: stun.Endpoint,
    ) IceError![]u8 {
        var builder = try stun.Builder.init(
            self.allocator,
            .success_response,
            .binding,
            transaction_id,
        );
        defer builder.deinit();
        try builder.addXorAddress(stun.attribute_xor_mapped_address, source);
        try builder.addMessageIntegrity(self.config.local_password);
        try builder.addFingerprint();
        return builder.finish() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
    }

    fn renderRoleConflict(
        self: *IceLiteSession,
        transaction_id: [stun.transaction_id_length]u8,
    ) IceError![]u8 {
        var builder = try stun.Builder.init(
            self.allocator,
            .error_response,
            .binding,
            transaction_id,
        );
        defer builder.deinit();
        try builder.addText(stun.attribute_software, self.config.software);
        try builder.addErrorCode(487, "Role Conflict");
        try builder.addFingerprint();
        return builder.finish() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
    }

    fn renderUnknownAttributes(
        self: *IceLiteSession,
        transaction_id: [stun.transaction_id_length]u8,
        unknown_types: []const u16,
    ) IceError![]u8 {
        var builder = try stun.Builder.init(
            self.allocator,
            .error_response,
            .binding,
            transaction_id,
        );
        defer builder.deinit();
        try builder.addText(stun.attribute_software, self.config.software);
        try builder.addErrorCode(420, "Unknown Attribute");
        try builder.addUnknownAttributes(unknown_types);
        try builder.addFingerprint();
        return builder.finish() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolViolation,
        };
    }

    fn findPair(self: *const IceLiteSession, endpoint: stun.Endpoint) ?usize {
        for (self.pairs.items, 0..) |*candidate, index| {
            if (endpointsEqual(candidate.endpoint, endpoint)) return index;
        }
        return null;
    }

    fn findTransaction(
        self: *const IceLiteSession,
        transaction_id: [stun.transaction_id_length]u8,
    ) ?*const Transaction {
        for (self.transactions.items) |*stored| {
            if (std.mem.eql(u8, &stored.id, &transaction_id)) return stored;
        }
        return null;
    }

    fn isTransactionReplay(
        self: *const IceLiteSession,
        transaction_id: [stun.transaction_id_length]u8,
        source: stun.Endpoint,
    ) IceError!bool {
        const stored = self.findTransaction(transaction_id) orelse return false;
        if (!endpointsEqual(stored.endpoint, source)) return error.InvalidTransaction;
        return true;
    }

    fn rememberTransaction(
        self: *IceLiteSession,
        transaction_id: [stun.transaction_id_length]u8,
        source: stun.Endpoint,
    ) std.mem.Allocator.Error!void {
        if (self.transactions.items.len >= max_transactions) {
            _ = self.transactions.orderedRemove(0);
        }
        try self.transactions.append(self.allocator, .{
            .id = transaction_id,
            .endpoint = source,
        });
    }
};

fn endpointsEqual(left: stun.Endpoint, right: stun.Endpoint) bool {
    return left.port == right.port and left.address.eql(right.address);
}

fn validateUniqueBindingAttributes(message: *const stun.Message) IceError!void {
    const singular = [_]u16{
        stun.attribute_username,
        stun.attribute_priority,
        stun.attribute_use_candidate,
        stun.attribute_ice_controlling,
        stun.attribute_ice_controlled,
    };
    for (singular) |attribute_type| {
        if (try message.count(attribute_type) > 1) return error.InvalidAttribute;
    }
}

fn collectUnknownBindingAttributes(
    message: *const stun.Message,
    unknown_types: *[max_unknown_attributes]u16,
) IceError!usize {
    var count: usize = 0;
    var iterator = message.attributes();
    while (try iterator.next()) |attribute| {
        switch (attribute.type) {
            stun.attribute_username,
            stun.attribute_message_integrity,
            stun.attribute_priority,
            stun.attribute_use_candidate,
            stun.attribute_ice_controlling,
            stun.attribute_ice_controlled,
            stun.attribute_software,
            stun.attribute_fingerprint,
            => continue,
            stun.attribute_mapped_address,
            stun.attribute_error_code,
            stun.attribute_unknown_attributes,
            stun.attribute_xor_mapped_address,
            => return error.InvalidAttribute,
            else => {},
        }
        if (attribute.type >= 0x8000) continue;
        var duplicate = false;
        for (unknown_types[0..count]) |existing| {
            if (existing == attribute.type) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        if (count >= unknown_types.len) return error.PacketTooLarge;
        unknown_types[count] = attribute.type;
        count += 1;
    }
    return count;
}

const Credentials = struct {
    local_ufrag: []const u8,
    remote_ufrag: []const u8,
};

fn parseUsername(value: []const u8) IceError!Credentials {
    if (value.len == 0 or
        value.len > max_ufrag + 1 + max_remote_ufrag)
    {
        return error.InvalidCredential;
    }
    var iterator = std.mem.splitScalar(u8, value, ':');
    const local = iterator.next() orelse return error.InvalidCredential;
    const remote = iterator.next() orelse return error.InvalidCredential;
    if (iterator.next() != null) return error.InvalidCredential;
    try validateCredential(local, max_ufrag);
    try validateCredential(remote, max_remote_ufrag);
    return .{ .local_ufrag = local, .remote_ufrag = remote };
}

fn validateCredential(value: []const u8, maximum: usize) IceError!void {
    if (value.len == 0 or value.len > maximum) return error.InvalidCredential;
    for (value) |byte| {
        const allowed = (byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or
            byte == '+' or byte == '/' or byte == '-' or
            byte == '_' or byte == '.';
        if (!allowed) return error.InvalidCredential;
    }
}
